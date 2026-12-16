"""The MCP server: tools for an AI assistant to check on (and carefully fix) a self-hosted box."""

import json
import time
from collections.abc import Callable
from typing import Annotated, Any, TypeVar

import anyio
from mcp.server.mcpserver import Elicit, ElicitationResult, MCPServer, Resolve
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import BaseModel, Field

from . import __version__, probes, sysinfo
from .audit import AuditLog, RateLimiter
from .config import Policy
from .docker_api import DockerAPI, DockerError, cpu_percent
from .redact import redact

T = TypeVar("T")

INSTRUCTIONS = """Tools for checking the health of one self-hosted Linux server and its Docker containers.
Only containers listed in the server's policy are visible. Logs are redacted for secrets before they are
returned. Restarting a container is the only state-changing tool; it is limited to an allowlist and asks
the user for confirmation each time. Every call is written to an audit log."""

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False)
READ_ONLY_NET = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)


class RestartConfirmation(BaseModel):
    confirm: bool = Field(description="Restart the container now?")


class Guard:
    """Rate limiting, audit logging and error shaping shared by every tool."""

    def __init__(self, policy: Policy):
        self.policy = policy
        self.audit = AuditLog(policy.audit_path)
        self.limiter = RateLimiter(policy.calls_per_minute)

    async def run(self, tool: str, args: dict[str, Any], fn: Callable[[], T], *, blocking: bool = True) -> T:
        if not self.limiter.allow():
            self.audit.write(tool, args, "rate_limited", 0)
            raise ToolError(
                f"Rate limit of {self.policy.calls_per_minute} calls per minute reached. Try again shortly."
            )
        t0 = time.perf_counter()
        try:
            result = await anyio.to_thread.run_sync(fn) if blocking else fn()
        except PermissionError as exc:
            self.audit.write(tool, args, "denied", self._ms(t0), str(exc))
            raise ToolError(str(exc)) from exc
        except DockerError as exc:
            self.audit.write(tool, args, "error", self._ms(t0), str(exc))
            raise ToolError(str(exc)) from exc
        except ToolError as exc:
            self.audit.write(tool, args, "error", self._ms(t0), str(exc))
            raise
        self.audit.write(tool, args, "ok", self._ms(t0))
        return result

    @staticmethod
    def _ms(t0: float) -> int:
        return round((time.perf_counter() - t0) * 1000)


def build_server(policy: Policy, docker: DockerAPI | None = None) -> MCPServer:
    docker = docker or DockerAPI(policy.docker_socket)
    guard = Guard(policy)
    server = MCPServer("homelab-mcp", version=__version__, instructions=INSTRUCTIONS)

    def visible(name: str) -> str:
        if not policy.can_see(name):
            # Same message whether the container exists or not: nothing leaks about hidden ones.
            raise PermissionError(f"Container '{name}' is not in this server's policy.")
        return name

    # ── host ──────────────────────────────────────────────────────────────
    @server.tool(annotations=READ_ONLY)
    async def host_status() -> dict[str, Any]:
        """Uptime, load, memory, swap, disk usage and temperatures of the host, with plain-language warnings."""
        return await guard.run("host_status", {}, lambda: sysinfo.host_status(policy.disks, proc_root=policy.proc_root))

    # ── containers ───────────────────────────────────────────────────────
    @server.tool(annotations=READ_ONLY)
    async def list_containers(include_stopped: bool = False) -> list[dict[str, Any]]:
        """List the containers this server is allowed to see, with state, health status and published ports."""

        def go() -> list[dict[str, Any]]:
            return [
                {"name": c.name, "image": c.image, "state": c.state, "status": c.status, "ports": c.ports}
                for c in docker.list_containers(include_stopped)
                if policy.can_see(c.name)
            ]

        return await guard.run("list_containers", {"include_stopped": include_stopped}, go)

    @server.tool(annotations=READ_ONLY)
    async def container_logs(
        name: str,
        lines: Annotated[int, Field(ge=1, le=5000, description="How many recent lines to return")] = 100,
        since_minutes: Annotated[int | None, Field(ge=1, le=10080, description="Only lines newer than this")] = None,
        grep: Annotated[str | None, Field(max_length=200, description="Keep only lines containing this text")] = None,
    ) -> str:
        """Recent log lines of one container, newest last. Secrets such as tokens and passwords are redacted."""
        args = {"name": name, "lines": lines, "since_minutes": since_minutes, "grep": grep}

        def go() -> str:
            visible(name)
            n = min(lines, policy.max_log_lines)
            tty = bool(docker.inspect(name).get("Config", {}).get("Tty"))
            since = int(time.time()) - since_minutes * 60 if since_minutes else None
            text = docker.logs(name, tail=n, since=since, tty=tty)
            if grep:
                needle = grep.lower()
                text = "\n".join(ln for ln in text.splitlines() if needle in ln.lower())
            text = redact(text).strip()
            note = f"(capped at {policy.max_log_lines} lines by policy)\n" if lines > policy.max_log_lines else ""
            return note + (text or "(no matching log lines)")

        return await guard.run("container_logs", args, go)

    @server.tool(annotations=READ_ONLY)
    async def container_stats(name: str) -> dict[str, Any]:
        """CPU, memory and network usage of one container, plus its restart count, health and start time."""

        def go() -> dict[str, Any]:
            visible(name)
            info = docker.inspect(name)
            stats = docker.stats(name)
            mem = stats.get("memory_stats") or {}
            usage = mem.get("usage", 0) - (mem.get("stats") or {}).get("inactive_file", 0)
            limit = mem.get("limit") or 0
            nets = stats.get("networks") or {}
            state = info.get("State", {})
            return {
                "name": name,
                "state": state.get("Status"),
                "health": (state.get("Health") or {}).get("Status", "no healthcheck"),
                "started_at": state.get("StartedAt"),
                "restart_count": info.get("RestartCount", 0),
                "oom_killed": state.get("OOMKilled", False),
                "cpu_percent": cpu_percent(stats),
                "memory_mib": round(usage / 2**20, 1),
                "memory_limit_mib": round(limit / 2**20, 1) if limit else None,
                "memory_percent": round(usage / limit * 100, 1) if limit else None,
                "network_rx_mib": round(sum(n.get("rx_bytes", 0) for n in nets.values()) / 2**20, 2),
                "network_tx_mib": round(sum(n.get("tx_bytes", 0) for n in nets.values()) / 2**20, 2),
            }

        return await guard.run("container_stats", {"name": name}, go)

    @server.tool(annotations=READ_ONLY)
    async def container_events(
        hours: Annotated[int, Field(ge=1, le=168, description="How far back to look")] = 24,
        name: Annotated[str | None, Field(description="Only this container")] = None,
    ) -> dict[str, Any]:
        """Crashes, OOM kills, restarts and failed health checks of visible containers in the last hours.

        Answers "did anything fall over overnight?" and "why does this container keep restarting?".
        """

        def go() -> dict[str, Any]:
            if name is not None:
                visible(name)
            now = int(time.time())
            raw = docker.events(now - hours * 3600, now, ["die", "oom", "restart", "kill", "health_status"])
            summary: dict[str, dict[str, Any]] = {}
            timeline = []
            for ev in raw:
                attrs = (ev.get("Actor") or {}).get("Attributes") or {}
                cname = attrs.get("name", "")
                if not policy.can_see(cname) or (name is not None and cname != name):
                    continue  # containers outside the policy stay invisible, even in events
                action = ev.get("Action") or ev.get("status") or ""
                if action.startswith("health_status") and "unhealthy" not in action:
                    continue
                kind = "unhealthy" if action.startswith("health_status") else action
                entry = summary.setdefault(cname, {"die": 0, "oom": 0, "restart": 0, "kill": 0, "unhealthy": 0})
                entry[kind] = entry.get(kind, 0) + 1
                if kind == "die":
                    entry.setdefault("exit_codes", []).append(attrs.get("exitCode"))
                stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ev.get("time", 0)))
                timeline.append(
                    {"time_utc": stamp, "container": cname, "event": kind, "exit_code": attrs.get("exitCode")}
                )
            return {
                "hours": hours,
                "containers": summary,
                "timeline": timeline[-50:],
                "note": "exit code 137 with an oom event means the kernel killed it for memory",
            }

        return await guard.run("container_events", {"hours": hours, "name": name}, go)

    def ask_to_restart(name: str, reason: str) -> Elicit[RestartConfirmation]:
        # Runs before the tool body. The policy check comes first, so the user is never asked to
        # approve something the policy forbids anyway.
        if not policy.can_restart(name):
            guard.audit.write(
                "restart_container", {"name": name, "reason": reason}, "denied", 0, "not on the restart allowlist"
            )
            raise ToolError(f"Restarting '{name}' is not allowed by this server's policy.")
        return Elicit(f"Restart container '{name}'?\nReason given: {reason}", RestartConfirmation)

    @server.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=False
        )
    )
    async def restart_container(
        name: str,
        reason: Annotated[str, Field(min_length=3, max_length=300, description="Why the restart is needed")],
        answer: Annotated[ElicitationResult[RestartConfirmation], Resolve(ask_to_restart)],
    ) -> dict[str, Any]:
        """Restart one container. Only containers on the policy's restart list; the user confirms every restart."""
        args = {"name": name, "reason": reason}
        if answer.action != "accept" or not answer.data.confirm:
            guard.audit.write("restart_container", args, "cancelled", 0, f"user answer: {answer.action}")
            return {"name": name, "restarted": False, "detail": "The user did not confirm the restart."}

        def go() -> dict[str, Any]:
            docker.restart(name)
            state = docker.inspect(name).get("State", {})
            return {"name": name, "restarted": True, "state": state.get("Status"), "started_at": state.get("StartedAt")}

        return await guard.run("restart_container", args, go)

    # ── outside-in checks ────────────────────────────────────────────────
    @server.tool(annotations=READ_ONLY_NET)
    async def check_endpoints() -> list[dict[str, Any]]:
        """Request every HTTP endpoint in the policy and report status code and latency."""

        def go() -> list[dict[str, Any]]:
            return [{"name": n, **probes.check_http(u)} for n, u in sorted(policy.endpoints.items())]

        if not policy.endpoints:
            raise ToolError("No endpoints are configured in the policy.")
        return await guard.run("check_endpoints", {}, go)

    @server.tool(annotations=READ_ONLY_NET)
    async def check_certificates() -> list[dict[str, Any]]:
        """TLS certificate issuer and days until expiry for every host in the policy (ok = 14+ days left)."""
        if not policy.cert_hosts:
            raise ToolError("No certificate hosts are configured in the policy.")
        return await guard.run(
            "check_certificates", {}, lambda: [probes.certificate_expiry(h) for h in policy.cert_hosts]
        )

    # ── transparency ─────────────────────────────────────────────────────
    @server.tool(annotations=READ_ONLY)
    async def recent_activity(limit: Annotated[int, Field(ge=1, le=200)] = 20) -> list[dict[str, Any]]:
        """The most recent entries of this server's audit log: which tools were called, when, and the outcome."""
        return guard.audit.tail(limit)

    @server.resource(
        "homelab://policy",
        name="policy",
        mime_type="application/json",
        description="What this server is allowed to see and change.",
    )
    def policy_resource() -> str:
        return json.dumps(policy.summary(), indent=2)

    @server.prompt(description="Step-by-step diagnosis of a service that is down or slow.")
    def triage(service: str) -> str:
        return (
            f"The service '{service}' on my home server seems down or slow. Please diagnose it:\n"
            "1. host_status: is the host itself short on memory, disk or CPU?\n"
            f"2. list_containers (include_stopped=true): what state is '{service}' in?\n"
            f"3. container_stats and container_logs (last 15 minutes) for '{service}'.\n"
            "4. check_endpoints: does it answer from the outside?\n"
            "Explain the most likely cause with the evidence. Suggest a restart only if the evidence supports it."
        )

    return server
