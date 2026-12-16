"""Policy file. Everything the server may touch is listed here; the defaults allow nothing risky.

Example (``homelab-mcp.toml``)::

    [docker]
    socket = "/var/run/docker.sock"
    containers = ["web-*", "sohbet", "mediamtx"]   # glob patterns; others are invisible
    restart = ["sohbet"]                            # empty = restarting is disabled

    [endpoints]
    site = "https://example.com/"
    chat = "https://chat.example.com/health"

    [certificates]
    hosts = ["example.com", "chat.example.com"]

    [host]
    disks = ["/", "/srv"]

    [limits]
    max_log_lines = 300
    calls_per_minute = 30

    [audit]
    path = "~/.local/state/homelab-mcp/audit.jsonl"
"""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class PolicyError(Exception):
    pass


@dataclass
class Policy:
    docker_socket: str = "/var/run/docker.sock"
    containers: list[str] = field(default_factory=list)
    restartable: list[str] = field(default_factory=list)
    endpoints: dict[str, str] = field(default_factory=dict)
    cert_hosts: list[str] = field(default_factory=list)
    disks: list[str] = field(default_factory=lambda: ["/"])
    proc_root: str = "/proc"  # "/host/proc" when running in a container with the host's /proc mounted
    max_log_lines: int = 300
    calls_per_minute: int = 30
    audit_path: Path = field(default_factory=lambda: Path("~/.local/state/homelab-mcp/audit.jsonl").expanduser())

    def can_see(self, container: str) -> bool:
        return any(fnmatch.fnmatchcase(container, pat) for pat in self.containers)

    def can_restart(self, container: str) -> bool:
        return self.can_see(container) and any(fnmatch.fnmatchcase(container, p) for p in self.restartable)

    def summary(self) -> dict[str, Any]:
        return {
            "visible_containers": self.containers or "none",
            "restartable_containers": self.restartable or "none (restart disabled)",
            "endpoints": sorted(self.endpoints),
            "certificate_hosts": self.cert_hosts,
            "disks": self.disks,
            "max_log_lines": self.max_log_lines,
            "calls_per_minute": self.calls_per_minute,
            "audit_log": str(self.audit_path),
        }


def _list_of_str(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of strings")
    return value


def load_policy(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyError(f"{path}: not found") from exc
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{path}: {exc}") from exc

    docker = data.get("docker", {})
    limits = data.get("limits", {})
    policy = Policy(
        docker_socket=docker.get("socket", Policy.docker_socket),
        containers=_list_of_str(docker.get("containers"), "docker.containers"),
        restartable=_list_of_str(docker.get("restart"), "docker.restart"),
        endpoints={str(k): str(v) for k, v in data.get("endpoints", {}).items()},
        cert_hosts=_list_of_str(data.get("certificates", {}).get("hosts"), "certificates.hosts"),
        disks=_list_of_str(data.get("host", {}).get("disks"), "host.disks") or ["/"],
        proc_root=str(data.get("host", {}).get("proc", "/proc")),
        max_log_lines=int(limits.get("max_log_lines", 300)),
        calls_per_minute=int(limits.get("calls_per_minute", 30)),
    )
    if "audit" in data and data["audit"].get("path"):
        policy.audit_path = Path(data["audit"]["path"]).expanduser()
    for name, url in policy.endpoints.items():
        if not url.startswith(("http://", "https://")):
            raise PolicyError(f"endpoints.{name}: only http(s) URLs are allowed")
    if not 1 <= policy.max_log_lines <= 5000:
        raise PolicyError("limits.max_log_lines must be between 1 and 5000")
    if policy.calls_per_minute < 1:
        raise PolicyError("limits.calls_per_minute must be at least 1")
    return policy
