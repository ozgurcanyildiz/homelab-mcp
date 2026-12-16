import json
import os
import tempfile
from pathlib import Path

import anyio
import mcp_types as types
import pytest
from fake_docker import FakeDocker
from mcp import Client

from homelab_mcp.config import Policy
from homelab_mcp.server import build_server


@pytest.fixture
def docker_sock():
    # AF_UNIX paths are limited to ~100 bytes; pytest's tmp_path can be longer.
    d = tempfile.mkdtemp(prefix="hmcp-")
    path = os.path.join(d, "docker.sock")
    with FakeDocker(path) as fake:
        yield path, fake


@pytest.fixture
def policy(docker_sock, tmp_path) -> Policy:
    return Policy(
        docker_socket=docker_sock[0],
        containers=["web-*", "chat", "old-job"],
        restartable=["chat"],
        max_log_lines=50,
        calls_per_minute=100,
        audit_path=tmp_path / "audit.jsonl",
    )


def accept(confirm: bool):
    async def callback(context, params):
        return types.ElicitResult(action="accept", content={"confirm": confirm})

    return callback


async def decline(context, params):
    return types.ElicitResult(action="decline")


def call(policy: Policy, tool: str, args: dict | None = None, elicitation=None):
    async def go():
        async with Client(build_server(policy), elicitation_callback=elicitation) as client:
            return await client.call_tool(tool, args or {})

    return anyio.run(go)


def _leaf_message(exc: BaseException) -> str:
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return str(exc)


def text_of(result) -> str:
    return "\n".join(c.text for c in result.content if getattr(c, "text", None))


def data_of(result):
    if result.structured_content is not None:
        sc = result.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(text_of(result))


# ── tool surface ─────────────────────────────────────────────────────────────


def test_tools_are_annotated_honestly(policy):
    async def go():
        async with Client(build_server(policy)) as client:
            return (await client.list_tools()).tools

    tools = {t.name: t for t in anyio.run(go)}
    assert set(tools) == {
        "host_status",
        "list_containers",
        "container_logs",
        "container_stats",
        "container_events",
        "restart_container",
        "check_endpoints",
        "check_certificates",
        "recent_activity",
    }
    for name, t in tools.items():
        assert t.description, name
        if name == "restart_container":
            assert t.annotations.destructive_hint is True and t.annotations.read_only_hint is False
        else:
            assert t.annotations.read_only_hint is True, name


# ── containers ───────────────────────────────────────────────────────────────


def test_list_containers_hides_what_policy_does_not_allow(policy):
    names = {c["name"] for c in data_of(call(policy, "list_containers"))}
    assert names == {"web-site", "chat"}  # secret-vault filtered, old-job stopped
    all_names = {c["name"] for c in data_of(call(policy, "list_containers", {"include_stopped": True}))}
    assert all_names == {"web-site", "chat", "old-job"}


def test_hidden_container_is_refused_without_leaking(policy):
    for name in ("secret-vault", "does-not-exist"):
        result = call(policy, "container_logs", {"name": name})
        assert result.is_error
        assert "not in this server's policy" in text_of(result)


def test_logs_are_demultiplexed_and_redacted(policy):
    out = text_of(call(policy, "container_logs", {"name": "web-site"}))
    assert "GET / 200" in out
    assert "[stderr] warn: slow upstream" in out
    assert "hunter2secret" not in out and "ghp_abcdef" not in out
    assert "[REDACTED" in out


def test_tty_logs_and_bearer_redaction(policy):
    out = text_of(call(policy, "container_logs", {"name": "chat"}))
    assert "server started" in out
    assert "abcdef0123456789xyz" not in out


def test_log_grep_and_cap(policy, docker_sock):
    out = text_of(call(policy, "container_logs", {"name": "web-site", "grep": "get /", "lines": 500}))
    assert "capped at 50 lines" in out
    assert "GET / 200" in out and "postgres" not in out
    _, fake = docker_sock
    tails = [q.get("tail") for m, p, q in fake.requests if p.endswith("/logs")]
    assert tails[-1] == "50"


def test_container_stats(policy):
    stats = data_of(call(policy, "container_stats", {"name": "web-site"}))
    assert stats["cpu_percent"] == 40.0  # (1e6 / 1e7) * 4 cpus * 100
    assert stats["memory_mib"] == 256.0  # 300 - 44 inactive file cache
    assert stats["memory_percent"] == 25.0
    assert stats["health"] == "healthy"


# ── the one write action ─────────────────────────────────────────────────────


def test_restart_requires_allowlist(policy, docker_sock):
    result = call(policy, "restart_container", {"name": "web-site", "reason": "testing"}, accept(True))
    assert result.is_error and "not allowed" in text_of(result)
    assert docker_sock[1].restarts == {}


def test_restart_happens_only_after_user_confirms(policy, docker_sock):
    result = call(policy, "restart_container", {"name": "chat", "reason": "stuck websocket"}, accept(True))
    assert not result.is_error
    assert data_of(result)["restarted"] is True
    assert docker_sock[1].restarts == {"chat": 1}


@pytest.mark.parametrize("callback", [accept(False), decline])
def test_restart_is_skipped_when_user_says_no(policy, docker_sock, callback):
    result = call(policy, "restart_container", {"name": "chat", "reason": "stuck websocket"}, callback)
    assert data_of(result)["restarted"] is False
    assert docker_sock[1].restarts == {}


def test_restart_fails_closed_without_elicitation_support(policy, docker_sock):
    # A client that cannot ask the user gets a protocol error before the tool body runs.
    with pytest.raises(BaseException) as info:
        call(policy, "restart_container", {"name": "chat", "reason": "stuck websocket"})
    assert "elicitation capability" in _leaf_message(info.value)
    assert docker_sock[1].restarts == {}


# ── audit, limits, host ──────────────────────────────────────────────────────


def test_every_call_is_audited_with_redaction(policy):
    call(policy, "container_logs", {"name": "web-site", "grep": "token=sk-ant-abcdefghijklmnopqrstuvwxyz"})
    call(policy, "container_logs", {"name": "secret-vault"})
    call(policy, "restart_container", {"name": "chat", "reason": "test"}, decline)
    records = [json.loads(line) for line in Path(policy.audit_path).read_text().splitlines()]
    assert [r["outcome"] for r in records] == ["ok", "denied", "cancelled"]
    assert "sk-ant-abcdef" not in json.dumps(records)
    assert oct(Path(policy.audit_path).stat().st_mode & 0o777) == "0o600"
    recent = data_of(call(policy, "recent_activity", {"limit": 2}))
    assert [r["tool"] for r in recent] == ["container_logs", "restart_container"]


def test_rate_limit(policy):
    policy.calls_per_minute = 2

    async def go():
        async with Client(build_server(policy)) as client:
            return [await client.call_tool("list_containers", {}) for _ in range(3)]

    results = anyio.run(go)
    assert [r.is_error for r in results] == [False, False, True]
    assert "Rate limit" in text_of(results[2])


def test_host_status_shape(policy):
    status = data_of(call(policy, "host_status"))
    assert {"hostname", "uptime", "memory", "disks", "warnings"} <= set(status)
    assert "/" in status["disks"]


def test_docker_down_is_a_clean_error(policy):
    policy.docker_socket = "/nonexistent/docker.sock"
    result = call(policy, "list_containers")
    assert result.is_error and "not found" in text_of(result)


def test_unconfigured_checks_explain_themselves(policy):
    result = call(policy, "check_endpoints")
    assert result.is_error and "No endpoints" in text_of(result)


def test_policy_resource_and_triage_prompt(policy):
    async def go():
        async with Client(build_server(policy)) as client:
            res = await client.read_resource("homelab://policy")
            prompt = await client.get_prompt("triage", {"service": "chat"})
            return res, prompt

    res, prompt = anyio.run(go)
    summary = json.loads(res.contents[0].text)
    assert summary["restartable_containers"] == ["chat"]
    assert "chat" in prompt.messages[0].content.text


def test_container_events_summarize_crashes_and_hide_other_containers(policy, docker_sock):
    out = data_of(call(policy, "container_events", {"hours": 12}))
    assert set(out["containers"]) == {"web-site", "chat"}  # secret-vault's crash stays invisible
    web = out["containers"]["web-site"]
    assert web["die"] == 1 and web["oom"] == 1 and web["restart"] == 1 and web["exit_codes"] == ["137"]
    assert out["containers"]["chat"]["unhealthy"] == 1  # the "healthy" status event is not reported
    assert [e["event"] for e in out["timeline"]] == ["die", "oom", "restart", "unhealthy"]
    _, fake = docker_sock
    query = next(q for m, p, q in fake.requests if p == "/events")
    assert int(query["until"]) - int(query["since"]) == 12 * 3600


def test_container_events_for_one_container(policy):
    out = data_of(call(policy, "container_events", {"name": "chat"}))
    assert set(out["containers"]) == {"chat"}
    assert call(policy, "container_events", {"name": "secret-vault"}).is_error
