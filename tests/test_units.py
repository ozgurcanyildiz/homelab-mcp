import struct

import pytest

from homelab_mcp.audit import RateLimiter
from homelab_mcp.config import PolicyError, load_policy
from homelab_mcp.docker_api import cpu_percent, demultiplex
from homelab_mcp.redact import redact, redact_obj
from homelab_mcp.sysinfo import host_status, warnings_for


@pytest.mark.parametrize(
    "secret,line",
    [
        ("hunter2", "DB_PASSWORD=hunter2"),
        ("s3cr3tvalue", '"client_secret": "s3cr3tvalue"'),
        ("p4ssw0rd", "redis://default:p4ssw0rd@cache:6379"),
        ("AKIAIOSFODNN7EXAMPLE", "aws key AKIAIOSFODNN7EXAMPLE used"),
        (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ),
        ("abc123def456ghi789", "Authorization: Bearer abc123def456ghi789"),
    ],
)
def test_redaction(secret, line):
    assert secret not in redact(line)


def test_redaction_keeps_ordinary_text():
    line = "GET /api/users 200 12ms user=ozgur passwordless=false"
    assert redact("GET /api/users 200 12ms") == "GET /api/users 200 12ms"
    assert "user=ozgur" in redact(line)


def test_redact_obj_walks_structures():
    assert redact_obj({"a": ["token=abcdef123456"], "n": 3}) == {"a": ["token=[REDACTED]"], "n": 3}


def test_demultiplex():
    frames = b"".join(bytes([s, 0, 0, 0]) + struct.pack(">I", len(t)) + t for s, t in [(1, b"out\n"), (2, b"err\n")])
    assert demultiplex(frames) == "out\n[stderr] err\n"
    assert demultiplex(b"plain tty output\n") == "plain tty output\n"


def test_cpu_percent_handles_missing_precpu():
    assert cpu_percent({"cpu_stats": {}, "precpu_stats": {}}) is None


def test_rate_limiter_window():
    now = [0.0]
    rl = RateLimiter(2, clock=lambda: now[0])
    assert rl.allow() and rl.allow() and not rl.allow()
    now[0] = 61
    assert rl.allow()


def test_policy_file(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text(
        '[docker]\ncontainers = ["web-*"]\nrestart = ["web-site"]\n'
        '[endpoints]\nsite = "https://example.com"\n[limits]\nmax_log_lines = 10\n'
    )
    policy = load_policy(p)
    assert policy.can_see("web-site") and not policy.can_see("db")
    assert policy.can_restart("web-site") and not policy.can_restart("web-other")


def test_default_policy_sees_nothing():
    policy = load_policy(None)
    assert not policy.can_see("anything") and not policy.can_restart("anything")


@pytest.mark.parametrize(
    "body,msg",
    [
        ('[endpoints]\nx = "file:///etc/passwd"\n', "only http"),
        ("[limits]\nmax_log_lines = 0\n", "between"),
        ('[docker]\ncontainers = "web"\n', "list of strings"),
        ("not toml = = =", "p.toml"),
    ],
)
def test_bad_policies(tmp_path, body, msg):
    p = tmp_path / "p.toml"
    p.write_text(body)
    with pytest.raises(PolicyError, match=msg):
        load_policy(p)


def test_host_status_with_fake_proc(tmp_path):
    proc, sys_ = tmp_path / "proc", tmp_path / "sys"
    proc.mkdir()
    (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 50 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
    (proc / "loadavg").write_text("9.00 4.00 2.00 1/100 123\n")
    (proc / "uptime").write_text("93784.5 100.0\n")
    zone = sys_ / "class" / "thermal" / "thermal_zone0"
    zone.mkdir(parents=True)
    (zone / "type").write_text("x86_pkg_temp\n")
    (zone / "temp").write_text("91000\n")
    status = host_status(["/"], proc_root=str(proc), sys_root=str(sys_))
    assert status["uptime"] == "1d 2h 3m"
    assert status["memory"]["used_percent"] == 95.0
    text = " ".join(status["warnings"])
    assert "memory" in text and "x86_pkg_temp" in text


def test_warnings_quiet_when_healthy():
    assert (
        warnings_for(
            {
                "memory": {"used_percent": 40},
                "load_average": [0.5],
                "cpu_count": 4,
                "disks": {"/": {"used_percent": 30}},
                "temperatures_c": {"cpu": 50},
            }
        )
        == []
    )


def test_tcp_socket_proxy_address_is_used():
    from homelab_mcp.docker_api import DockerAPI, DockerError

    with pytest.raises(DockerError, match="refused"):
        DockerAPI("tcp://127.0.0.1:9").list_containers()


def test_check_http_refuses_non_http_schemes(tmp_path):
    from homelab_mcp.probes import check_http

    secret = tmp_path / "s.txt"
    secret.write_text("x")
    for url in (f"file://{secret}", "ftp://example.com/", "data:text/plain,hi"):
        out = check_http(url)
        assert out["ok"] is False and "only http(s)" in out["error"]
