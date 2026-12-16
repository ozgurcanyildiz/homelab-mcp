# homelab-mcp

[![ci](https://github.com/ozgurcanyildiz/homelab-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/ozgurcanyildiz/homelab-mcp/actions/workflows/ci.yml) ![license](https://img.shields.io/badge/license-MIT-blue) ![python](https://img.shields.io/badge/python-3.11%2B-blue)

**A least-privilege [MCP](https://modelcontextprotocol.io) server that lets an AI assistant
check on a self-hosted server.** Ask Claude (or any MCP client) *"why is the chat app slow?"*
and it can look at host health, container state, logs, resource usage, public endpoints and
TLS certificates. It reaches the box only through an explicit policy file, an audit log and a
confirmation prompt.

```text
You:     The chat site feels slow tonight, can you check?
Claude:  host_status         → memory 71% used, load 0.4 on 4 CPUs, no warnings
         container_stats     → chat: CPU 2.1%, 212 MiB, restart_count 0, healthy
         container_logs      → chat, last 15 min: 37× "websocket upgrade timed out" (tokens redacted)
         check_endpoints     → chat 200 in 1,840 ms (site 200 in 120 ms)
         The host is fine, but the chat container's websocket upgrades are timing out. A restart
         usually clears this. Want me to restart it?
You:     yes
Claude:  restart_container   → [client asks you: "Restart container 'chat'? Reason: websocket
                                upgrades timing out"]  ✔ confirmed → restarted, running
```

## Design: give the model as little as possible

An LLM with tool access is a confused deputy waiting to happen: a poisoned web page, a log
line or another MCP server can steer it. homelab-mcp assumes the model will eventually be
tricked, and limits what a tricked model can do.

| Control | How |
| --- | --- |
| **Allowlist, default deny** | With no policy file nothing is visible. Containers are matched by glob; the rest don't exist as far as the model can tell. The refusal message is the same for "hidden" and "doesn't exist", so it reveals nothing. |
| **One write action** | `restart_container` is the only tool that changes state. It has its own allowlist (empty by default) and is annotated `destructiveHint: true`; every other tool is `readOnlyHint: true`. |
| **Human in the loop** | Every restart asks the *user*, through MCP elicitation, with the model's stated reason. A client that can't ask gets an error, never a silent restart. Works with both the 2025-11 elicitation request and the 2026-07 input-required flow. |
| **Secrets never reach the model** | Logs, and the arguments in the audit log, go through a redactor (API keys, GitHub/AWS/Slack tokens, JWTs, bearer tokens, `user:pass@` URLs, `password=`-style pairs, private keys) before anything is returned. |
| **Audit trail** | Every call, including denied, cancelled and rate-limited ones, is appended to a JSONL log (mode `600`) with redacted arguments, outcome and duration. The model can read it back with `recent_activity`. |
| **Blast-radius limits** | A sliding-window rate limit across all tools stops runaway agent loops. Log output is capped by policy. Inputs are validated by schema (lengths, ranges). |
| **No shell, ever** | Docker is reached through its HTTP API (UNIX socket or a socket proxy), using only the standard library. There is no `subprocess` and no string-built commands. |
| **No network exposure by default** | Run over stdio, locally or **over SSH** (below). `--http` binds to loopback and refuses other addresses unless you pass `--allow-remote`. |
| **Verified** | CI scans the server's own tool surface with [mcp-vigil](https://github.com/ozgurcanyildiz/mcp-vigil) and fails on any finding. |

## Tools

| Tool | Kind | What it returns |
| --- | --- | --- |
| `host_status` | read | Uptime, load, memory, swap, disk usage per mount, temperatures, and plain-language warnings (for example "disk / is 93% full"). |
| `list_containers` | read | Visible containers with image, state, health text and ports. |
| `container_logs` | read | Recent lines (`lines`, `since_minutes`, `grep`), demultiplexed stdout/stderr, redacted. |
| `container_stats` | read | CPU %, memory (minus page cache) vs limit, network I/O, restart count, health, OOM-killed. |
| `container_events` | read | Crashes (with exit codes), OOM kills, restarts and failed health checks over the last 1–168 hours, per container and as a timeline. Events of containers outside the policy are dropped. |
| `check_endpoints` | read, network | Status code and latency of each URL in the policy. |
| `check_certificates` | read, network | Issuer and days to expiry for each host (ok at 14+ days). |
| `recent_activity` | read | The tail of the audit log. |
| `restart_container` | **write** | Restarts one allowlisted container after the user confirms. |

It also provides a `homelab://policy` resource (what this server may do) and a `triage`
prompt that walks the model through a diagnosis.

## Quick start

```bash
pip install git+https://github.com/ozgurcanyildiz/homelab-mcp
cp examples/homelab-mcp.toml ~/.config/homelab-mcp.toml   # edit the allowlists
homelab-mcp --policy ~/.config/homelab-mcp.toml --check     # validate and print the effective policy
```

### Use it from your laptop over SSH (recommended)

Nothing listens on the network; authentication is your SSH key. In Claude Desktop's or
Claude Code's MCP config:

```json
{
  "mcpServers": {
    "homelab": {
      "command": "ssh",
      "args": ["homelab.example.com", "homelab-mcp", "--policy", "~/.config/homelab-mcp.toml"]
    }
  }
}
```

The user on the server needs to be in the `docker` group, or point `docker.socket` at a
socket proxy.

### Run it in Docker, behind a socket proxy

[`examples/docker-compose.yml`](examples/docker-compose.yml) runs the server as a non-root,
read-only container with all capabilities dropped. It talks to
`tecnativa/docker-socket-proxy`, which only forwards the container endpoints, instead of
mounting `docker.sock`. HTTP mode has no built-in authentication, so put it behind a reverse
proxy that has one.

## Policy file

```toml
[docker]
socket = "/var/run/docker.sock"          # or "tcp://docker-proxy:2375"
containers = ["web-*", "chat", "mediamtx"]
restart = ["chat"]                       # [] = restart disabled

[endpoints]
site = "https://example.com/"

[certificates]
hosts = ["example.com"]

[host]
disks = ["/", "/srv"]

[limits]
max_log_lines = 300
calls_per_minute = 30

[audit]
path = "~/.local/state/homelab-mcp/audit.jsonl"
```

An audit record:

```json
{"time": "2026-12-15T21:04:11+00:00", "tool": "restart_container",
 "arguments": {"name": "chat", "reason": "websocket upgrades timing out"},
 "outcome": "ok", "duration_ms": 1432}
```

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest                     # 40 tests; Docker is a fake Engine API served over a real UNIX socket
ruff check . && ruff format --check .
docker build -t homelab-mcp .
```

The tests drive the real MCP server through the official client, including elicitation
accept/decline/unsupported, redaction of real-looking secrets, the audit log's file mode, and
rate limiting.

## Related projects

- [mcp-vigil](https://github.com/ozgurcanyildiz/mcp-vigil) scans MCP servers for tool poisoning
  and risky configs. This repository's CI runs it against its own tool surface.
- [mcp-gateway](https://github.com/ozgurcanyildiz/mcp-gateway) can sit in front of homelab-mcp and
  other servers. It relays the restart confirmation to the user and refuses forms that ask for
  passwords.

## License

MIT
