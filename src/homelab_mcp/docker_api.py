"""A small Docker Engine API client over the UNIX socket, standard library only.

Only the handful of endpoints the server needs. Talking to the API directly (instead of
shelling out to ``docker``) means no shell, no argument injection and structured data.
"""

from __future__ import annotations

import http.client
import json
import socket
import struct
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode


class DockerError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"Docker API {status}: {message}")
        self.status = status


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


@dataclass
class Container:
    id: str
    name: str
    image: str
    state: str  # running, exited, restarting, ...
    status: str  # "Up 3 hours (healthy)"
    ports: list[str]


class DockerAPI:
    def __init__(self, socket_path: str = "/var/run/docker.sock", timeout: float = 15.0):
        self.socket_path = socket_path
        self.timeout = timeout

    # ── transport ──────────────────────────────────────────────────────────
    def _request(self, method: str, path: str, query: dict[str, Any] | None = None) -> tuple[int, bytes]:
        if query:
            path = f"{path}?{urlencode({k: v for k, v in query.items() if v is not None})}"
        if self.socket_path.startswith("tcp://"):
            # e.g. a read-only docker-socket-proxy on the same Docker network
            host, _, port = self.socket_path.removeprefix("tcp://").rstrip("/").partition(":")
            conn: http.client.HTTPConnection = http.client.HTTPConnection(host, int(port or 2375), timeout=self.timeout)
        else:
            conn = _UnixConnection(self.socket_path, self.timeout)
        try:
            conn.request(method, path, headers={"Host": "docker"})
            resp = conn.getresponse()
            return resp.status, resp.read()
        except FileNotFoundError as exc:
            raise DockerError(0, f"socket {self.socket_path} not found; is Docker running?") from exc
        except ConnectionRefusedError as exc:
            raise DockerError(0, f"connection to {self.socket_path} refused") from exc
        except PermissionError as exc:
            raise DockerError(0, f"no permission to use {self.socket_path}") from exc
        finally:
            conn.close()

    def _json(self, method: str, path: str, query: dict[str, Any] | None = None) -> Any:
        status, body = self._request(method, path, query)
        if status >= 400:
            try:
                message = json.loads(body).get("message", body.decode(errors="replace"))
            except ValueError:
                message = body.decode(errors="replace")
            raise DockerError(status, message.strip())
        return json.loads(body) if body else None

    # ── endpoints ──────────────────────────────────────────────────────────
    def list_containers(self, include_stopped: bool = False) -> list[Container]:
        data = self._json("GET", "/containers/json", {"all": "1" if include_stopped else "0"})
        out = []
        for c in data:
            ports = sorted(
                {
                    f"{p.get('PublicPort')}->{p.get('PrivatePort')}/{p.get('Type')}"
                    if p.get("PublicPort")
                    else f"{p.get('PrivatePort')}/{p.get('Type')}"
                    for p in c.get("Ports") or []
                }
            )
            out.append(
                Container(
                    id=c["Id"][:12],
                    name=(c.get("Names") or ["/?"])[0].lstrip("/"),
                    image=c.get("Image", ""),
                    state=c.get("State", ""),
                    status=c.get("Status", ""),
                    ports=ports,
                )
            )
        return out

    def inspect(self, name: str) -> dict[str, Any]:
        return self._json("GET", f"/containers/{quote(name, safe='')}/json")

    def logs(self, name: str, tail: int = 100, since: int | None = None, tty: bool = False) -> str:
        status, body = self._request(
            "GET",
            f"/containers/{quote(name, safe='')}/logs",
            {
                "stdout": "1",
                "stderr": "1",
                "tail": str(tail),
                "since": since,
                "timestamps": "1",
            },
        )
        if status >= 400:
            raise DockerError(status, body.decode(errors="replace"))
        return body.decode(errors="replace") if tty else demultiplex(body)

    def stats(self, name: str) -> dict[str, Any]:
        return self._json("GET", f"/containers/{quote(name, safe='')}/stats", {"stream": "false"})

    def events(self, since: int, until: int, kinds: list[str]) -> list[dict[str, Any]]:
        """Container events between two Unix times. With ``until`` set the stream ends on its own."""
        filters = json.dumps({"type": ["container"], "event": kinds})
        status, body = self._request("GET", "/events", {"since": str(since), "until": str(until), "filters": filters})
        if status >= 400:
            raise DockerError(status, body.decode(errors="replace"))
        out = []
        for line in body.splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out

    def restart(self, name: str, timeout: int = 10) -> None:
        self._json("POST", f"/containers/{quote(name, safe='')}/restart", {"t": str(timeout)})


def demultiplex(raw: bytes) -> str:
    """Docker's non-TTY log stream: frames of [stream:1][0:3][size:4 big-endian][payload]."""
    out = []
    i = 0
    while i + 8 <= len(raw):
        stream, size = raw[i], struct.unpack(">I", raw[i + 4 : i + 8])[0]
        if stream not in (0, 1, 2):  # not multiplexed after all
            return raw.decode(errors="replace")
        payload = raw[i + 8 : i + 8 + size].decode(errors="replace")
        out.append(payload if stream != 2 else "".join(f"[stderr] {ln}\n" for ln in payload.splitlines()))
        i += 8 + size
    return "".join(out)


def cpu_percent(stats: dict[str, Any]) -> float | None:
    cpu, pre = stats.get("cpu_stats") or {}, stats.get("precpu_stats") or {}
    try:
        cpu_delta = cpu["cpu_usage"]["total_usage"] - pre["cpu_usage"]["total_usage"]
        sys_delta = cpu["system_cpu_usage"] - pre["system_cpu_usage"]
    except (KeyError, TypeError):
        return None
    cpus = cpu.get("online_cpus") or len(cpu.get("cpu_usage", {}).get("percpu_usage") or []) or 1
    return round(cpu_delta / sys_delta * cpus * 100, 1) if sys_delta > 0 else 0.0
