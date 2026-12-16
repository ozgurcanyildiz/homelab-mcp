"""A tiny fake Docker Engine API on a UNIX socket, speaking real HTTP, for tests."""

from __future__ import annotations

import json
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

CONTAINERS = {
    "web-site": {
        "image": "nginx:1.27",
        "state": "running",
        "status": "Up 3 days (healthy)",
        "tty": False,
        "logs": [
            (1, "GET / 200\n"),
            (2, "warn: slow upstream\n"),
            (1, "connecting to postgres://app:hunter2secret@db:5432/app\n"),
            (1, "auth ok token=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"),
        ],
    },
    "chat": {
        "image": "chat:2.1",
        "state": "running",
        "status": "Up 5 hours",
        "tty": True,
        "logs": [(1, "server started on :8080\n"), (1, "Authorization: Bearer abcdef0123456789xyz\n")],
    },
    "secret-vault": {"image": "vault:1.17", "state": "running", "status": "Up 9 days", "tty": False, "logs": []},
    "old-job": {"image": "job:1", "state": "exited", "status": "Exited (0) 2 days ago", "tty": False, "logs": []},
}


class _Handler(BaseHTTPRequestHandler):
    server: _FakeServer

    def log_message(self, *args):  # keep test output clean
        pass

    def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode())

    def _container(self, parts: list[str]):
        name = parts[1] if len(parts) > 1 else ""
        c = CONTAINERS.get(name)
        if c is None:
            self._json(404, {"message": f"No such container: {name}"})
        return name, c

    def do_GET(self):
        url = urlsplit(self.path)
        parts = url.path.strip("/").split("/")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        self.server.requests.append(("GET", url.path, query))
        if url.path == "/containers/json":
            show_all = query.get("all") == "1"
            items = [
                {
                    "Id": f"{name:0<64}",
                    "Names": [f"/{name}"],
                    "Image": c["image"],
                    "State": c["state"],
                    "Status": c["status"],
                    "Ports": [{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
                }
                for name, c in CONTAINERS.items()
                if show_all or c["state"] == "running"
            ]
            return self._json(200, items)
        if url.path == "/events":
            assert "until" in query, "events without until would stream forever"
            events = [
                (1765850000, "web-site", "die", "137"),
                (1765850001, "web-site", "oom", None),
                (1765850002, "web-site", "restart", None),
                (1765850100, "chat", "health_status: unhealthy", None),
                (1765850200, "chat", "health_status: healthy", None),
                (1765850300, "secret-vault", "die", "1"),
            ]
            lines = [
                json.dumps(
                    {
                        "Type": "container",
                        "Action": act,
                        "time": t,
                        "Actor": {"Attributes": {"name": n, **({"exitCode": code} if code else {})}},
                    }
                )
                for t, n, act, code in events
            ]
            return self._send(200, ("\n".join(lines) + "\n").encode())
        name, c = self._container(parts)
        if c is None:
            return None
        action = parts[2] if len(parts) > 2 else ""
        if action == "json":
            return self._json(
                200,
                {
                    "Config": {"Tty": c["tty"]},
                    "RestartCount": self.server.restarts.get(name, 0),
                    "State": {
                        "Status": c["state"],
                        "StartedAt": "2026-12-15T10:00:00Z",
                        "OOMKilled": False,
                        "Health": {"Status": "healthy"},
                    },
                },
            )
        if action == "logs":
            tail = int(query.get("tail", "100"))
            frames = c["logs"][-tail:]
            if c["tty"]:
                return self._send(200, "".join(text for _, text in frames).encode(), "text/plain")
            raw = b"".join(
                bytes([stream, 0, 0, 0]) + struct.pack(">I", len(t.encode())) + t.encode() for stream, t in frames
            )
            return self._send(200, raw, "application/vnd.docker.multiplexed-stream")
        if action == "stats":
            return self._json(
                200,
                {
                    "cpu_stats": {
                        "cpu_usage": {"total_usage": 2_000_000},
                        "system_cpu_usage": 20_000_000,
                        "online_cpus": 4,
                    },
                    "precpu_stats": {"cpu_usage": {"total_usage": 1_000_000}, "system_cpu_usage": 10_000_000},
                    "memory_stats": {
                        "usage": 300 * 2**20,
                        "limit": 1024 * 2**20,
                        "stats": {"inactive_file": 44 * 2**20},
                    },
                    "networks": {"eth0": {"rx_bytes": 2**20, "tx_bytes": 2 * 2**20}},
                },
            )
        return self._json(404, {"message": "page not found"})

    def do_POST(self):
        url = urlsplit(self.path)
        parts = url.path.strip("/").split("/")
        self.server.requests.append(("POST", url.path, {}))
        name, c = self._container(parts)
        if c is None:
            return None
        if len(parts) > 2 and parts[2] == "restart":
            self.server.restarts[name] = self.server.restarts.get(name, 0) + 1
            return self._send(204, b"")
        return self._json(404, {"message": "page not found"})


class _FakeServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str):
        super().__init__(path, _Handler)
        self.requests: list[tuple[str, str, dict]] = []
        self.restarts: dict[str, int] = {}


class FakeDocker:
    def __init__(self, path: str):
        self.path = path
        self.server = _FakeServer(path)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _FakeServer:
        self.thread.start()
        return self.server

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()
