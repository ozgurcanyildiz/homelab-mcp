"""Outside-in checks: is the service answering, and when does its certificate expire?"""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any

USER_AGENT = "homelab-mcp/0.1 (health check)"


def check_http(url: str, timeout: float = 8.0) -> dict[str, Any]:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(1024)
            status = resp.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"url": url, "ok": False, "error": str(reason)}
    ms = round((time.perf_counter() - t0) * 1000)
    return {"url": url, "ok": status < 500, "status": status, "latency_ms": ms}


def certificate_expiry(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=host) as tls,
        ):
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {"host": host, "ok": False, "error": f"certificate invalid: {exc.verify_message}"}
    except (OSError, ssl.SSLError) as exc:
        return {"host": host, "ok": False, "error": str(exc)}
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
    days = (not_after - datetime.now(UTC)).days
    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "?")
    return {
        "host": host,
        "ok": days >= 14,
        "expires": not_after.date().isoformat(),
        "days_left": days,
        "issuer": issuer,
    }
