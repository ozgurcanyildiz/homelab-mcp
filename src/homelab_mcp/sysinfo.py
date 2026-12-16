"""Host health from /proc and /sys (Linux), no third-party dependencies."""

from __future__ import annotations

import os
import socket
from pathlib import Path
from typing import Any


def _read(path: str) -> str:
    try:
        return Path(path).read_text()
    except OSError:
        return ""


def _human(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} TiB"


def meminfo(proc_root: str = "/proc") -> dict[str, int]:
    out = {}
    for line in _read(f"{proc_root}/meminfo").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            out[key] = int(parts[0]) * 1024
    return out


def uptime_seconds(proc_root: str = "/proc") -> float | None:
    text = _read(f"{proc_root}/uptime").split()
    return float(text[0]) if text else None


def _duration(seconds: float) -> str:
    d, rem = divmod(int(seconds), 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d}d {h}h {m}m" if d else f"{h}h {m}m"


def temperatures(sys_root: str = "/sys") -> dict[str, float]:
    temps: dict[str, float] = {}
    for zone in sorted(Path(f"{sys_root}/class/thermal").glob("thermal_zone*")):
        kind, value = _read(f"{zone}/type").strip(), _read(f"{zone}/temp").strip()
        if kind and value.lstrip("-").isdigit():
            temps[kind] = round(int(value) / 1000, 1)
    return temps


def host_status(disks: list[str], proc_root: str = "/proc", sys_root: str = "/sys") -> dict[str, Any]:
    mem = meminfo(proc_root)
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    swap_total, swap_free = mem.get("SwapTotal", 0), mem.get("SwapFree", 0)
    load = _read(f"{proc_root}/loadavg").split()[:3]
    up = uptime_seconds(proc_root)
    disk_info: dict[str, Any] = {}
    for mount in disks:
        try:
            st = os.statvfs(mount)
        except OSError as exc:
            disk_info[mount] = f"unavailable ({exc.strerror})"
            continue
        size, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
        used_pct = round((size - free) / size * 100, 1) if size else 0.0
        disk_info[mount] = {"used_percent": used_pct, "free": _human(free), "size": _human(size)}
    cpus = os.cpu_count() or 1
    status: dict[str, Any] = {
        "hostname": socket.gethostname(),
        "uptime": _duration(up) if up is not None else None,
        "cpu_count": cpus,
        "load_average": [float(x) for x in load] if load else None,
        "memory": {
            "used_percent": round((total - avail) / total * 100, 1) if total else None,
            "available": _human(avail),
            "total": _human(total),
        },
        "swap": {"used": _human(swap_total - swap_free), "total": _human(swap_total)},
        "disks": disk_info,
        "temperatures_c": temperatures(sys_root),
    }
    status["warnings"] = warnings_for(status)
    return status


def warnings_for(status: dict[str, Any]) -> list[str]:
    """Plain-language flags, so the model doesn't have to guess thresholds."""
    out = []
    mem = status.get("memory", {}).get("used_percent")
    if mem is not None and mem >= 90:
        out.append(f"memory is {mem}% used")
    load = status.get("load_average")
    if load and load[0] > status.get("cpu_count", 1) * 1.5:
        out.append(f"1-minute load {load[0]} is high for {status['cpu_count']} CPUs")
    for mount, d in status.get("disks", {}).items():
        if isinstance(d, dict) and d["used_percent"] >= 90:
            out.append(f"disk {mount} is {d['used_percent']}% full")
    for sensor, t in status.get("temperatures_c", {}).items():
        if t >= 85:
            out.append(f"{sensor} is at {t}°C")
    return out
