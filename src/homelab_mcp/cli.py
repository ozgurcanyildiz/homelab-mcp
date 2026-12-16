"""Entry point: ``homelab-mcp --policy homelab-mcp.toml`` (stdio) or ``--http`` for Streamable HTTP."""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

from . import __version__
from .config import PolicyError, load_policy
from .server import build_server


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="homelab-mcp", description="MCP server for checking a self-hosted server.")
    p.add_argument(
        "--policy",
        type=Path,
        default=os.environ.get("HOMELAB_MCP_POLICY"),
        help="policy TOML file (or $HOMELAB_MCP_POLICY). Without one, no container is visible.",
    )
    p.add_argument("--http", action="store_true", help="serve Streamable HTTP instead of stdio")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow --http on a non-loopback address (only behind an authenticating reverse proxy)",
    )
    p.add_argument("--check", action="store_true", help="validate the policy, print it and exit")
    p.add_argument("--version", action="version", version=f"homelab-mcp {__version__}")
    args = p.parse_args(argv)

    try:
        policy = load_policy(Path(args.policy) if args.policy else None)
    except PolicyError as exc:
        print(f"homelab-mcp: {exc}", file=sys.stderr)
        return 2

    if args.check:
        import json

        print(json.dumps(policy.summary(), indent=2))
        return 0

    server = build_server(policy)
    if args.http:
        try:
            loopback = ipaddress.ip_address(args.host).is_loopback
        except ValueError:
            loopback = args.host == "localhost"
        if not loopback and not args.allow_remote:
            print(
                "homelab-mcp: refusing to listen on a non-loopback address. This server has no built-in "
                "authentication; put it behind an authenticating reverse proxy or use stdio over SSH.",
                file=sys.stderr,
            )
            return 2
        server.run("streamable-http", host=args.host, port=args.port)
    else:
        server.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
