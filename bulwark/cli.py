"""Command line entry point. With no arguments the MCP server
runs on stdio. With a tool name, one check runs once and its
result prints as JSON.

Examples:
    python3 -m bulwark
    python3 -m bulwark secret_scan https://example.com
    python3 -m bulwark defense_report https://example.com
    python3 -m bulwark token_config_check eyJhbGciOi...
"""

from __future__ import annotations

import argparse
import json
import sys

from .errors import BulwarkError
from .mcp_server import Server, serve_stdio

_TARGET_TOOLS = ("secret_scan", "sourcemap_check",
                 "api_surface_check", "header_check",
                 "console_exposure_check", "defense_report")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="bulwark",
        description="Defensive checks against ARTEX style "
                    "autonomous intrusion frameworks. Read only. "
                    "Run only against systems you own or are "
                    "authorized to test.")
    parser.add_argument("tool", nargs="?",
                        choices=list(_TARGET_TOOLS)
                        + ["token_config_check"],
                        help="One check to run. Omit to start "
                             "the MCP server on stdio.")
    parser.add_argument("value", nargs="?",
                        help="Target URL, or the token or "
                             "configuration for token_config_check.")
    parser.add_argument("--token", default=None,
                        help="For defense_report: one token or "
                             "JSON configuration to inspect in "
                             "the same report.")
    args = parser.parse_args(argv)
    if args.tool is None:
        serve_stdio()
        return 0
    if not args.value:
        parser.error("value is required when a tool is named")
    server = Server()
    if args.tool == "token_config_check":
        arguments = {"token_or_config": args.value}
    else:
        arguments = {"target": args.value}
        if args.tool == "defense_report" and args.token:
            arguments["token_or_config"] = args.token
    try:
        result = server.call(args.tool, arguments)
    except BulwarkError as exc:
        print(json.dumps({"error": exc.message}, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
