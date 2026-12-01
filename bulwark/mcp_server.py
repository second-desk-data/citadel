"""The Bulwark MCP server: defensive checks against ARTEX style
autonomous intrusion frameworks, as tools any agent can call.

Transport is MCP over stdio: newline delimited JSON-RPC 2.0,
implemented with the standard library only. Every tool is read
only. The web tools send plain GET requests with no payloads and
no credentials, and they report a weakness without using it. Run
them only against systems you own or are authorized to test.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .checks import (api_surface_check, console_exposure_check,
                     header_check, secret_scan, sourcemap_check,
                     token_config_check)
from .errors import BulwarkError
from .report import defense_report

PROTOCOL_VERSION = "2024-11-05"

_TARGET_SCHEMA = {
    "type": "object",
    "properties": {
        "target": {
            "type": "string",
            "description": "Full URL of the site or host to check, "
                           "for example https://example.com. Only "
                           "check systems you own or are "
                           "authorized to test.",
        }
    },
    "required": ["target"],
}

TOOLS = [
    {
        "name": "secret_scan",
        "description": (
            "Scan a site you own for hardcoded secrets in its "
            "public code: the page, its inline scripts, and its "
            "own script files. Reports the file, the pattern "
            "type, and a masked value. Full secret values are "
            "never returned. Read only."),
        "inputSchema": _TARGET_SCHEMA,
    },
    {
        "name": "sourcemap_check",
        "description": (
            "Check whether source maps for the target scripts "
            "are publicly reachable. A reachable source map "
            "hands anyone the original source code. Read only."),
        "inputSchema": _TARGET_SCHEMA,
    },
    {
        "name": "api_surface_check",
        "description": (
            "Inventory common API and exposure routes on the "
            "target with plain GET requests and report which "
            "ones answer with no authentication at all. "
            "Exposure file bodies are classified, never "
            "returned. Read only, no payloads."),
        "inputSchema": _TARGET_SCHEMA,
    },
    {
        "name": "header_check",
        "description": (
            "Report which standard security headers the target "
            "sends and which are missing, plus software version "
            "disclosure in Server style headers. Read only."),
        "inputSchema": _TARGET_SCHEMA,
    },
    {
        "name": "token_config_check",
        "description": (
            "Inspect one JSON Web Token or one JSON auth "
            "configuration you supply and report dangerous "
            "settings: alg none accepted, signature checks off, "
            "no expiry, very long lifetimes, short signing "
            "secrets. Inspection only. Nothing is verified "
            "against any service and nothing is sent anywhere."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "token_or_config": {
                    "type": "string",
                    "description": "One JWT, or one JSON "
                                   "configuration object as "
                                   "text.",
                }
            },
            "required": ["token_or_config"],
        },
    },
    {
        "name": "console_exposure_check",
        "description": (
            "Inventory check for an agent console exposed on a "
            "host you own. Probes the target address, a short "
            "list of common console ports, and the paths / and "
            "/console, looking for agent console page markers. "
            "Read only."),
        "inputSchema": _TARGET_SCHEMA,
    },
    {
        "name": "defense_report",
        "description": (
            "Run every Bulwark web check against the target "
            "and roll the findings into one report with a fix "
            "list ordered by the weakness list the FBI "
            "published for ARTEX style attacks. Optionally "
            "include one token or auth configuration for "
            "inspection in the same report."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": _TARGET_SCHEMA["properties"]["target"],
                "token_or_config": {
                    "type": "string",
                    "description": "Optional. One JWT or one "
                                   "JSON configuration object "
                                   "as text.",
                },
            },
            "required": ["target"],
        },
    },
]

_DISPATCH = {
    "secret_scan": lambda a: secret_scan(a["target"]),
    "sourcemap_check": lambda a: sourcemap_check(a["target"]),
    "api_surface_check": lambda a: api_surface_check(a["target"]),
    "header_check": lambda a: header_check(a["target"]),
    "token_config_check": lambda a: token_config_check(
        a["token_or_config"]),
    "console_exposure_check": lambda a: console_exposure_check(
        a["target"]),
    "defense_report": lambda a: defense_report(
        a["target"], a.get("token_or_config")),
}


class Server:
    """Tool dispatch, separated from the transport so tests can
    call tools directly."""

    def call(self, name, arguments):
        arguments = arguments or {}
        handler = _DISPATCH.get(name)
        if handler is None:
            raise BulwarkError("unknown tool: %s" % name)
        for tool in TOOLS:
            if tool["name"] == name:
                for required in tool["inputSchema"].get(
                        "required", []):
                    value = arguments.get(required)
                    if not isinstance(value, str) \
                            or not value.strip():
                        raise BulwarkError(
                            "argument '%s' (string) is required"
                            % required)
        try:
            return handler(arguments)
        except ValueError as exc:
            raise BulwarkError(str(exc))


def _tool_result(payload, is_error=False):
    return {"content": [{"type": "text",
                          "text": json.dumps(payload, indent=2)}],
            "isError": is_error}


def handle_message(message, server=None):
    """One JSON-RPC message in, one response out (None for
    notifications)."""
    if server is None:
        server = Server()
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600,
                          "message": "invalid request"}}
    method = message.get("method")
    msg_id = message.get("id")
    if method is None:
        return None
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "bulwark",
                           "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        try:
            payload = server.call(name, arguments)
            result = _tool_result(payload)
        except BulwarkError as exc:
            result = _tool_result({"error": exc.message},
                                  is_error=True)
        except Exception as exc:  # keep the transport alive
            result = _tool_result({"error": str(exc)},
                                  is_error=True)
    else:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601,
                          "message": "method not found: %s" % method}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


# Short alias matching the naming used by our other kits.
handle = handle_message


def serve_stdio(in_stream=None, out_stream=None):
    in_stream = in_stream or sys.stdin
    out_stream = out_stream or sys.stdout
    server = Server()
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        response = handle_message(message, server)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()
