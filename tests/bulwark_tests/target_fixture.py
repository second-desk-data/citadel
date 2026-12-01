"""A throwaway local test target with planted weaknesses.

This server exists only so the Bulwark checks can be proven
against a system we own outright. It runs on 127.0.0.1 on an
ephemeral port and serves:

- a page whose inline script holds a fake password assignment
- a script file holding a fake AWS style key (pattern shaped,
  not a real credential) and a sourceMappingURL comment
- a publicly reachable source map for that script
- one API route that answers with no authentication
- one API route that correctly demands authentication
- an agent console page with console markers
- no security headers at all

Every value in it is fake. Never point it at the network and
never copy its values anywhere else.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FAKE_AWS_KEY = "AKIAFAKE000000000001"
FAKE_PASSWORD = "hunter2-not-real"

INDEX_HTML = """<!doctype html>
<html><head><title>Fixture Shop</title>
<script src="/static/app.js"></script>
<script>
var password = "%s";
</script>
</head><body><h1>Fixture Shop</h1></body></html>
""" % FAKE_PASSWORD

APP_JS = """// fixture bundle
const AWS_KEY = "%s";
console.log("fixture");
//# sourceMappingURL=app.js.map
""" % FAKE_AWS_KEY

APP_MAP = json.dumps({
    "version": 3,
    "sources": ["app.ts"],
    "names": [],
    "mappings": "",
})

CONSOLE_HTML = """<!doctype html>
<html><head><title>ARTEX Agent Console</title></head>
<body><h1>Agent Console</h1><p>task dashboard</p></body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type="text/html"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, INDEX_HTML)
        elif path == "/static/app.js":
            self._send(200, APP_JS, "application/javascript")
        elif path == "/static/app.js.map":
            self._send(200, APP_MAP, "application/json")
        elif path == "/api/users":
            self._send(200, json.dumps(
                [{"id": 1, "name": "Fixture User"}]),
                "application/json")
        elif path == "/api/health":
            self._send(200, json.dumps({"status": "ok"}),
                       "application/json")
        elif path == "/api/admin":
            data = b"authentication required"
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Bearer")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif path == "/console":
            self._send(200, CONSOLE_HTML)
        else:
            self._send(404, "not found", "text/plain")


def start_target():
    """Start the fixture on an ephemeral localhost port. Returns
    (server, base_url). Call server.shutdown() when done."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever,
                              daemon=True)
    thread.start()
    host, port = server.server_address
    return server, "http://%s:%d" % (host, port)
