"""Canary listener and log scanner.

Two ways to hear a trap go off, both watching only for the decoy
values and decoy routes from your own decoys.json manifest.

Listener mode runs a small web server. Plant the decoy routes on
it, or run it on an address your real application does not use,
and it answers every request with a plain 404 while watching
each request line, header, query, and body for a decoy route hit
or a decoy value. A hit writes one alert line to the alert file
and prints a warning.

Scan mode reads log files you already have, web server logs,
application logs, auth logs, and reports every line that
contains one of your decoy values. This is the mode that catches
a stolen decoy credential being used against the real service.

Alerts never contain the full decoy value. They name the decoy
id and kind and show a masked value, because alert files get
read in a hurry and forwarded around.

Usage:
    python3 canary_listener.py serve decoys.json 8899 alerts.log
    python3 canary_listener.py scan decoys.json alerts.log access.log app.log
"""

from __future__ import annotations

import datetime
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def load_manifest(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if "decoys" not in data or "routes" not in data:
        raise ValueError("manifest is missing decoys or routes")
    return data


def _mask(value):
    if len(value) <= 6:
        return "*** (length %d)" % len(value)
    return "%s***%s (length %d)" % (value[:3], value[-2:],
                                    len(value))


def _now():
    return datetime.datetime.now(
        datetime.timezone.utc).isoformat()


def write_alert(alert_path, record):
    """Append one alert record as a JSON line and print it."""
    record = dict(record)
    record.setdefault("time", _now())
    line = json.dumps(record)
    if alert_path:
        with open(alert_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    print("CANARY ALERT: %s" % line, flush=True)
    return record


def find_decoy_values(manifest, text):
    """Return the decoy entries whose value appears in text."""
    hits = []
    for decoy in manifest["decoys"]:
        if decoy["value"] and decoy["value"] in text:
            hits.append(decoy)
    return hits


def find_decoy_route(manifest, path):
    """Return the decoy route a request path matches, if any."""
    clean = path.split("?", 1)[0]
    for route in manifest["routes"]:
        if clean == route or clean.startswith(route + "/"):
            return route
    return ""


def check_text(manifest, text, source, alert_path):
    """Check one blob of text (a log line, a request) for decoy
    values. Writes one alert per decoy found. Returns the list
    of alert records written."""
    written = []
    for decoy in find_decoy_values(manifest, text):
        written.append(write_alert(alert_path, {
            "type": "decoy_value_seen",
            "decoy_id": decoy["id"],
            "kind": decoy["kind"],
            "value": _mask(decoy["value"]),
            "source": source,
        }))
    return written


def scan_logs(manifest, log_paths, alert_path):
    """Scan log files for decoy values. Returns the number of
    alerts written."""
    total = 0
    for log_path in log_paths:
        with open(log_path, "r", encoding="utf-8",
                  errors="replace") as handle:
            for number, line in enumerate(handle, start=1):
                written = check_text(
                    manifest, line,
                    "%s line %d" % (log_path, number), alert_path)
                total += len(written)
    return total


def make_handler(manifest, alert_path):
    class CanaryHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _watch(self):
            route = find_decoy_route(manifest, self.path)
            if route:
                write_alert(alert_path, {
                    "type": "decoy_route_hit",
                    "route": route,
                    "method": self.command,
                    "path": self.path,
                    "source": "listener",
                    "client": self.client_address[0],
                })
            length = int(self.headers.get("Content-Length")
                         or 0)
            body = self.rfile.read(length).decode(
                "utf-8", errors="replace") if length else ""
            blob = "\n".join([self.path,
                              str(self.headers), body])
            check_text(manifest, blob,
                       "listener request %s" % self.path,
                       alert_path)
            data = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _watch
        do_POST = _watch
        do_PUT = _watch
        do_DELETE = _watch
        do_HEAD = _watch

    return CanaryHandler


def serve(manifest, port, alert_path, host="127.0.0.1"):
    server = ThreadingHTTPServer(
        (host, port), make_handler(manifest, alert_path))
    print("Canary listener on %s:%d, watching %d decoy values "
          "and %d decoy routes. Alerts to %s"
          % (host, port, len(manifest["decoys"]),
             len(manifest["routes"]), alert_path), flush=True)
    return server


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) >= 2 and argv[0] == "scan" and len(argv) >= 4:
        manifest = load_manifest(argv[1])
        total = scan_logs(manifest, argv[3:], argv[2])
        print("Scan complete. %d alert(s) written." % total)
        return 0
    if len(argv) == 4 and argv[0] == "serve":
        manifest = load_manifest(argv[1])
        server = serve(manifest, int(argv[2]), argv[3])
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0
    print("usage:")
    print("  python3 canary_listener.py serve decoys.json "
          "PORT alerts.log")
    print("  python3 canary_listener.py scan decoys.json "
          "alerts.log LOGFILE [LOGFILE ...]")
    return 2


if __name__ == "__main__":
    sys.exit(main())
