import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import canary_gen
import canary_listener


class TestGenerator(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.out = Path(self.td.name) / "set"
        self.manifest = canary_gen.generate(self.out)

    def tearDown(self):
        self.td.cleanup()

    def test_files_written(self):
        for name in ("decoys.json", "fake.env",
                     "decoy_credentials.json", "decoy_routes.txt"):
            self.assertTrue((self.out / name).exists(), name)

    def test_manifest_shape(self):
        self.assertEqual(len(self.manifest["decoys"]), 5)
        self.assertEqual(len(self.manifest["routes"]), 5)
        ids = [d["id"] for d in self.manifest["decoys"]]
        self.assertEqual(len(set(ids)), 5)

    def test_values_unique_per_run(self):
        other = canary_gen.build_decoys()
        mine = {d["value"] for d in self.manifest["decoys"]}
        theirs = {d["value"] for d in other["decoys"]}
        self.assertFalse(mine & theirs)

    def test_env_contains_decoys(self):
        env = (self.out / "fake.env").read_text()
        for decoy in self.manifest["decoys"]:
            if decoy["id"] in ("aws-key-1", "api-token-1",
                               "db-password-1", "bearer-1"):
                self.assertIn(decoy["value"], env)

    def test_routes_file_matches_manifest(self):
        routes = (self.out / "decoy_routes.txt").read_text(
            ).splitlines()
        self.assertEqual(routes, self.manifest["routes"])


class TestScan(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.manifest = canary_gen.generate(self.dir / "set")
        self.alerts = self.dir / "alerts.log"

    def tearDown(self):
        self.td.cleanup()

    def test_scan_finds_decoy_value_masked(self):
        decoy = self.manifest["decoys"][0]
        log = self.dir / "access.log"
        log.write_text(
            '10.0.0.1 - - "GET / HTTP/1.1" 200\n'
            '10.0.0.9 - - "GET /x HTTP/1.1" 403 key=%s\n'
            % decoy["value"])
        total = canary_listener.scan_logs(
            self.manifest, [str(log)], str(self.alerts))
        self.assertEqual(total, 1)
        lines = self.alerts.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        record = json.loads(lines[0])
        self.assertEqual(record["decoy_id"], decoy["id"])
        self.assertNotIn(decoy["value"], lines[0])

    def test_scan_clean_log_quiet(self):
        log = self.dir / "clean.log"
        log.write_text('10.0.0.1 - - "GET / HTTP/1.1" 200\n')
        total = canary_listener.scan_logs(
            self.manifest, [str(log)], str(self.alerts))
        self.assertEqual(total, 0)
        self.assertFalse(self.alerts.exists())

    def test_route_matching(self):
        self.assertEqual(
            canary_listener.find_decoy_route(
                self.manifest, "/api/v1/debug?x=1"),
            "/api/v1/debug")
        self.assertEqual(
            canary_listener.find_decoy_route(
                self.manifest, "/api/users"), "")


class TestListener(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)
        self.manifest = canary_gen.generate(self.dir / "set")
        self.alerts = self.dir / "alerts.log"
        self.server = canary_listener.serve(
            self.manifest, 0, str(self.alerts))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.td.cleanup()

    def _get(self, path):
        req = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.port, path))
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            return exc.code
        return 200

    def test_decoy_route_hit_alerts(self):
        code = self._get("/api/internal/admin")
        self.assertEqual(code, 404)
        records = [json.loads(ln) for ln in
                   self.alerts.read_text().splitlines()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["type"], "decoy_route_hit")
        self.assertEqual(records[0]["route"],
                         "/api/internal/admin")

    def test_normal_path_no_alert(self):
        self._get("/some/ordinary/page")
        self.assertFalse(self.alerts.exists())

    def test_decoy_value_in_query_alerts(self):
        decoy = self.manifest["decoys"][1]
        self._get("/login?token=" + decoy["value"])
        records = [json.loads(ln) for ln in
                   self.alerts.read_text().splitlines()]
        self.assertTrue(any(r["type"] == "decoy_value_seen"
                            for r in records))


if __name__ == "__main__":
    unittest.main()
