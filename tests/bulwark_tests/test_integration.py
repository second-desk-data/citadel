"""End to end proof: run the real checks, over real local HTTP,
against the throwaway fixture target with planted weaknesses.
Nothing outside 127.0.0.1 is touched."""

import json
import unittest

from bulwark.checks import (api_surface_check,
                            console_exposure_check, header_check,
                            secret_scan, sourcemap_check)
from bulwark.report import defense_report

from .target_fixture import FAKE_AWS_KEY, FAKE_PASSWORD, start_target


class TestAgainstFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start_target()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_secret_scan_finds_planted_secrets_masked(self):
        out = secret_scan(self.base)
        patterns = {(f["detail"], f["severity"])
                    for f in out["findings"]}
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("app.js" in t for t in titles))
        blob = json.dumps(out)
        self.assertNotIn(FAKE_AWS_KEY, blob)
        self.assertNotIn(FAKE_PASSWORD, blob)
        self.assertIn("aws_access_key_id", blob)

    def test_sourcemap_reachable(self):
        out = sourcemap_check(self.base)
        scripts = out["details"]["scripts"]
        self.assertTrue(any(s["map_reachable"] for s in scripts))

    def test_api_surface_contrast(self):
        out = api_surface_check(self.base)
        routes = {r["route"]: r for r in out["details"]["routes"]}
        self.assertTrue(routes["/api/users"]["answers_without_auth"])
        self.assertTrue(routes["/api/admin"]["auth_required"])
        self.assertFalse(routes["/.env"]["answers_without_auth"])

    def test_headers_all_missing(self):
        out = header_check(self.base)
        self.assertGreaterEqual(len(out["findings"]), 5)

    def test_console_found(self):
        out = console_exposure_check(self.base)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("console" in t.lower()
                            for t in titles))

    def test_defense_report_order_and_masking(self):
        out = defense_report(self.base)
        self.assertGreater(out["summary"]["total_findings"], 5)
        first = out["findings"][0]
        self.assertEqual(first["check"], "secret_scan")
        checks_in_order = []
        for finding in out["findings"]:
            if finding["check"] not in checks_in_order:
                checks_in_order.append(finding["check"])
        self.assertEqual(checks_in_order[0], "secret_scan")
        self.assertIn("api_surface_check", checks_in_order)
        blob = json.dumps(out)
        self.assertNotIn(FAKE_AWS_KEY, blob)
        self.assertNotIn(FAKE_PASSWORD, blob)
        self.assertTrue(out["fix_list"])


if __name__ == "__main__":
    unittest.main()
