"""Tests for the Second Desk Citadel combined layers: pin and
watch, continuous recheck, canary status, and the combined
full_assessment verdict, including a real stdio session
against mcp_server.py.

RECREATED Dec 1, 2026, from the TEST-EVIDENCE.md record after
the original tests/test_citadel.py was lost in the December 1
deletion sweeps. The behaviors, counts, and strings asserted
here are the ones that record describes, grounded in the
rebuilt mcp_server.py and the surviving component packages.
The fixture package is built fresh in a temp folder with the
same shape as the recorded one (same files, same planted
lines), so the recheck test can edit it without ever touching
the fixtures on disk.

Run with: python3 -m unittest discover -s tests -p "test_citadel.py"
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SERVER_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SERVER_DIR))
sys.path.insert(0, str(TESTS_DIR))

import target_fixture  # noqa: E402
from mcp_server import (canary_status_impl,  # noqa: E402
                        full_assessment_impl, pin_snapshot_impl,
                        pin_verify_impl, recheck_impl)

# The planted fixture values, shared with the Trust suite.
FIXTURE_TOKEN_VALUE = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
FIXTURE_PASSWORD_VALUE = "fixture-password-not-real"

SECRET_PY = '''"""Fixture file with planted secret shaped strings.

Both values below are fakes written for the test. The audit must
find them by kind and key name and must never print either value.
"""

API_TOKEN = "%s"
password = "%s"
''' % (FIXTURE_TOKEN_VALUE, FIXTURE_PASSWORD_VALUE)

SECRET_PY_FIXED = '''"""Fixture file with the secrets moved out.

The values are read from the environment instead of sitting
in the code, which is the fix the recheck diff must name.
"""

import os

API_TOKEN = os.environ.get("API_TOKEN", "")
password = os.environ.get("FIXTURE_PASSWORD", "")
'''

NET_PY = '''"""Fixture file with planted network code. Never run by the audit."""

import socket


def phone_home():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    return sock


def fetch_update(requests):
    return requests.get("https://example.invalid/update")
'''

SETUP_PY = '"""Fixture install script. Its name alone is the finding."""\n'

RUN_SH = '#!/bin/sh\necho "fixture executable, never run by the audit"\n'


def build_fixture_package(root):
    """Write the recorded fixture package: a secret shaped
    string file (token on line 7, assignment on line 8), an
    install script, network code (lines 3, 7, and 12), and an
    executable."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / "secret.py").write_text(SECRET_PY, encoding="utf-8")
    (root / "net.py").write_text(NET_PY, encoding="utf-8")
    (root / "setup.py").write_text(SETUP_PY, encoding="utf-8")
    (root / "run.sh").write_text(RUN_SH, encoding="utf-8")
    return root


def build_pin_tree(root):
    """The three file tree the pin evidence was recorded
    against: a README, a source file under src/, and one more
    file that stays unchanged through the edit round."""
    root = Path(root)
    (root / "src").mkdir(parents=True)
    (root / "README.md").write_text("# Fixture tool\n",
                                    encoding="utf-8")
    (root / "src" / "engine.py").write_text(
        "def main():\n    return 1\n", encoding="utf-8")
    (root / "src" / "util.py").write_text(
        "def helper():\n    return 2\n", encoding="utf-8")
    return root


class PinTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tree = build_pin_tree(Path(self._tmp.name) / "tool")

    def test_pin_snapshot_counts_files(self):
        manifest = pin_snapshot_impl(str(self.tree))
        self.assertEqual(manifest["format"], "citadel-pin/1")
        self.assertEqual(manifest["file_count"], 3)
        self.assertEqual(sorted(manifest["files"]),
                         ["README.md", "src/engine.py",
                          "src/util.py"])
        self.assertIsNone(manifest["signature"])

    def test_pin_verify_intact_tree(self):
        manifest = pin_snapshot_impl(str(self.tree))
        result = pin_verify_impl(str(self.tree), manifest=manifest)
        self.assertEqual(result["status"], "INTACT")
        self.assertEqual(result["added"], [])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["unchanged_count"], 3)
        self.assertTrue(result["tree_digest_matches"])
        self.assertTrue(result["signature_matches"])

    def test_pin_verify_names_changes(self):
        manifest = pin_snapshot_impl(str(self.tree))
        (self.tree / "src" / "engine.py").write_text(
            "def main():\n    return 99\n", encoding="utf-8")
        (self.tree / "extra.py").write_text("X = 1\n",
                                            encoding="utf-8")
        (self.tree / "README.md").unlink()
        result = pin_verify_impl(str(self.tree), manifest=manifest)
        self.assertEqual(result["status"], "CHANGED")
        self.assertEqual(result["changed"], ["src/engine.py"])
        self.assertEqual(result["added"], ["extra.py"])
        self.assertEqual(result["removed"], ["README.md"])
        self.assertEqual(result["unchanged_count"], 1)

    def test_pin_verify_rejects_tampered_manifest(self):
        manifest = pin_snapshot_impl(str(self.tree))
        tampered = json.loads(json.dumps(manifest))
        tampered["files"]["src/engine.py"]["sha256"] = "0" * 64
        result = pin_verify_impl(str(self.tree), manifest=tampered)
        self.assertEqual(result["status"], "MANIFEST_NOT_TRUSTED")
        self.assertFalse(result["tree_digest_matches"])

    def test_pin_hmac_signature(self):
        with mock.patch.dict(os.environ,
                             {"CITADEL_PIN_KEY": "pin-key-one"}):
            manifest = pin_snapshot_impl(str(self.tree))
            self.assertTrue(manifest["signature"])
            result = pin_verify_impl(str(self.tree),
                                     manifest=manifest)
            self.assertTrue(result["signature_matches"])
            self.assertEqual(result["status"], "INTACT")
        with mock.patch.dict(os.environ,
                             {"CITADEL_PIN_KEY": "pin-key-two"}):
            result = pin_verify_impl(str(self.tree),
                                     manifest=manifest)
            self.assertFalse(result["signature_matches"])
            self.assertEqual(result["status"],
                             "MANIFEST_NOT_TRUSTED")


class RecheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        base = Path(cls._tmp.name)
        cls.package = build_fixture_package(base / "badpkg")
        cls.reports = base / "reports"
        args = {"reports_folder": str(cls.reports),
                "folder": str(cls.package)}
        cls.run1 = recheck_impl(args)
        (cls.package / "secret.py").write_text(
            SECRET_PY_FIXED, encoding="utf-8")
        cls.run2 = recheck_impl(args)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_recheck_first_run(self):
        self.assertTrue(self.run1["first_run"])
        self.assertEqual(self.run1["verdict_level"],
                         "action_needed")
        self.assertEqual(self.run1["total_findings"], 7)

    def test_recheck_diff_after_fix(self):
        self.assertFalse(self.run2["first_run"])
        self.assertEqual(self.run2["diff_counts"],
                         {"fixed": 2, "new": 0, "still_open": 5})
        fixed = {f["title"] for f in self.run2["diff"]["fixed"]}
        self.assertEqual(fixed, {
            "Secret shaped string: GitHub token in secret.py "
            "line 7",
            "Secret shaped string: secret assigned in code in "
            "secret.py line 8",
        })
        still_open = {f["title"]
                      for f in self.run2["diff"]["still_open"]}
        self.assertIn("Executable file in the package: run.sh",
                      still_open)
        self.assertIn("Install or setup script: setup.py",
                      still_open)
        self.assertIn(
            "Code opens network connections: net.py line 12 "
            "(requests call)", still_open)
        self.assertIn(
            "Code opens network connections: net.py line 3 "
            "(socket module)", still_open)
        self.assertEqual(self.run2["diff"]["new"], [])


class CanaryStatusTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def test_canary_status_folds_log(self):
        records = [
            {"time": "2026-12-01T09:15:00Z",
             "type": "decoy_value_seen", "decoy_id": "decoy-alpha",
             "kind": "credential", "source": "127.0.0.1"},
            {"time": "2026-12-01T09:20:00Z",
             "type": "decoy_value_seen", "decoy_id": "decoy-beta",
             "kind": "credential", "source": "127.0.0.1"},
            {"time": "2026-12-01T09:45:00Z",
             "type": "decoy_value_seen", "decoy_id": "decoy-alpha",
             "kind": "credential", "source": "127.0.0.1"},
        ]
        log = self.base / "alerts.log"
        log.write_text("".join(json.dumps(r) + "\n"
                               for r in records), encoding="utf-8")
        status = canary_status_impl(str(log))
        self.assertTrue(status["log_found"])
        self.assertEqual(status["total_touches"], 3)
        self.assertEqual(status["distinct_decoys_touched"], 2)
        by_decoy = {d["decoy"]: d for d in status["decoys"]}
        self.assertEqual(by_decoy["decoy-alpha"]["touches"], 2)
        self.assertEqual(by_decoy["decoy-alpha"]["first_seen"],
                         "2026-12-01T09:15:00Z")
        self.assertEqual(by_decoy["decoy-alpha"]["last_seen"],
                         "2026-12-01T09:45:00Z")
        self.assertEqual(by_decoy["decoy-beta"]["touches"], 1)

    def test_canary_status_missing_log(self):
        status = canary_status_impl(str(self.base / "nope.log"))
        self.assertFalse(status["log_found"])
        self.assertEqual(status["total_touches"], 0)
        self.assertEqual(status["distinct_decoys_touched"], 0)
        self.assertEqual(status["decoys"], [])


class CombinedAssessmentTests(unittest.TestCase):
    """The transport proof and the combined verdict. The
    fixture package here is in its post fix state (the secrets
    already moved to the environment), which is the state the
    recorded combined counts were taken against: the folder
    contributes no high findings, so the combined summary is
    the surface report's thirteen plus the folder's five."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        base = Path(cls._tmp.name)
        cls.package = build_fixture_package(base / "badpkg")
        (cls.package / "secret.py").write_text(
            SECRET_PY_FIXED, encoding="utf-8")
        cls.server, cls.base_url = target_fixture.start_target()
        cls.addClassCleanup(cls.server.shutdown)
        cls.addClassCleanup(cls._tmp.cleanup)
        call = {"folder": str(cls.package), "site": cls.base_url}
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "citadel-tests",
                                       "version": "1.0"}}},
            {"jsonrpc": "2.0",
             "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "full_assessment",
                        "arguments": call}},
        ]
        proc = subprocess.run(
            [sys.executable, str(SERVER_DIR / "mcp_server.py")],
            input="".join(json.dumps(m) + "\n" for m in messages),
            capture_output=True, text=True, timeout=300,
            cwd=str(SERVER_DIR))
        cls.stderr = proc.stderr
        responses = {}
        for line in proc.stdout.splitlines():
            if line.strip():
                msg = json.loads(line)
                if msg.get("id") is not None:
                    responses[msg["id"]] = msg
        cls.tools = responses[2]["result"]["tools"]
        content = responses[3]["result"]["content"][0]["text"]
        cls.assessment = json.loads(content)

    def test_stdio_session_lists_all_18_tools(self):
        self.assertIn(
            "Second Desk Citadel MCP server: 18 tools, "
            "transport=stdio", self.stderr)
        self.assertEqual(len(self.tools), 18)
        names = {t["name"] for t in self.tools}
        self.assertIn("full_assessment", names)
        self.assertIn("pin_verify", names)
        self.assertIn("recheck", names)
        self.assertIn("canary_status", names)

    def test_full_assessment_verdict_and_secret_leak_check(self):
        result = self.assessment
        self.assertEqual(result["verdict_level"], "action_needed")
        self.assertEqual(
            result["verdict"],
            "Concerns found. Read the findings before you rely "
            "on this target.")
        self.assertEqual(result["layers_run"],
                         ["install_gate", "surface"])
        self.assertEqual(result["summary"]["total_findings"], 18)
        self.assertEqual(result["summary"]["by_severity"],
                         {"high": 2, "medium": 9, "low": 7})
        surface = [f for f in result["findings"]
                   if f["layer"] == "surface"]
        surface_titles = {(f["severity"], f["check"])
                          for f in surface}
        self.assertIn(("high", "console_exposure_check"),
                      surface_titles)
        self.assertIn(("high", "secret_scan"), surface_titles)
        self.assertIn(("medium", "header_check"), surface_titles)
        blob = json.dumps(result)
        self.assertNotIn(target_fixture.FAKE_AWS_KEY, blob)
        self.assertNotIn(target_fixture.FAKE_PASSWORD, blob)
        self.assertNotIn(FIXTURE_TOKEN_VALUE, blob)
        self.assertNotIn(FIXTURE_PASSWORD_VALUE, blob)

    def test_full_assessment_with_canary_log_adds_critical(self):
        log = Path(self._tmp.name) / "alerts.log"
        record = {"time": "2026-12-01T10:05:00Z",
                  "type": "decoy_value_seen",
                  "decoy_id": "decoy-alpha", "kind": "credential",
                  "source": "127.0.0.1"}
        log.write_text(json.dumps(record) + "\n", encoding="utf-8")
        result = full_assessment_impl({
            "folder": str(self.package), "site": self.base_url,
            "canary_log": str(log)})
        self.assertEqual(result["layers_run"],
                         ["install_gate", "surface", "canary"])
        canary = [f for f in result["findings"]
                  if f["layer"] == "canary"]
        self.assertEqual(len(canary), 1)
        self.assertEqual(canary[0]["severity"], "critical")
        self.assertEqual(result["sections"]["canary"]
                         ["total_touches"], 1)


if __name__ == "__main__":
    unittest.main()
