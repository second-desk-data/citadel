import json
import unittest

from bulwark.errors import BulwarkError
from bulwark.mcp_server import Server, handle


class TestServerDispatch(unittest.TestCase):
    def setUp(self):
        self.server = Server()

    def test_token_tool_via_dispatch(self):
        out = self.server.call(
            "token_config_check",
            {"token_or_config": '{"algorithms": ["none"]}'})
        self.assertEqual(out["check"], "token_config_check")
        self.assertTrue(out["findings"])

    def test_unknown_tool(self):
        with self.assertRaises(BulwarkError):
            self.server.call("nope", {})

    def test_missing_argument(self):
        with self.assertRaises(BulwarkError):
            self.server.call("secret_scan", {})

    def test_bad_target(self):
        with self.assertRaises(BulwarkError):
            self.server.call("header_check", {"target": "example"})


class TestJsonRpc(unittest.TestCase):
    def test_initialize(self):
        out = handle({"jsonrpc": "2.0", "id": 1,
                            "method": "initialize", "params": {}})
        self.assertEqual(out["result"]["serverInfo"]["name"],
                         "bulwark")

    def test_tools_list_has_seven(self):
        out = handle({"jsonrpc": "2.0", "id": 2,
                            "method": "tools/list"})
        names = [t["name"] for t in out["result"]["tools"]]
        self.assertEqual(len(names), 7)
        for expected in ("secret_scan", "sourcemap_check",
                         "api_surface_check", "header_check",
                         "token_config_check",
                         "console_exposure_check",
                         "defense_report"):
            self.assertIn(expected, names)

    def test_tools_call_round_trip(self):
        out = handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "token_config_check",
                       "arguments": {
                           "token_or_config":
                               '{"verify_signature": false}'}}})
        payload = json.loads(out["result"]["content"][0]["text"])
        self.assertEqual(payload["check"], "token_config_check")
        self.assertFalse(out["result"]["isError"])

    def test_notification_returns_none(self):
        out = handle({"jsonrpc": "2.0",
                            "method": "notifications/initialized"})
        self.assertIsNone(out)


if __name__ == "__main__":
    unittest.main()
