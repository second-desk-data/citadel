import base64
import json
import unittest

from bulwark.checks import token_config_check


def _b64(obj):
    raw = json.dumps(obj).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _jwt(header, payload, signature="c2ln"):
    return "%s.%s.%s" % (_b64(header), _b64(payload), signature)


class TestJwtInspection(unittest.TestCase):
    def test_alg_none_flagged_high(self):
        token = _jwt({"alg": "none", "typ": "JWT"},
                     {"sub": "1", "exp": 2000000000,
                      "aud": "api"}, signature="")
        out = token_config_check(token)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("alg none" in t for t in titles))

    def test_missing_expiry_flagged(self):
        token = _jwt({"alg": "HS256"}, {"sub": "1", "aud": "api"})
        out = token_config_check(token)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("no expiry" in t for t in titles))

    def test_long_lived_flagged(self):
        token = _jwt({"alg": "HS256"},
                     {"sub": "1", "aud": "api", "iat": 1700000000,
                      "exp": 1700000000 + 90 * 86400})
        out = token_config_check(token)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("long lived" in t for t in titles))

    def test_healthy_token_quiet(self):
        token = _jwt({"alg": "HS256"},
                     {"sub": "1", "aud": "api", "iat": 1700000000,
                      "exp": 1700000000 + 3600})
        out = token_config_check(token)
        bad = [f for f in out["findings"]
               if f["severity"] in ("high", "medium")]
        self.assertEqual(bad, [])


class TestConfigInspection(unittest.TestCase):
    def test_alg_none_in_config(self):
        cfg = json.dumps({"jwt": {"algorithms": ["HS256", "none"]}})
        out = token_config_check(cfg)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("alg none" in t for t in titles))

    def test_verify_signature_off(self):
        cfg = json.dumps({"options": {"verify_signature": False}})
        out = token_config_check(cfg)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("switched off" in t for t in titles))

    def test_short_secret(self):
        cfg = json.dumps({"jwt_secret": "short"})
        out = token_config_check(cfg)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("Short signing secret" in t
                            for t in titles))

    def test_unrecognized_input(self):
        out = token_config_check("just some words")
        self.assertEqual(out["details"]["kind"], "unknown")

    def test_empty_input_raises(self):
        with self.assertRaises(ValueError):
            token_config_check("   ")


if __name__ == "__main__":
    unittest.main()
