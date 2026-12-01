import unittest

from bulwark.checks import (api_surface_check, header_check,
                            secret_scan, sourcemap_check)
from bulwark.fetch import FetchResult

from .helpers import make_fetch, result

BASE = "http://fixture.local"


class TestHeaderCheck(unittest.TestCase):
    def test_all_missing_reported(self):
        fetch = make_fetch({BASE: result(BASE, 200, "ok")})
        out = header_check(BASE, fetch=fetch)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("Content Security Policy" in t
                            for t in titles))
        self.assertTrue(any("Strict Transport" in t
                            for t in titles))

    def test_headers_present_quiet(self):
        headers = {
            "strict-transport-security": "max-age=63072000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=()",
        }
        fetch = make_fetch({BASE: result(BASE, 200, "ok", headers)})
        out = header_check(BASE, fetch=fetch)
        self.assertEqual(out["findings"], [])

    def test_version_disclosure_flagged(self):
        headers = {
            "strict-transport-security": "max-age=63072000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "camera=()",
            "server": "Apache/2.4.49",
        }
        fetch = make_fetch({BASE: result(BASE, 200, "ok", headers)})
        out = header_check(BASE, fetch=fetch)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("version disclosed" in t
                            for t in titles))


class TestApiSurface(unittest.TestCase):
    def test_open_and_protected_routes(self):
        mapping = {
            BASE + "/api/users": result(
                BASE + "/api/users", 200, '{"users": []}',
                {"content-type": "application/json"}),
            BASE + "/api/admin": result(
                BASE + "/api/admin", 401, "denied"),
        }
        out = api_surface_check(BASE, fetch=make_fetch(mapping))
        routes = {r["route"]: r for r in out["details"]["routes"]}
        self.assertTrue(routes["/api/users"]["answers_without_auth"])
        self.assertTrue(routes["/api/admin"]["auth_required"])
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("/api/users" in t for t in titles))
        self.assertFalse(any("/api/admin" in t for t in titles))

    def test_env_body_never_returned(self):
        env_body = "DATABASE_PASSWORD=fixture-secret-value\n" \
                   "API_TOKEN=another-fixture-value\n"
        mapping = {BASE + "/.env": result(BASE + "/.env", 200,
                                          env_body)}
        out = api_surface_check(BASE, fetch=make_fetch(mapping))
        routes = {r["route"]: r for r in out["details"]["routes"]}
        self.assertTrue(routes["/.env"]["looks_like_env_file"])
        import json as _json
        self.assertNotIn("fixture-secret-value",
                         _json.dumps(out))


class TestSecretScanStub(unittest.TestCase):
    def test_third_party_script_not_fetched(self):
        page = ('<script src="https://cdn.other.example/x.js">'
                '</script>')
        calls = []

        def fetch(url, **kwargs):
            calls.append(url)
            if url == BASE:
                return result(BASE, 200, page)
            return FetchResult(url=url, status=0,
                               error="should not be fetched")

        out = secret_scan(BASE, fetch=fetch)
        self.assertNotIn("https://cdn.other.example/x.js", calls)
        self.assertEqual(out["findings"], [])


class TestSourcemapStub(unittest.TestCase):
    def test_map_probe(self):
        page = '<script src="/app.js"></script>'
        mapping = {
            BASE: result(BASE, 200, page),
            BASE + "/app.js": result(
                BASE + "/app.js", 200,
                "console.log(1);\n//# sourceMappingURL=app.js.map"),
            BASE + "/app.js.map": result(
                BASE + "/app.js.map", 200,
                '{"version": 3, "sources": ["app.ts"]}'),
        }
        out = sourcemap_check(BASE, fetch=make_fetch(mapping))
        scripts = out["details"]["scripts"]
        self.assertEqual(len(scripts), 1)
        self.assertTrue(scripts[0]["map_reachable"])
        self.assertEqual(len(out["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
