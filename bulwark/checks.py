"""The Bulwark defensive checks.

Every check is read only. Web checks send plain GET requests with
no payloads and no credentials, and they report a weakness without
using it. The token check inspects a token or configuration the
operator hands over; it never verifies a signature and never calls
a service with it. Run these only against systems you own or are
authorized to test.

Each check returns a dict: check name, target, a findings list,
and a details dict. A finding is a dict with check, severity,
title, detail, and fix. Severities run critical, high, medium,
low, info.
"""

from __future__ import annotations

import base64
import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .fetch import fetch as _real_fetch
from .patterns import scan_text

SEVERITIES = ("critical", "high", "medium", "low", "info")


def _finding(check, severity, title, detail, fix):
    return {"check": check, "severity": severity, "title": title,
            "detail": detail, "fix": fix}


def _base(target):
    parsed = urlparse(target)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("target must be a full URL, "
                         "for example https://example.com")
    return parsed


class _ScriptCollector(HTMLParser):
    """Collects script sources and inline script text from a page."""

    def __init__(self):
        super().__init__()
        self.srcs = []
        self.inline = []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "script":
            self._in_script = True
            for name, value in attrs:
                if name.lower() == "src" and value:
                    self.srcs.append(value)

    def handle_endtag(self, tag):
        if tag.lower() == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline.append(data)


def _page_and_scripts(target, fetch):
    """Fetch the target page once and return (result, script urls,
    inline script texts). Script urls are absolute."""
    result = fetch(target)
    scripts = []
    inline = []
    if result.ok and result.text:
        parser = _ScriptCollector()
        try:
            parser.feed(result.text)
        except Exception:
            pass
        scripts = [urljoin(target, src) for src in parser.srcs]
        inline = parser.inline
    return result, scripts, inline


def _same_origin(url, target):
    a = urlparse(url)
    b = urlparse(target)
    return a.scheme == b.scheme and a.netloc == b.netloc


# ----------------------------------------------------------------
# secret_scan
# ----------------------------------------------------------------

def secret_scan(target, fetch=_real_fetch, max_files=25):
    """Scan the target page, its inline scripts, and its own script
    files for hardcoded secret patterns. Values are always masked.
    Only scripts served from the target origin are fetched."""
    check = "secret_scan"
    _base(target)
    page, scripts, inline = _page_and_scripts(target, fetch)
    findings = []
    scanned = []
    if page.error:
        findings.append(_finding(
            check, "info", "Target page did not answer",
            "The audit could not fetch %s (%s), so no assets were "
            "scanned." % (target, page.error),
            "Check the address and run the scan again."))
        return {"check": check, "target": target,
                "findings": findings,
                "details": {"files_scanned": scanned}}
    bodies = [(target, page.text)]
    bodies.extend((target + " (inline script)", text) for text in inline)
    # The page body already contains its inline scripts, so a
    # match found in the page body is not reported again when the
    # same value shows up in the inline pass.
    page_seen = set()
    for match in scan_text(page.text):
        page_seen.add((match["pattern"], match["masked"]))
    fetched = 0
    for script_url in scripts:
        if fetched >= max_files:
            break
        if not _same_origin(script_url, target):
            continue
        fetched += 1
        result = fetch(script_url)
        if result.ok and result.text:
            bodies.append((script_url, result.text))
    for name, text in bodies:
        scanned.append(name)
        for match in scan_text(text):
            if name.endswith("(inline script)") and (
                    match["pattern"], match["masked"]) in page_seen:
                continue
            findings.append(_finding(
                check, match["severity"],
                "Possible hardcoded secret in %s" % name,
                "Pattern %s matched on line %d. Value seen: %s. "
                "Agents and scanners read public code first, and a "
                "key in a public file has to be treated as public."
                % (match["pattern"], match["line"], match["masked"]),
                "Move the secret out of shipped code into server "
                "side configuration, rotate the exposed value, and "
                "rebuild so the old value leaves the public files."))
    return {"check": check, "target": target, "findings": findings,
            "details": {"files_scanned": scanned}}


# ----------------------------------------------------------------
# sourcemap_check
# ----------------------------------------------------------------

_MAP_HINT = re.compile(r"sourceMappingURL=([^\s'\"]+)")


def _looks_like_map(text):
    head = text.lstrip()[:2000]
    return head.startswith("{") and ('"sources"' in head
                                     or '"version"' in head)


def sourcemap_check(target, fetch=_real_fetch):
    """Report whether source maps for the target scripts are
    publicly reachable. A source map hands a reader the original
    source code, comments included."""
    check = "sourcemap_check"
    _base(target)
    page, scripts, _inline = _page_and_scripts(target, fetch)
    findings = []
    per_script = []
    if page.error:
        findings.append(_finding(
            check, "info", "Target page did not answer",
            "The audit could not fetch %s (%s)." % (target, page.error),
            "Check the address and run the check again."))
        return {"check": check, "target": target,
                "findings": findings, "details": {"scripts": per_script}}
    for script_url in scripts:
        if not _same_origin(script_url, target):
            continue
        result = fetch(script_url)
        candidates = []
        if result.ok and result.text:
            hint = _MAP_HINT.search(result.text[-4000:])
            if hint:
                candidates.append(urljoin(script_url, hint.group(1)))
        candidates.append(script_url + ".map")
        reachable = ""
        for candidate in candidates:
            probe = fetch(candidate)
            if probe.ok and _looks_like_map(probe.text):
                reachable = candidate
                break
        per_script.append({"script": script_url,
                           "map_reachable": bool(reachable),
                           "map_url": reachable})
        if reachable:
            findings.append(_finding(
                check, "medium",
                "Source map publicly reachable for %s" % script_url,
                "Anyone can download %s and read the original "
                "source, including comments, internal route names, "
                "and anything left in the code by mistake."
                % reachable,
                "Stop publishing source maps with the production "
                "build, or serve them only to your own team."))
    return {"check": check, "target": target, "findings": findings,
            "details": {"scripts": per_script}}


# ----------------------------------------------------------------
# api_surface_check
# ----------------------------------------------------------------

API_ROUTES = [
    "/api", "/api/v1", "/api/users", "/api/user", "/api/admin",
    "/api/config", "/api/settings", "/api/health", "/api/status",
    "/api/metrics", "/metrics", "/api/docs", "/swagger",
    "/swagger.json", "/openapi.json", "/api/openapi.json",
    "/graphql", "/.env", "/.git/config", "/config.json",
    "/actuator/env", "/actuator/health",
]

_HIGH_ROUTES = {"/.env", "/.git/config", "/actuator/env",
                "/api/config", "/api/settings", "/api/admin"}
_LOW_ROUTES = {"/api/health", "/api/status", "/actuator/health"}


def _looks_like_env(text):
    lines = [ln for ln in text.splitlines() if "=" in ln]
    hits = sum(1 for ln in lines
               if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=\S+", ln.strip()))
    return hits >= 2


def api_surface_check(target, fetch=_real_fetch):
    """Inventory common API and exposure routes on the target with
    plain GET requests and report which ones answer with no
    authentication at all. Response bodies of exposure files are
    classified, never returned."""
    check = "api_surface_check"
    _base(target)
    findings = []
    routes = []
    for route in API_ROUTES:
        url = urljoin(target, route)
        result = fetch(url, follow_redirects=False)
        entry = {"route": route, "status": result.status,
                 "auth_required": result.status in (401, 403),
                 "answers_without_auth": False,
                 "content_type": result.headers.get("content-type", "")}
        if result.status == 200:
            entry["answers_without_auth"] = True
            if route == "/.env":
                entry["looks_like_env_file"] = _looks_like_env(result.text)
            if route == "/.git/config":
                entry["looks_like_git_config"] = "[core]" in result.text
            if route in _HIGH_ROUTES:
                severity = "high"
            elif route in _LOW_ROUTES:
                severity = "low"
            else:
                severity = "medium"
            findings.append(_finding(
                check, severity,
                "Route answers with no authentication: %s" % route,
                "A plain request to %s returned content (status "
                "200, %s, %d bytes) with no login challenge. "
                "Automated intruders inventory exactly these "
                "routes in the first minutes of an attack."
                % (url, entry["content_type"] or "no content type",
                   len(result.body)),
                "Put the route behind authentication, or take it "
                "off the public site if the public does not need "
                "it. Health and status routes should return as "
                "little as possible."))
        routes.append(entry)
    return {"check": check, "target": target, "findings": findings,
            "details": {"routes": routes}}


# ----------------------------------------------------------------
# header_check
# ----------------------------------------------------------------

_HEADER_RULES = [
    ("strict-transport-security", "medium",
     "Strict Transport Security header missing",
     "Add the Strict-Transport-Security header so browsers only "
     "ever talk to the site over HTTPS."),
    ("content-security-policy", "medium",
     "Content Security Policy header missing",
     "Add a Content-Security-Policy header that lists where "
     "scripts and other content may load from."),
    ("x-content-type-options", "low",
     "X Content Type Options header missing",
     "Add X-Content-Type-Options with the value nosniff."),
    ("x-frame-options", "low",
     "X Frame Options header missing",
     "Add X-Frame-Options, or a frame ancestors rule in the "
     "Content Security Policy, so other sites cannot frame "
     "your pages."),
    ("referrer-policy", "low",
     "Referrer Policy header missing",
     "Add a Referrer-Policy header so the site controls what "
     "address information leaks to other sites."),
    ("permissions-policy", "low",
     "Permissions Policy header missing",
     "Add a Permissions-Policy header that turns off browser "
     "features the site does not use."),
]


def header_check(target, fetch=_real_fetch):
    """Report which standard security headers the target sends
    and which are missing, plus version disclosure in the Server
    and X Powered By headers."""
    check = "header_check"
    _base(target)
    result = fetch(target)
    findings = []
    present = {}
    if result.error:
        findings.append(_finding(
            check, "info", "Target did not answer",
            "The audit could not fetch %s (%s)." % (target, result.error),
            "Check the address and run the check again."))
        return {"check": check, "target": target,
                "findings": findings, "details": {"present": present}}
    for header, severity, title, fix in _HEADER_RULES:
        value = result.headers.get(header)
        present[header] = value
        if not value:
            findings.append(_finding(
                check, severity, title,
                "The response from %s did not include a %s header."
                % (target, header), fix))
    for header in ("server", "x-powered-by"):
        value = result.headers.get(header)
        if value and re.search(r"\d+\.\d+", value):
            findings.append(_finding(
                check, "low",
                "Software version disclosed in %s header" % header,
                "The %s header announces %s. Exact versions tell "
                "an intruder which known flaws to try first."
                % (header, value),
                "Configure the server to send the header without "
                "a version number, or not at all."))
    return {"check": check, "target": target, "findings": findings,
            "details": {"present": present,
                        "status": result.status}}


# ----------------------------------------------------------------
# token_config_check
# ----------------------------------------------------------------

def _b64url_json(segment):
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(raw.decode("utf-8"))


def _inspect_jwt(token):
    check = "token_config_check"
    findings = []
    parts = token.split(".")
    header = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    signature = parts[2] if len(parts) > 2 else ""
    alg = header.get("alg", "")
    details = {"kind": "jwt", "alg": alg,
               "claims_seen": sorted(payload.keys())}
    if str(alg).lower() == "none":
        findings.append(_finding(
            check, "high", "Token uses alg none",
            "The token header names the algorithm none, which "
            "means no signature at all. A service that accepts "
            "alg none accepts tokens anyone can write by hand.",
            "Set the service to reject alg none and to accept "
            "only the one signing algorithm you chose."))
    elif not signature:
        findings.append(_finding(
            check, "medium", "Token carries no signature",
            "The token has an empty signature part while naming "
            "algorithm %s." % (alg or "unknown"),
            "Find out why an unsigned token exists and make the "
            "service reject empty signatures."))
    if "exp" not in payload:
        findings.append(_finding(
            check, "high", "Token has no expiry",
            "The token claims carry no exp value, so the token "
            "never expires. A copied token works forever.",
            "Issue tokens with a short exp and refresh them "
            "instead of letting one token live indefinitely."))
    else:
        details["exp"] = payload.get("exp")
        if "iat" in payload:
            try:
                lifetime = int(payload["exp"]) - int(payload["iat"])
                details["lifetime_seconds"] = lifetime
                if lifetime > 30 * 24 * 3600:
                    findings.append(_finding(
                        check, "medium", "Token is very long lived",
                        "The token lifetime is about %d days. Long "
                        "lived tokens give a thief a long window."
                        % (lifetime // 86400),
                        "Shorten the token lifetime and use "
                        "refresh tokens for longer sessions."))
            except (TypeError, ValueError):
                pass
    if "aud" not in payload:
        findings.append(_finding(
            check, "low", "Token names no audience",
            "The token has no aud claim, so any service that "
            "trusts the issuer may accept it.",
            "Set an audience on issued tokens and check it on "
            "every service that accepts them."))
    return {"check": check, "target": "operator supplied token",
            "findings": findings, "details": details}


def _flatten(obj, prefix=""):
    flat = {}
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = "%s%s" % (prefix + "." if prefix else "", key)
            flat[path.lower()] = value
            flat.update(_flatten(value, path))
    return flat


def _inspect_config(config):
    check = "token_config_check"
    findings = []
    flat = _flatten(config)
    for path, value in flat.items():
        leaf = path.rsplit(".", 1)[-1]
        if leaf in ("algorithms", "allowed_algorithms", "algs",
                    "allowed_algs"):
            if isinstance(value, list) and any(
                    str(item).lower() == "none" for item in value):
                findings.append(_finding(
                    check, "high",
                    "Configuration allows alg none at %s" % path,
                    "The accepted algorithms list includes none, "
                    "which means unsigned tokens can pass.",
                    "Remove none from the accepted algorithms "
                    "everywhere it appears."))
        if leaf == "verify_signature" and value is False:
            findings.append(_finding(
                check, "high",
                "Signature verification switched off at %s" % path,
                "The configuration turns token signature "
                "verification off, so forged tokens pass.",
                "Turn signature verification back on. There is "
                "no safe reason to run with it off in "
                "production."))
        if leaf in ("verify_exp", "require_exp") and value is False:
            findings.append(_finding(
                check, "medium",
                "Expiry not enforced at %s" % path,
                "The configuration does not require or check "
                "token expiry, so old tokens keep working.",
                "Require an exp claim and verify it on every "
                "request."))
        if leaf in ("secret", "signing_secret", "jwt_secret") \
                and isinstance(value, str) and len(value) < 16:
            findings.append(_finding(
                check, "medium",
                "Short signing secret at %s" % path,
                "The signing secret is only %d characters. Short "
                "secrets can be guessed by a patient program."
                % len(value),
                "Use a generated secret of at least 32 random "
                "characters and store it outside the code."))
    return {"check": check, "target": "operator supplied configuration",
            "findings": findings,
            "details": {"kind": "config",
                        "keys_seen": sorted(flat.keys())}}


def token_config_check(value):
    """Inspect a JWT or an auth configuration the operator
    supplies and report dangerous settings. Inspection only: no
    signature is verified and nothing is sent anywhere."""
    check = "token_config_check"
    if not isinstance(value, str) or not value.strip():
        raise ValueError("token_or_config must be a non empty string")
    text = value.strip()
    parts = text.split(".")
    if len(parts) == 3 and all(
            re.fullmatch(r"[A-Za-z0-9_\-]*", part) for part in parts):
        try:
            return _inspect_jwt(text)
        except Exception:
            pass
    try:
        config = json.loads(text)
    except ValueError:
        config = None
    if isinstance(config, dict):
        return _inspect_config(config)
    return {"check": check, "target": "operator supplied value",
            "findings": [_finding(
                check, "info", "Input not recognized",
                "The value is neither a readable JSON Web Token "
                "nor a JSON configuration object, so nothing "
                "could be inspected.",
                "Hand the check one token or one JSON "
                "configuration at a time.")],
            "details": {"kind": "unknown"}}


# ----------------------------------------------------------------
# console_exposure_check
# ----------------------------------------------------------------

_CONSOLE_MARKERS = ("artex", "agent console", "task dashboard",
                    "autonomous agent", "agent task")
_CONSOLE_PORTS = (3000, 8000, 8080, 8501)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>",
                       re.IGNORECASE | re.DOTALL)


def console_exposure_check(target, fetch=_real_fetch):
    """Inventory check for an agent console exposed on a host the
    operator owns. Probes the target address, a short list of
    common console ports, and the paths / and /console with plain
    GET requests, looking for agent console page markers. More
    than 1,600 ARTEX consoles were found publicly exposed in
    November 2026; this check answers whether one of yours is."""
    check = "console_exposure_check"
    parsed = _base(target)
    bases = ["%s://%s" % (parsed.scheme, parsed.netloc)]
    if ":" not in parsed.netloc:
        for port in _CONSOLE_PORTS:
            bases.append("%s://%s:%d" % (parsed.scheme,
                                         parsed.hostname, port))
    findings = []
    probes = []
    for base in bases:
        for path in ("/", "/console"):
            url = base + path
            result = fetch(url, timeout=4)
            marker_hit = ""
            if result.ok and result.text:
                lowered = result.text.lower()
                for marker in _CONSOLE_MARKERS:
                    if marker in lowered:
                        marker_hit = marker
                        break
            title = ""
            if result.ok and result.text:
                title_match = _TITLE_RE.search(result.text)
                if title_match:
                    title = title_match.group(1).strip()[:80]
            probes.append({"url": url, "status": result.status,
                           "marker": marker_hit, "title": title})
            if marker_hit:
                findings.append(_finding(
                    check, "high",
                    "Agent console appears exposed at %s" % url,
                    "The page answers on the public address and "
                    "contains the marker %s. An exposed agent "
                    "console hands whoever finds it the controls "
                    "of the agent." % marker_hit,
                    "Take the console off the public address, or "
                    "put it behind a VPN and strong login with "
                    "multi factor authentication."))
    if not findings and all(p["status"] == 0 for p in probes):
        findings.append(_finding(
            check, "info", "No console surface answered",
            "None of the probed addresses answered, so this "
            "check could not confirm or clear a console on the "
            "host.",
            "Run the check from a network position that can "
            "reach the host the way the public can."))
    return {"check": check, "target": target, "findings": findings,
            "details": {"probes": probes}}
