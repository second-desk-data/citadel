"""Secret patterns for the secret scan, plus value masking.

A match is reported as a pattern type, a file, and a masked value.
The full value of a suspected secret is never returned, printed,
or stored by this package. Masking keeps the first three and last
two characters so an owner can recognize which key they are
looking at, and gives the length.
"""

from __future__ import annotations

import re

# Each entry: (pattern name, regex, severity, group holding the
# secret value). Group 0 means the whole match is the value. The
# specific token formats come first so a known format wins over
# the generic assignment pattern when both match the same span.
PATTERNS = [
    ("private_key_block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
     "critical", 0),
    ("aws_access_key_id",
     re.compile(r"AKIA[0-9A-Z]{16}"),
     "high", 0),
    ("stripe_live_secret_key",
     re.compile(r"sk_live_[0-9a-zA-Z]{16,}"),
     "high", 0),
    ("github_token",
     re.compile(r"gh[pousr]_[0-9a-zA-Z]{20,}"),
     "high", 0),
    ("slack_token",
     re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
     "high", 0),
    ("google_api_key",
     re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
     "high", 0),
    ("jwt_literal",
     re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
                r"\.[A-Za-z0-9_\-]{4,}"),
     "medium", 0),
    ("basic_auth_in_url",
     re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s/:@'\"]+:[^\s/@'\"]+@"),
     "medium", 0),
    ("secret_assignment",
     re.compile(r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|"
                r"aws[_-]?secret[_-]?access[_-]?key|auth[_-]?token|"
                r"access[_-]?token|password|passwd|secret)"
                r"\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"),
     "medium", 1),
]


def mask(value: str) -> str:
    """Mask a suspected secret value for safe reporting."""
    if not value:
        return "***"
    if len(value) <= 6:
        return "*** (length %d)" % len(value)
    return "%s***%s (length %d)" % (value[:3], value[-2:], len(value))


def scan_text(text: str):
    """Scan one text body. Returns a list of match dicts with the
    pattern name, severity, masked value, and 1 based line number.
    A span claimed by an earlier, more specific pattern is not
    reported twice."""
    found = []
    claimed = []
    for name, regex, severity, group in PATTERNS:
        for match in regex.finditer(text):
            start, end = match.span()
            if any(start < c_end and end > c_start
                   for c_start, c_end in claimed):
                continue
            claimed.append((start, end))
            value = match.group(group)
            found.append({
                "pattern": name,
                "severity": severity,
                "masked": mask(value),
                "line": text.count("\n", 0, start) + 1,
            })
    found.sort(key=lambda item: item["line"])
    return found
