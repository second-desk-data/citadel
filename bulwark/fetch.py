"""A tiny GET only HTTP client for the audit checks.

GET is the only method this module will ever send. Responses are
size capped and time capped. Network failures come back as a
FetchResult with an error string instead of raising, so one dead
route never sinks a whole audit.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "BulwarkAudit/1.0 (defensive audit, operator run)"
DEFAULT_TIMEOUT = 8
DEFAULT_MAX_BYTES = 2_000_000


@dataclass
class FetchResult:
    url: str
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    error: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch(url, timeout=DEFAULT_TIMEOUT, max_bytes=DEFAULT_MAX_BYTES,
          follow_redirects=True):
    """Fetch one URL with a plain GET. Never raises for network
    problems; inspect result.error instead."""
    req = urllib.request.Request(
        url, method="GET",
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    handlers = []
    if not follow_redirects:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes + 1)[:max_bytes]
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return FetchResult(url=url, status=resp.status,
                               headers=headers, body=body)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(max_bytes + 1)[:max_bytes]
        except Exception:
            body = b""
        headers = {}
        if exc.headers:
            headers = {k.lower(): v for k, v in exc.headers.items()}
        return FetchResult(url=url, status=exc.code, headers=headers,
                           body=body)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return FetchResult(url=url, status=0, error=str(exc))
