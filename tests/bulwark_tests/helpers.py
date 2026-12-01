"""A stub fetcher for unit tests: answers from a fixed mapping
of URL to FetchResult so checks can be tested with no network.
"""

from bulwark.fetch import FetchResult


def make_fetch(mapping, default=None):
    def _fetch(url, timeout=8, max_bytes=2_000_000,
               follow_redirects=True):
        if url in mapping:
            return mapping[url]
        if default is not None:
            return default
        return FetchResult(url=url, status=404, body=b"not found")
    return _fetch


def result(url, status=200, body="", headers=None):
    if isinstance(body, str):
        body = body.encode("utf-8")
    return FetchResult(url=url, status=status,
                       headers=headers or {}, body=body)
