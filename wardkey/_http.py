"""Direct, single-hop JSON requests for the airlock and name doctor."""

import urllib.request
from typing import Any, Mapping
from urllib.parse import urlsplit


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def post(url: str, data: bytes, headers: Mapping[str, str], timeout: float, limit: int) -> bytes:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None:
        raise ValueError("expected an HTTP(S) endpoint without embedded credentials")
    if any("\r" in s or "\n" in s for pair in headers.items() for s in pair):
        raise ValueError("invalid header")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    req = urllib.request.Request(url, data=data, headers=dict(headers), method="POST")
    with opener.open(req, timeout=timeout) as response:
        result: bytes = response.read(limit + 1)
        if len(result) > limit:
            raise ValueError("upstream response too large")
        return result
