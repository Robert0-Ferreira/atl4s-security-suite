"""Cliente HTTP mínimo sobre urllib (zero dependências externas).

Captura pares request/response como artefato de evidência. Respeita o
rate limit do perfil. Não segue redirecionamento automaticamente (o engine
de open redirect precisa observar o 3xx).
"""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .ratelimit import RateLimiter
from .version import MODULE, __version__

USER_AGENT = f"{MODULE}/{__version__} (+authorized-pentest)"


@dataclass
class HttpResult:
    url: str
    method: str
    status: int
    headers: dict
    body: str
    elapsed_ms: float
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    error: str = ""

    def as_evidence(self) -> dict:
        return {
            "request": {
                "method": self.method,
                "url": self.url,
                "headers": self.request_headers,
                "body": self.request_body[:4096],
            },
            "response": {
                "status": self.status,
                "headers": self.headers,
                "body_excerpt": self.body[:4096],
                "elapsed_ms": round(self.elapsed_ms, 1),
            },
            "error": self.error,
        }


class HttpClient:
    def __init__(self, rate: RateLimiter, timeout: float = 15.0, verify_tls: bool = True):
        self.rate = rate
        self.timeout = timeout
        self._ctx = None if verify_tls else ssl._create_unverified_context()

    def request(self, method: str, url: str, headers: dict | None = None,
                body: bytes | None = None, follow_redirects: bool = False) -> HttpResult:
        import time
        self.rate.wait()
        headers = dict(headers or {})
        headers.setdefault("User-Agent", USER_AGENT)
        req = urllib.request.Request(url=url, method=method.upper(),
                                     data=body, headers=headers)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        handlers = []
        if self._ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ctx))
        if not follow_redirects:
            handlers.append(_NoRedirect())
        opener = urllib.request.build_opener(*handlers)

        start = time.monotonic()
        try:
            resp = opener.open(req, timeout=self.timeout)
            raw = resp.read()
            return HttpResult(
                url=url, method=method.upper(), status=resp.status,
                headers=dict(resp.headers), body=_decode(raw),
                elapsed_ms=(time.monotonic() - start) * 1000,
                request_headers=headers, request_body=_decode(body or b""),
            )
        except urllib.error.HTTPError as e:
            raw = e.read() if hasattr(e, "read") else b""
            return HttpResult(
                url=url, method=method.upper(), status=e.code,
                headers=dict(e.headers or {}), body=_decode(raw),
                elapsed_ms=(time.monotonic() - start) * 1000,
                request_headers=headers, request_body=_decode(body or b""),
            )
        except Exception as e:  # noqa: BLE001
            return HttpResult(
                url=url, method=method.upper(), status=0, headers={}, body="",
                elapsed_ms=(time.monotonic() - start) * 1000,
                request_headers=headers, request_body=_decode(body or b""),
                error=f"{type(e).__name__}: {e}",
            )


def _decode(b: bytes) -> str:
    try:
        return b.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return repr(b)
