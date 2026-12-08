"""Utilitários para posicionar um marcador benigno no ponto de injeção.

Dado um Finding (url, param, method), devolve os componentes de uma
requisição com o marcador colocado no parâmetro indicado. GET -> query
string; POST/PUT -> corpo url-encoded. Sem parâmetro, o marcador é anexado
à query (caso comum de path/redirect).
"""

from __future__ import annotations

from urllib.parse import (parse_qsl, urlencode, urlparse, urlunparse)

from .findings import Finding


def build_request(finding: Finding, value: str,
                  extra_headers: dict | None = None) -> tuple[str, str, dict, bytes | None]:
    method = (finding.method or "GET").upper()
    headers = dict(extra_headers or {})
    url = finding.url or f"http://{finding.app}"
    parsed = urlparse(url)

    if method in ("POST", "PUT", "PATCH"):
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        body_params = {finding.param or "q": value}
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        new_url = urlunparse(parsed._replace(query=urlencode(params)))
        return method, new_url, headers, urlencode(body_params).encode()

    # GET-like
    q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    q[finding.param or "q"] = value
    new_url = urlunparse(parsed._replace(query=urlencode(q)))
    return method, new_url, headers, None


def set_raw_query(finding: Finding, value: str) -> str:
    """Devolve a URL com o parâmetro substituído cru (sem re-encode do valor)."""
    url = finding.url or f"http://{finding.app}"
    parsed = urlparse(url)
    q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    q[finding.param or "q"] = "__MARKER__"
    raw = urlunparse(parsed._replace(query=urlencode(q)))
    return raw.replace("__MARKER__", value)
