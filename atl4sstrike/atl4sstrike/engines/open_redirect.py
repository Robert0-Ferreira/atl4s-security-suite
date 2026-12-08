"""OPEN REDIRECT ENGINE — confirma redirecionamento para host controlado.

Injeta no parâmetro um host benigno controlado e observa o cabeçalho
Location de uma resposta 3xx (sem seguir o redirect). Se o Location apontar
para o host controlado, o redirect aberto está provado.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..evidence import EngineResult
from ..findings import Finding
from ..inject import build_request
from ..scoring import PROOF_DIRECT
from .base import BaseEngine

MARKER_HOST = "atl4s-redirect-canary.example"


class OpenRedirectEngine(BaseEngine):
    name = "open_redirect"
    categories = ["open_redirect", "open-redirect", "redirect"]
    escalation_class = "Open Redirect -> phishing / cadeia de auth"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        payloads = [f"https://{MARKER_HOST}/x", f"//{MARKER_HOST}/x",
                    f"https:{MARKER_HOST}"]
        result.marker = f"controlled redirect host {MARKER_HOST}"
        successes = 0
        for attempt in range(self.repro_attempts):
            for pl in payloads:
                method, url, headers, body = build_request(finding, pl)
                r = self.http.request(method, url, headers, body, follow_redirects=False)
                loc = r.headers.get("Location") or r.headers.get("location") or ""
                hit = 300 <= r.status < 400 and MARKER_HOST in (urlparse(loc).netloc + loc)
                result.add_attempt(f"redirect {pl!r} (try {attempt+1})", r.as_evidence(), hit)
                self.audit.strike(self.name, url, pl, {"location": loc},
                                  tool="builtin", result="hit" if hit else "miss",
                                  fid=finding.id)
                if hit:
                    successes += 1
                    break
        result.confirmed = successes >= 1
        if result.confirmed:
            # Location apontando para host controlado = prova direta e conclusiva
            self.finalize_score(result, proof_nature=PROOF_DIRECT, successes=successes)
