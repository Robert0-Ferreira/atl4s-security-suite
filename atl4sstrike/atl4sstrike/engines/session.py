"""SESSION ENGINE — valida atributos inseguros de cookie de sessão.

Análise puramente observacional: inspeciona Set-Cookie na resposta e aponta
ausência de Secure / HttpOnly / SameSite e flags de fixação. Nenhuma ação
intrusiva.
"""

from __future__ import annotations

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_SEMIDIRECT
from .base import BaseEngine


class SessionEngine(BaseEngine):
    name = "session"
    categories = ["session", "cookie", "session_security"]
    escalation_class = "Cookie inseguro -> sequestro/fixação de sessão"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        url = finding.url or f"http://{finding.app}"
        r = self.http.request("GET", url)
        set_cookies = []
        for k, v in r.headers.items():
            if k.lower() == "set-cookie":
                set_cookies.append(v)
        result.marker = "inspeção de Set-Cookie (observacional)"
        problems = []
        for c in set_cookies:
            low = c.lower()
            name = c.split("=", 1)[0]
            flags = {
                "secure": "secure" in low,
                "httponly": "httponly" in low,
                "samesite": "samesite" in low,
            }
            missing = [f for f, ok in flags.items() if not ok]
            if missing:
                problems.append({"cookie": name, "missing": missing})
        ok = bool(problems)
        result.add_attempt("set-cookie attributes", r.as_evidence(), ok)
        result.extra["problems"] = problems
        result.confirmed = ok
        self.audit.strike(self.name, url, "cookie-inspection", {"problems": problems},
                          tool="builtin", result="issues" if ok else "clean", fid=finding.id)
        if ok:
            # observável e determinístico, porém baixo impacto por si só
            self.finalize_score(result, proof_nature=PROOF_SEMIDIRECT,
                                successes=self.repro_attempts, payload=False)
