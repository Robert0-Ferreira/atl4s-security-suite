"""SSRF ENGINE — confirma SSRF via canário out-of-band controlado.

Injeta no parâmetro vulnerável uma URL que aponta para a infraestrutura de
callback do engajamento (engagement.callback_base), com um token único. Se
o alvo buscar a URL, o hit aparece no arquivo de hits do canário -> PROVA
DIRETA. Nenhum acesso a rede interna, metadata ou pivot é feito: o callback
já é a prova da propriedade.

Sem callback_base configurado, o engine emite o token e marca verificação
manual pendente (prova apenas indireta).
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from ..evidence import EngineResult
from ..findings import Finding
from ..inject import build_request
from ..scoring import PROOF_DIRECT, PROOF_INDIRECT
from .base import BaseEngine


class SSRFEngine(BaseEngine):
    name = "ssrf"
    categories = ["ssrf"]
    escalation_class = "SSRF -> acesso a recurso interno"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        base = self.cfg.engagement.callback_base
        hits_file = self.cfg.engagement.raw.get("callback_hits_file")
        token = f"atl4s-{uuid.uuid4().hex[:16]}"
        result.marker = f"canary token {token}"

        if not base:
            # sem infra de callback: só registra a sonda; prova indireta
            method, url, headers, body = build_request(finding, f"http://canary.invalid/{token}")
            r = self.http.request(method, url, headers, body)
            result.add_attempt("ssrf probe (sem callback_base)", r.as_evidence(), False)
            result.confirmed = False
            result.extra["pending_manual"] = (
                "configure callback_base/callback_hits_file no engagement para confirmação OOB")
            self.finalize_score(result, proof_nature=PROOF_INDIRECT, successes=0)
            return

        callback_url = f"{base.rstrip('/')}/{token}"
        successes = 0
        for attempt in range(self.repro_attempts):
            method, url, headers, body = build_request(finding, callback_url)
            r = self.http.request(method, url, headers, body)
            self.audit.strike(self.name, url, callback_url, {"param": finding.param},
                              tool="canary", result="sent", fid=finding.id)
            got = self._wait_for_hit(hits_file, token, timeout=6.0) if hits_file else False
            result.add_attempt(f"ssrf callback (try {attempt+1})", r.as_evidence(), got)
            if got:
                successes += 1
        result.confirmed = successes >= 1
        if result.confirmed:
            self.finalize_score(result, proof_nature=PROOF_DIRECT, successes=successes)
            result.extra["callback"] = "hit recebido no canário controlado"
        else:
            self.finalize_score(result, proof_nature=PROOF_INDIRECT, successes=0)
            result.extra["pending_manual"] = "nenhum hit no canário dentro do timeout"

    @staticmethod
    def _wait_for_hit(hits_file: str, token: str, timeout: float) -> bool:
        p = Path(hits_file)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if p.exists():
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if token in line:
                        try:
                            json.loads(line)
                        except json.JSONDecodeError:
                            pass
                        return True
            time.sleep(0.5)
        return False
