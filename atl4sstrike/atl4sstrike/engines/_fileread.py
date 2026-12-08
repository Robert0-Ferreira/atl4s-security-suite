"""Mixin comum a LFI e Path Traversal — confirmação de leitura arbitrária.

Confirmação NÃO destrutiva e sem exfiltração:
  * Preferencial: usar um ARQUIVO DE PROVA controlado declarado no engagement
    (lfi_proof = {"path": "...", "signature": "..."}). O engine lê esse alvo
    benigno e verifica a assinatura — nenhum conteúdo sensível é coletado.
  * Fallback: comparar baseline vs. payload de traversal apontando para um
    alvo benigno (default /etc/hostname) e detectar mudança determinística.
    O corpo da resposta é REDIGIDO na evidência (só tamanho + match), para
    não armazenar conteúdo de arquivos.
"""

from __future__ import annotations

from ..evidence import EngineResult
from ..findings import Finding
from ..inject import build_request
from ..scoring import PROOF_INDIRECT, PROOF_SEMIDIRECT

TRAVERSALS = ["../../../../../../{t}", "....//....//....//{t}",
              "..%2f..%2f..%2f..%2f{t}", "/{t}"]


def _redact(evidence: dict) -> dict:
    resp = evidence.get("response", {})
    body = resp.get("body_excerpt", "") or ""
    resp["body_excerpt"] = f"[redigido: {len(body)} bytes]"
    return evidence


class FileReadMixin:
    escalation_class = "Leitura arbitrária de arquivo"

    def confirm(self, finding: Finding, result: EngineResult) -> None:  # type: ignore[override]
        proof = self.cfg.engagement.raw.get("lfi_proof") or {}
        target = proof.get("path") or "etc/hostname"
        signature = proof.get("signature")
        result.marker = f"benign proof target /{target.lstrip('/')}" + (
            f" (sig configurada)" if signature else " (heurística)")

        # baseline
        bm, bu, bh, bb = build_request(finding, "atl4s-baseline")
        baseline = self.http.request(bm, bu, bh, bb)
        base_body = baseline.body

        successes = 0
        matched_sig = False
        for attempt in range(self.repro_attempts):
            for trav in TRAVERSALS:
                payload = trav.format(t=target.lstrip("/"))
                method, url, headers, body = build_request(finding, payload)
                r = self.http.request(method, url, headers, body)
                if signature:
                    hit = signature in r.body
                    matched_sig = matched_sig or hit
                else:
                    # heurística: conteúdo file-like, != baseline, sem erro óbvio
                    hit = (r.status == 200 and r.body and r.body != base_body
                           and len(r.body) < 4096 and "\n" in r.body
                           and "not found" not in r.body.lower())
                ev = _redact(r.as_evidence())
                result.add_attempt(f"fileread {payload!r} (try {attempt+1})", ev, hit)
                self.audit.strike(self.name, url, payload, {"target": target},
                                  tool="builtin", result="hit" if hit else "miss",
                                  fid=finding.id)
                if hit:
                    successes += 1
                    break
        result.confirmed = successes >= 1
        if result.confirmed:
            nature = PROOF_SEMIDIRECT if signature else PROOF_INDIRECT
            self.finalize_score(result, proof_nature=nature, successes=successes,
                                payload=True, reqresp=True)
            if not signature:
                result.extra["pending_manual"] = (
                    "confirmação por heurística; declare lfi_proof (path+signature) "
                    "no engagement para prova semidireta robusta")
