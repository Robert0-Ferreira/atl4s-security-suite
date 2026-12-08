"""AUTHORIZATION ENGINE — IDOR / bypass de autorização com identidades de teste.

Confirma acesso cruzado usando SOMENTE identidades de teste controladas,
declaradas no engagement (test_identities: lista de {label, headers, owns}).
O engine autentica como identidade A e tenta acessar um objeto que pertence
à identidade B — ambas controladas pelo operador. Se A obtém o recurso de B,
o IDOR está provado SEM tocar em dados de vítimas reais.

Requer >= 2 identidades de teste; caso contrário, não executa.
"""

from __future__ import annotations

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_SEMIDIRECT
from .base import BaseEngine


class AuthorizationEngine(BaseEngine):
    name = "authorization"
    categories = ["idor", "authorization", "authz", "bola", "access_control",
                  "mass_assignment"]
    escalation_class = "IDOR/Authz bypass -> acesso indevido a objeto"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        ids = self.cfg.engagement.test_identities
        if len(ids) < 2:
            result.error = ("requer >= 2 identidades de teste controladas "
                            "(engagement.test_identities) para confirmar com segurança")
            result.extra["pending_manual"] = result.error
            return
        a, b = ids[0], ids[1]
        # recurso que pertence a B (owns) — ex.: /api/orders/{id}
        resource = (b.get("owns") or finding.extra.get("object_url") or finding.url)
        if not resource:
            result.error = "sem objeto-alvo (defina owns na identidade B ou extra.object_url)"
            return
        result.marker = f"cross-access teste: {a.get('label','A')} -> objeto de {b.get('label','B')}"

        # baseline: B acessa o próprio recurso (deve funcionar)
        rb = self.http.request(finding.method or "GET", resource, b.get("headers", {}))
        # teste: A acessa o recurso de B (NÃO deveria funcionar)
        successes = 0
        for attempt in range(self.repro_attempts):
            ra = self.http.request(finding.method or "GET", resource, a.get("headers", {}))
            leaked = (ra.status == 200 and rb.status == 200
                      and len(ra.body) > 0 and ra.body == rb.body)
            result.add_attempt(f"A acessa objeto de B (try {attempt+1})", ra.as_evidence(), leaked)
            self.audit.strike(self.name, resource, "cross-identity access",
                              {"as": a.get("label"), "owner": b.get("label")},
                              tool="builtin", result="leaked" if leaked else "denied",
                              fid=finding.id)
            if leaked:
                successes += 1
        result.confirmed = successes >= 1
        if result.confirmed:
            self.finalize_score(result, proof_nature=PROOF_SEMIDIRECT, successes=successes)
            result.extra["note"] = "acesso cruzado entre identidades controladas do operador"
