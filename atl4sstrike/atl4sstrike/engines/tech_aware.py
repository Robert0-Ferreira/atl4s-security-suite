"""TECHNOLOGY AWARE STRIKE — valida exposição de endpoints sensíveis por stack.

Dirigido por technologies.txt (ATL4SAPP/ATL4SVULN). Para cada tecnologia
reconhecida, confirma apenas a EXPOSIÇÃO/alcançabilidade de endpoints
sensíveis conhecidos — NÃO baixa nem interpreta o conteúdo sensível
(ex.: o corpo de /actuator/env e /actuator/heapdump é REDIGIDO; só status e
tamanho são registrados). A coleta do conteúdo (segredos, heap) fica para o
handoff manual.
"""

from __future__ import annotations

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_SEMIDIRECT
from .base import BaseEngine

# endpoint -> (sensível? redigir corpo?, rótulo)
CHECKS = {
    "spring": [
        ("/actuator", False, "actuator index"),
        ("/actuator/health", False, "actuator health"),
        ("/actuator/env", True, "env (segredos potenciais)"),
        ("/actuator/heapdump", True, "heapdump (memória)"),
        ("/actuator/mappings", False, "mappings"),
    ],
    "grafana": [
        ("/api/health", False, "grafana health/version"),
        ("/login", False, "grafana login"),
    ],
    "jenkins": [
        ("/login", False, "jenkins login"),
        ("/api/json", False, "jenkins api"),
        ("/script", True, "script console (RCE se autenticado)"),
    ],
    "keycloak": [
        ("/realms/master/.well-known/openid-configuration", False, "keycloak OIDC config"),
        ("/admin/master/console/", False, "keycloak admin console"),
    ],
}


class TechAwareEngine(BaseEngine):
    name = "tech_aware"
    categories = ["technology", "tech", "spring", "grafana", "jenkins",
                  "keycloak", "actuator", "exposed_endpoint"]
    escalation_class = "Exposição de serviço -> depende do serviço"

    def _techs(self, finding: Finding) -> list[str]:
        cat = finding.category
        if cat in CHECKS:
            return [cat]
        hint = (finding.extra.get("technology") or finding.evidence_hint or "").lower()
        return [t for t in CHECKS if t in hint] or ([cat] if cat in CHECKS else [])

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        techs = self._techs(finding)
        if not techs:
            result.error = "tecnologia não reconhecida pelo tech-aware"
            return
        base = (finding.url or f"http://{finding.app}").rstrip("/")
        # normaliza para raiz do host
        from urllib.parse import urlparse
        p = urlparse(base if "://" in base else f"http://{base}")
        root = f"{p.scheme}://{p.netloc}"
        result.marker = f"exposure probes: {', '.join(techs)}"
        exposed = []
        successes = 0
        for tech in techs:
            for path, sensitive, label in CHECKS[tech]:
                url = root + path
                r = self.http.request("GET", url)
                hit = r.status == 200
                ev = r.as_evidence()
                if sensitive:
                    ev["response"]["body_excerpt"] = (
                        f"[redigido: endpoint sensível, {len(r.body)} bytes, status {r.status}]")
                result.add_attempt(f"{tech}:{label}", ev, hit)
                self.audit.strike(self.name, url, f"exposure {label}", {"tech": tech},
                                  tool="builtin", result=f"http {r.status}", fid=finding.id)
                if hit:
                    exposed.append({"tech": tech, "path": path, "label": label, "sensitive": sensitive})
                    successes += 1
        result.extra["exposed"] = exposed
        result.confirmed = successes >= 1
        if result.confirmed:
            # corroboração se vários endpoints sensíveis do mesmo stack batem
            corro = 10 if sum(1 for e in exposed if e["sensitive"]) >= 1 and len(exposed) >= 2 else 0
            self.finalize_score(result, proof_nature=PROOF_SEMIDIRECT,
                                successes=min(successes, self.repro_attempts),
                                corroboration=corro)
            if any(e["sensitive"] for e in exposed):
                result.escalation_class = "Endpoint sensível exposto -> coleta/execução (manual)"
