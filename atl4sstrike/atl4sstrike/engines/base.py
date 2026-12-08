"""BaseEngine — contrato comum a todos os engines.

Contrato de cada engine (o que o define, de ponta a ponta):

    entrada do VULN  ->  ação MÍNIMA de confirmação (marcador benigno)
                     ->  artefato de evidência
                     ->  classe de escalada apontada (p/ handoff)

Regras invioláveis herdadas por todos os engines:
  * Antes de QUALQUER ação, o alvo é checado contra o escopo do engagement.
    Fora de escopo -> recusa registrada, nenhuma requisição é feita.
  * Só marcadores BENIGNOS. Nenhum engine executa RCE, sobe webshell,
    extrai dados sensíveis em massa ou faz movimentação lateral.
  * Toda ação é registrada na trilha de auditoria.
  * O engine PROVA a propriedade; a exploração fica para o handoff manual.
"""

from __future__ import annotations

from ..audit import AuditLog
from ..config import RunConfig
from ..evidence import EngineResult
from ..findings import Finding
from ..httpclient import HttpClient
from ..scoring import (EvidenceScore, score_artifacts, score_determinism,
                       score_reproducibility)


class BaseEngine:
    name: str = "base"
    categories: list[str] = []
    escalation_class: str = ""
    # engine faz requisições de rede? (sqlmap/secret podem não fazer direto)
    needs_http: bool = True

    def __init__(self, cfg: RunConfig, http: HttpClient, audit: AuditLog):
        self.cfg = cfg
        self.http = http
        self.audit = audit

    # --- API pública --------------------------------------------------------
    def handles(self, finding: Finding) -> bool:
        return finding.category in self.categories

    def run(self, finding: Finding) -> EngineResult:
        result = EngineResult(finding_id=finding.id, engine=self.name,
                              app=finding.app, escalation_class=self.escalation_class)
        target = finding.url or finding.app
        if not self.cfg.engagement.in_scope(target):
            result.error = "fora de escopo"
            self.audit.refusal("target fora de escopo", engine=self.name,
                               finding_id=finding.id, target=target)
            return result
        if self.cfg.dry_run:
            self.audit.info("dry-run: engine não executado", engine=self.name,
                            finding_id=finding.id, target=target)
            result.extra["dry_run"] = True
            return result
        try:
            self.confirm(finding, result)
        except Exception as e:  # noqa: BLE001
            result.error = f"{type(e).__name__}: {e}"
            self.audit.info("erro no engine", engine=self.name,
                            finding_id=finding.id, error=result.error)
        return result

    # --- a implementar por subclasses --------------------------------------
    def confirm(self, finding: Finding, result: EngineResult) -> None:
        raise NotImplementedError

    # --- helpers de scoring -------------------------------------------------
    def finalize_score(self, result: EngineResult, *, proof_nature: int,
                       successes: int, reqresp: bool = True,
                       tool_output: bool = False, payload: bool = True,
                       screenshot: bool = False, stable: bool = True,
                       no_waf_cache_noise: bool = True,
                       corroboration: int = 0) -> None:
        result.proof_nature = proof_nature
        result.score = EvidenceScore(
            reproducibility=score_reproducibility(successes, self.repro_attempts),
            proof_nature=proof_nature,
            artifacts=score_artifacts(reqresp=reqresp, screenshot=screenshot,
                                      payload=payload, tool_output=tool_output),
            determinism=score_determinism(stable=stable,
                                          no_waf_cache_noise=no_waf_cache_noise),
            corroboration=corroboration,
        )

    @property
    def repro_attempts(self) -> int:
        return int(self.cfg.profile_params.get("repro_attempts", 2))
