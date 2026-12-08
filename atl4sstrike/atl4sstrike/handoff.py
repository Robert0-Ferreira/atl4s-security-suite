"""Geração do pacote de handoff para a fase de exploração manual.

Estado terminal de um finding CONFIRMED. Entrega ao operador uma bandeja
pronta: o que foi provado, a evidência, a classe de escalada e o APONTADOR
de próximo passo (mapa, não arma). O STRIKE para aqui; a exploração é
conduzida manualmente no ferramental do operador, dentro da autorização.

O bloco next_step sugere DIREÇÃO e RECURSO (termo de busca no Metasploit,
referência da técnica) — nunca um comando pronto para disparo contra o alvo.
"""

from __future__ import annotations

import json
from pathlib import Path

from .audit import utcnow
from .evidence import EngineResult
from .findings import Finding
from .mapping import next_step_for


def build_handoff(finding: Finding, result: EngineResult, evidence_path: Path) -> dict:
    ns = next_step_for(result.engine, result.escalation_class)
    return {
        "finding_id": finding.id,
        "app": finding.app,
        "asset": finding.url or finding.app,
        "param": finding.param,
        "category": finding.category,
        "severity": finding.severity,
        "status": "confirmed",
        "proven_property": {
            "engine": result.engine,
            "marker": result.marker,
            "proof_nature": result.proof_nature,
            "evidence_score": result.score.to_dict(),
            "evidence_path": str(evidence_path),
        },
        "escalation_class": result.escalation_class or ns.get("escalation_class"),
        "next_step": {
            "tooling": ns.get("tooling"),
            "pointer": {
                "msf_search": ns.get("msf_search"),
                "msf_category": ns.get("msf_category"),
            },
            "technique_ref": ns.get("technique_ref"),
            "operator_note": ns.get("operator_note"),
            "map_version": ns.get("map_version"),
            "DISCLAIMER": ("Sinalização de direção/recurso. NÃO é um comando pronto "
                           "para disparo. A exploração é conduzida manualmente pelo "
                           "operador, dentro da autorização do engajamento."),
        },
        "proven_by_strike": "propriedade confirmada por marcador benigno; STRIKE não executou exploração",
        "generated_at": utcnow(),
    }


def write_handoff(handoff: dict, out_dir: Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{handoff['finding_id']}.handoff.json"
    path.write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
