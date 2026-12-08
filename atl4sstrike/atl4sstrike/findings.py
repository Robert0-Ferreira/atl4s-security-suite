"""Consumo dos artefatos do ATL4SVULN.

Entradas aceitas (uma ou mais):
    findings.jsonl    um finding por linha (saída do ATL4SVULN)
    summary.json      resumo consolidado do ATL4SVULN
    technologies.txt  tecnologias detectadas (p/ tech-aware strike)

Campos esperados por finding (tolerante a ausências):
    id            identificador estável (origem ATL4SVULN)
    app           aplicação/host (portal.alvo.com ...)   -> separação por app
    url           URL/endpoint
    param         parâmetro afetado (quando aplicável)
    method        método HTTP (GET/POST...)
    category      classe do finding (sqli, ssti, ssrf, lfi, ...)
    severity      critical|high|medium|low|info
    status        suspected|confirmed (entra tipicamente como "suspected")
    evidence_hint sinal que levou o VULN a suspeitar (texto livre)
    extra         dict livre com contexto adicional
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info"]
STATUS_SUSPECTED = "suspected"
STATUS_CONFIRMED = "confirmed"


@dataclass
class Finding:
    id: str
    app: str
    category: str
    url: str = ""
    param: str = ""
    method: str = "GET"
    severity: str = "info"
    status: str = STATUS_SUSPECTED
    evidence_hint: str = ""
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict, default_app: str = "default") -> "Finding":
        return cls(
            id=str(d.get("id") or d.get("finding_id") or d.get("uid") or ""),
            app=str(d.get("app") or d.get("host") or d.get("target") or default_app),
            category=str(d.get("category") or d.get("type") or d.get("class") or "unknown").lower(),
            url=str(d.get("url") or d.get("endpoint") or ""),
            param=str(d.get("param") or d.get("parameter") or ""),
            method=str(d.get("method") or "GET").upper(),
            severity=str(d.get("severity") or "info").lower(),
            status=str(d.get("status") or STATUS_SUSPECTED).lower(),
            evidence_hint=str(d.get("evidence_hint") or d.get("reason") or ""),
            extra=dict(d.get("extra") or {}),
        )

    def key(self) -> str:
        """Chave de deduplicação (ver dedup.py)."""
        return f"{self.app}|{self.category}|{self.method}|{self.url}|{self.param}".lower()


def load_findings(paths: list[Path], default_app: str = "default") -> list[Finding]:
    out: list[Finding] = []
    seen_ids: set[str] = set()
    for p in paths:
        p = Path(p)
        if not p.exists():
            continue
        if p.suffix == ".jsonl":
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(Finding.from_dict(json.loads(line), default_app))
                except json.JSONDecodeError:
                    continue
        elif p.suffix == ".json":
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
            items = data.get("findings") if isinstance(data, dict) else data
            for d in items or []:
                if isinstance(d, dict):
                    out.append(Finding.from_dict(d, default_app))
    # ids ausentes recebem um id sintético estável
    final: list[Finding] = []
    for i, f in enumerate(out):
        if not f.id:
            f.id = f"syn-{abs(hash(f.key())) % 10**8:08d}"
        if f.id in seen_ids:
            continue
        seen_ids.add(f.id)
        final.append(f)
    return final


def load_technologies(path: Path) -> list[str]:
    p = Path(path)
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
