"""Correlation engine — cruza contexto em vez de olhar finding isolado.

Exemplos de cadeia que elevam prioridade/corroboração:
    Spring Boot + Actuator + Swagger            -> superfície crítica
    upload abusável + diretório servido         -> execução provável
    SSRF confirmado + metadata endpoint na rede -> pivot provável
    segredo encontrado + serviço que o aceita   -> acesso provável

A correlação produz "insights": grupos de findings relacionados com um
rótulo e um ajuste de prioridade. NÃO executa nada — só cruza o que já foi
coletado/confirmado.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .findings import Finding

# regras declarativas: se as categorias/sinais coexistem na mesma app -> insight
RULES = [
    {
        "label": "Spring Boot management surface",
        "needs_tech": ["spring"],
        "needs_category": ["actuator", "swagger"],
        "boost": "critical",
        "note": "Superfície de gestão exposta combinada com documentação de API.",
    },
    {
        "label": "Upload -> execução",
        "needs_category": ["upload", "lfi"],
        "boost": "high",
        "note": "Upload abusável somado a leitura/inclusão de arquivos sugere caminho de execução.",
    },
    {
        "label": "SSRF -> rede interna",
        "needs_category": ["ssrf"],
        "needs_tech": ["cloud", "aws", "gcp", "azure"],
        "boost": "high",
        "note": "SSRF confirmado em ambiente cloud eleva risco de acesso a metadata interno.",
    },
]


@dataclass
class Insight:
    label: str
    app: str
    note: str
    boost: str
    finding_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"label": self.label, "app": self.app, "note": self.note,
                "boost": self.boost, "finding_ids": self.finding_ids}


def correlate(findings: list[Finding], technologies: list[str]) -> list[Insight]:
    techs = " ".join(technologies).lower()
    by_app: dict[str, list[Finding]] = {}
    for f in findings:
        by_app.setdefault(f.app, []).append(f)

    insights: list[Insight] = []
    for app, group in by_app.items():
        cats = {f.category for f in group}
        for rule in RULES:
            if rule.get("needs_tech") and not any(t in techs for t in rule["needs_tech"]):
                continue
            needed = set(rule.get("needs_category", []))
            if needed and not (needed & cats):
                continue
            ids = [f.id for f in group if f.category in needed] or [f.id for f in group]
            insights.append(Insight(rule["label"], app, rule["note"], rule["boost"], ids))
    return insights
