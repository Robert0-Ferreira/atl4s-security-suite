"""Deduplicação — jamais gerar múltiplos findings para a mesma evidência.

A chave considera app + categoria + método + URL + parâmetro. Findings com
a mesma chave são colapsados; o de maior severidade (e, em empate, o que já
estiver CONFIRMED) é mantido como representativo, registrando os ids
absorvidos em `extra['dedup_merged']`.
"""

from __future__ import annotations

from .findings import SEVERITIES, STATUS_CONFIRMED, Finding


def _rank(f: Finding) -> tuple[int, int]:
    sev = SEVERITIES.index(f.severity) if f.severity in SEVERITIES else len(SEVERITIES)
    confirmed = 0 if f.status == STATUS_CONFIRMED else 1
    return (confirmed, sev)  # menor é melhor


def deduplicate(findings: list[Finding]) -> list[Finding]:
    buckets: dict[str, list[Finding]] = {}
    for f in findings:
        buckets.setdefault(f.key(), []).append(f)

    result: list[Finding] = []
    for key, group in buckets.items():
        if len(group) == 1:
            result.append(group[0])
            continue
        group.sort(key=_rank)
        keep = group[0]
        merged = [g.id for g in group[1:]]
        keep.extra = dict(keep.extra)
        keep.extra["dedup_merged"] = merged
        result.append(keep)
    return result
