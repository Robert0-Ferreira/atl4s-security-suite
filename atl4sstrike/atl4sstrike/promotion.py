"""Gate de promoção SUSPECTED -> CONFIRMED.

A promoção automática NÃO depende apenas do total do Evidence Score. Além
do total mínimo (por modo), exige pisos independentes:

    proof_nature >= min_proof_nature   (não basta somar artefatos fracos)
    reproducibility >= min_reproducibility

Sem prova direta/semidireta suficiente OU sem reprodutibilidade mínima, o
finding permanece SUSPECTED e é marcado para revisão manual.
"""

from __future__ import annotations

from dataclasses import dataclass

from .evidence import EngineResult
from .findings import STATUS_CONFIRMED, STATUS_SUSPECTED


@dataclass
class PromotionDecision:
    promoted: bool
    new_status: str
    reasons: list[str]


def decide(result: EngineResult, thresholds: dict) -> PromotionDecision:
    sc = result.score
    reasons: list[str] = []

    if not result.confirmed:
        return PromotionDecision(False, STATUS_SUSPECTED, ["engine não confirmou a propriedade"])

    if sc.total < thresholds["min_total"]:
        reasons.append(f"total {sc.total} < {thresholds['min_total']}")
    if sc.proof_nature < thresholds["min_proof_nature"]:
        reasons.append(
            f"proof_nature {sc.proof_nature} < {thresholds['min_proof_nature']} "
            "(prova insuficientemente direta)")
    if sc.reproducibility < thresholds["min_reproducibility"]:
        reasons.append(
            f"reproducibility {sc.reproducibility} < {thresholds['min_reproducibility']}")

    if reasons:
        reasons.insert(0, "gate não satisfeito; mantém SUSPECTED para revisão manual")
        return PromotionDecision(False, STATUS_SUSPECTED, reasons)

    return PromotionDecision(
        True, STATUS_CONFIRMED,
        [f"gate satisfeito: total={sc.total} proof_nature={sc.proof_nature} "
         f"reproducibility={sc.reproducibility} tier={sc.tier}"])
