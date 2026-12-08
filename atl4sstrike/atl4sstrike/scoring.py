"""Evidence Score — qualidade/confiança da PROVA, independente da severidade.

A severidade responde "se for verdade, qual o estrago". O Evidence Score
responde "o quanto eu realmente provei". Os dois eixos são desacoplados.

Eixos (total 0..100):
    reproducibility   0..30   quantas execuções consistentes
    proof_nature      0..30   indireto / semidireto / direto out-of-band
    artifacts         0..20   req/resp, screenshot, payload, saída de ferramenta
    determinism       0..10   independe de estado volátil / sem ruído de WAF-cache
    corroboration     0..10   confirmado por 2+ técnicas/engines distintas

Gate de promoção (ver promotion.py): além de um total mínimo, exige um
piso de proof_nature e de reproducibility — vários artefatos fracos NÃO
podem, somados, simular prova forte.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .version import SCORING_METHOD

# --- níveis nomeados por eixo ------------------------------------------------
PROOF_INDIRECT = 10     # diferença de tempo, mensagem de erro, status code
PROOF_SEMIDIRECT = 20   # conteúdo refletido, leitura parcial controlada
PROOF_DIRECT = 30       # callback/canário recebido, valor esperado retornado

ART_REQRESP = 8
ART_SCREENSHOT = 4
ART_PAYLOAD = 4
ART_TOOL_OUTPUT = 4

TIER_WEAK = "weak"          # 0..39   provável falso-positivo
TIER_PLAUSIBLE = "plausible"  # 40..69 revisão/ LAB
TIER_STRONG = "strong"      # 70..100 habilita promoção automática


@dataclass
class EvidenceScore:
    reproducibility: int = 0
    proof_nature: int = 0
    artifacts: int = 0
    determinism: int = 0
    corroboration: int = 0
    method: str = SCORING_METHOD
    notes: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return int(min(100, self.reproducibility + self.proof_nature
                       + self.artifacts + self.determinism + self.corroboration))

    @property
    def tier(self) -> str:
        t = self.total
        if t >= 70:
            return TIER_STRONG
        if t >= 40:
            return TIER_PLAUSIBLE
        return TIER_WEAK

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "tier": self.tier,
            "breakdown": {
                "reproducibility": self.reproducibility,
                "proof_nature": self.proof_nature,
                "artifacts": self.artifacts,
                "determinism": self.determinism,
                "corroboration": self.corroboration,
            },
            "method": self.method,
            "notes": self.notes,
        }


def score_reproducibility(successes: int, attempts: int) -> int:
    """0..30 conforme número de execuções consistentes bem-sucedidas."""
    if successes <= 0:
        return 0
    if successes == 1:
        return 10
    if 2 <= successes <= 3:
        return 20
    return 30  # N execuções determinísticas


def score_artifacts(*, reqresp: bool = False, screenshot: bool = False,
                    payload: bool = False, tool_output: bool = False) -> int:
    total = 0
    if reqresp:
        total += ART_REQRESP
    if screenshot:
        total += ART_SCREENSHOT
    if payload:
        total += ART_PAYLOAD
    if tool_output:
        total += ART_TOOL_OUTPUT
    return min(20, total)


def score_determinism(*, stable: bool = False, no_waf_cache_noise: bool = False) -> int:
    return (5 if stable else 0) + (5 if no_waf_cache_noise else 0)
