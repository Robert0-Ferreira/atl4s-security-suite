"""SSTI ENGINE — confirma avaliação de expressão com marcador aritmético benigno.

Prova que o template engine avalia entrada do usuário enviando uma conta
inofensiva (ex.: 73*97) em sintaxes comuns e verificando se o resultado
(7081) aparece refletido — sem que a expressão literal apareça. Isso
demonstra a propriedade que leva a RCE, SEM executar comando algum.
"""

from __future__ import annotations

import random

from ..evidence import EngineResult
from ..findings import Finding
from ..inject import build_request
from ..scoring import PROOF_DIRECT
from .base import BaseEngine

def _syntaxes(a: int, b: int) -> list[str]:
    """Sintaxes benignas comuns a diferentes template engines (Jinja2, Twig,
    Freemarker, ERB, Velocity...). Só multiplicação de inteiros."""
    return [
        "{{%d*%d}}" % (a, b),      # Jinja2 / Twig
        "${%d*%d}" % (a, b),       # Freemarker / JSP EL
        "${{%d*%d}}" % (a, b),     # variações
        "#{%d*%d}" % (a, b),       # Ruby / Thymeleaf
        "<%%= %d*%d %%>" % (a, b),  # ERB
        "{%d*%d}" % (a, b),        # fallback
    ]


class SSTIEngine(BaseEngine):
    name = "ssti"
    categories = ["ssti"]
    escalation_class = "SSTI -> RCE"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        a, b = random.randint(40, 99), random.randint(40, 99)
        expected = str(a * b)
        literal = f"{a}*{b}"
        result.marker = f"benign arithmetic {literal} -> {expected}"
        successes = 0
        for attempt in range(self.repro_attempts):
            for tmpl in dict.fromkeys(_syntaxes(a, b)):
                method, url, headers, body = build_request(finding, tmpl)
                r = self.http.request(method, url, headers, body)
                hit = expected in r.body and literal not in r.body
                result.add_attempt(f"ssti {tmpl!r} (try {attempt+1})", r.as_evidence(), hit)
                self.audit.strike(self.name, url, tmpl, {"param": finding.param},
                                  tool="builtin", result="hit" if hit else "miss",
                                  fid=finding.id)
                if hit:
                    successes += 1
                    break  # uma sintaxe basta por tentativa
        result.confirmed = successes >= 1
        if result.confirmed:
            # resultado computado refletido (literal ausente) = prova direta de avaliação
            self.finalize_score(result, proof_nature=PROOF_DIRECT, successes=successes,
                                tool_output=False)
            result.extra["engine_detected"] = "expressão avaliada (resultado computado refletido)"
