"""Modelo de evidência produzido por cada engine.

Cada confirmação gera:
    evidence.json     estruturado (abaixo)
    evidence.html     visualização legível
    request/response  embutidos nos attempts
    screenshot        opcional (se habilitado e houver ferramenta)

O resultado de um engine é um EngineResult, que carrega:
    confirmed         bool — a propriedade foi provada?
    escalation_class  ex.: "SSTI -> RCE" (classe apontada no handoff)
    score             EvidenceScore
    marker            marcador benigno utilizado (texto)
    attempts          lista de tentativas (req/resp etc.)
    proof_nature      nível da prova obtida (ver scoring)
    tool              ferramenta externa usada, se houver
    extra             contexto adicional
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from pathlib import Path

from .audit import utcnow
from .scoring import EvidenceScore


@dataclass
class EngineResult:
    finding_id: str
    engine: str
    app: str
    confirmed: bool = False
    escalation_class: str = ""
    marker: str = ""
    proof_nature: int = 0
    tool: str = ""
    attempts: list[dict] = field(default_factory=list)
    score: EvidenceScore = field(default_factory=EvidenceScore)
    extra: dict = field(default_factory=dict)
    error: str = ""

    def add_attempt(self, label: str, evidence: dict, success: bool) -> None:
        self.attempts.append({"label": label, "success": success, "evidence": evidence})

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "engine": self.engine,
            "app": self.app,
            "confirmed": self.confirmed,
            "escalation_class": self.escalation_class,
            "marker": self.marker,
            "proof_nature": self.proof_nature,
            "tool": self.tool,
            "attempts": self.attempts,
            "evidence_score": self.score.to_dict(),
            "extra": self.extra,
            "error": self.error,
            "assessed_at": utcnow(),
        }


def write_evidence(result: EngineResult, out_dir: Path) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = result.to_dict()
    (out_dir / "evidence.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "evidence.html").write_text(_render_html(payload), encoding="utf-8")
    return payload


def _render_html(ev: dict) -> str:
    sc = ev["evidence_score"]
    rows = "".join(
        f"<tr><td>{html.escape(k)}</td><td>{v}</td></tr>"
        for k, v in sc["breakdown"].items()
    )
    attempts = "".join(_attempt_html(a) for a in ev.get("attempts", []))
    status = "CONFIRMED" if ev["confirmed"] else "SUSPECTED"
    return f"""<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="utf-8">
<title>ATL4SSTRIKE · evidência {html.escape(ev['finding_id'])}</title>
<style>{_CSS}</style></head>
<body>
<header><span class="glyph">◎</span> ATL4S<b>STRIKE</b>
<span class="status {status.lower()}">{status}</span></header>
<main>
<h1>{html.escape(ev['engine'])} · {html.escape(ev['finding_id'])}</h1>
<p class="meta">app: <b>{html.escape(ev['app'])}</b> · marcador benigno:
<code>{html.escape(ev['marker'])}</code> · ferramenta:
<code>{html.escape(ev['tool'] or '—')}</code></p>
<div class="card">
  <div class="score">{sc['total']}<span>/100</span></div>
  <div class="tier tier-{sc['tier']}">{sc['tier'].upper()}</div>
  <table>{rows}</table>
</div>
<p class="esc">Classe de escalada apontada: <b>{html.escape(ev['escalation_class'] or '—')}</b></p>
<h2>Tentativas</h2>{attempts}
</main>
<footer>Evidência gerada por {html.escape(sc['method'])} · {html.escape(ev['assessed_at'])}</footer>
</body></html>"""


def _attempt_html(a: dict) -> str:
    ev = a.get("evidence", {})
    req = ev.get("request", {})
    resp = ev.get("response", {})
    ok = "ok" if a["success"] else "no"
    return f"""<div class="attempt {ok}">
<h3>{html.escape(a['label'])} <span class="badge">{'sucesso' if a['success'] else 'sem sinal'}</span></h3>
<pre class="req">{html.escape(req.get('method',''))} {html.escape(req.get('url',''))}
{html.escape(json.dumps(req.get('headers',{}), ensure_ascii=False))}
{html.escape((req.get('body') or '')[:800])}</pre>
<pre class="resp">HTTP {resp.get('status','')}  ({resp.get('elapsed_ms','?')} ms)
{html.escape((resp.get('body_excerpt') or '')[:800])}</pre>
</div>"""


_CSS = """
:root{--bg:#120a06;--fg:#f6ede6;--mut:#b99;--line:#3a2418;--strike:#ff7a1a;--mag:#ff2d78}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 ui-sans-serif,system-ui,sans-serif;
background:var(--bg);color:var(--fg)}
header{display:flex;align-items:center;gap:.6rem;padding:1rem 1.4rem;border-bottom:1px solid var(--line);
font-size:1.2rem;letter-spacing:.5px}header b{color:var(--strike)}
.glyph{color:var(--strike);font-size:1.4rem}
.status{margin-left:auto;font-size:.7rem;padding:.25rem .6rem;border-radius:99px;letter-spacing:1px}
.status.confirmed{background:var(--strike);color:#120a06;font-weight:700}
.status.suspected{border:1px solid var(--mut);color:var(--mut)}
main{padding:1.2rem 1.4rem;max-width:900px}h1{font-size:1.25rem;margin:.2rem 0}
.meta{color:var(--mut)}code{background:#1e120a;padding:.1rem .35rem;border-radius:4px;color:var(--mag)}
.card{display:flex;align-items:center;gap:1.4rem;background:#1b0f08;border:1px solid var(--line);
border-radius:12px;padding:1rem 1.2rem;margin:1rem 0}
.score{font-size:2.6rem;font-weight:800;color:var(--strike)}.score span{font-size:1rem;color:var(--mut)}
.tier{font-weight:700;padding:.3rem .7rem;border-radius:8px}
.tier-strong{background:var(--strike);color:#120a06}.tier-plausible{background:#7a4a12;color:#ffd9b0}
.tier-weak{background:#333;color:#bbb}
table{border-collapse:collapse;margin-left:auto}table td{padding:.15rem .7rem;border-bottom:1px solid var(--line)}
.esc{color:var(--mag)}
.attempt{border:1px solid var(--line);border-radius:10px;padding:.6rem .9rem;margin:.6rem 0;background:#170d07}
.attempt.ok{border-left:3px solid var(--strike)}.attempt.no{border-left:3px solid #555}
.badge{font-size:.7rem;color:var(--mut)}
pre{background:#0d0703;border-radius:8px;padding:.6rem;overflow:auto;font-size:.8rem;color:#d9cabe}
pre.resp{color:#bfe}
footer{padding:1rem 1.4rem;color:var(--mut);border-top:1px solid var(--line);font-size:.8rem}
"""
