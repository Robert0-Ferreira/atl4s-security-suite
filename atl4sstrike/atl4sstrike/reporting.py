"""Relatórios — summary.json e summary.html (dashboard).

Dashboard exibe: Confirmed convertidos, Suspected restantes, taxa de
validação, qualidade média de evidência (Evidence Score), engines
utilizadas, PoCs geradas, insights de correlação e métricas de falso
positivo eliminado.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .audit import utcnow
from .findings import SEVERITIES


def build_summary(app: str, records: list[dict], insights: list[dict],
                  counts: dict) -> dict:
    confirmed = [r for r in records if r["decision"]["promoted"]]
    scores = [r["result"]["evidence_score"]["total"] for r in confirmed
              if r["result"].get("evidence_score")]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    by_tier = Counter(r["result"]["evidence_score"]["tier"] for r in records
                      if r["result"].get("evidence_score"))
    by_engine = Counter(r["result"]["engine"] for r in records)
    by_sev = Counter(r["finding"]["severity"] for r in confirmed)
    received = counts.get("suspected_received", len(records))
    validated = len([r for r in records if r["result"].get("confirmed")])
    promoted = len(confirmed)
    false_pos = len([r for r in records
                     if not r["result"].get("confirmed") and not r["result"].get("error")
                     and not r["result"].get("extra", {}).get("pending_manual")
                     and not r["result"].get("extra", {}).get("dry_run")])
    pending = len([r for r in records
                   if r["result"].get("extra", {}).get("pending_manual")])
    return {
        "module": "ATL4SSTRIKE",
        "app": app,
        "generated_at": utcnow(),
        "metrics": {
            "suspected_received": received,
            "validated": validated,
            "promoted": promoted,
            "false_positives_eliminated": false_pos,
            "pending_manual": pending,
            "validation_rate": round(promoted / received, 3) if received else 0.0,
            "avg_evidence_score": avg_score,
        },
        "by_tier": dict(by_tier),
        "by_engine": dict(by_engine),
        "confirmed_by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "correlation_insights": insights,
        "confirmed": [
            {
                "finding_id": r["finding"]["id"],
                "category": r["finding"]["category"],
                "severity": r["finding"]["severity"],
                "evidence_score": r["result"]["evidence_score"]["total"],
                "tier": r["result"]["evidence_score"]["tier"],
                "escalation_class": r["result"]["escalation_class"],
            }
            for r in confirmed
        ],
    }


def write_reports(summary: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    jp = out_dir / "summary.json"
    hp = out_dir / "summary.html"
    jp.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    hp.write_text(_render_dashboard(summary), encoding="utf-8")
    return jp, hp


def _tile(label: str, value, sub: str = "") -> str:
    return (f'<div class="tile"><div class="v">{html.escape(str(value))}</div>'
            f'<div class="l">{html.escape(label)}</div>'
            f'{f"<div class=s>{html.escape(sub)}</div>" if sub else ""}</div>')


def _render_dashboard(s: dict) -> str:
    m = s["metrics"]
    tiles = "".join([
        _tile("Suspected recebidos", m["suspected_received"]),
        _tile("Validados", m["validated"]),
        _tile("Promovidos -> CONFIRMED", m["promoted"]),
        _tile("Falsos positivos eliminados", m["false_positives_eliminated"]),
        _tile("Pendentes (manual)", m["pending_manual"]),
        _tile("Taxa de validação", f"{m['validation_rate']*100:.1f}%"),
        _tile("Evidence Score médio", f"{m['avg_evidence_score']}", "qualidade da prova"),
    ])
    tiers = "".join(f'<span class="pill t-{html.escape(k)}">{html.escape(k)}: {v}</span>'
                    for k, v in s.get("by_tier", {}).items())
    engines = "".join(f"<tr><td>{html.escape(k)}</td><td>{v}</td></tr>"
                      for k, v in s.get("by_engine", {}).items())
    confirmed = "".join(
        f"<tr><td><code>{html.escape(c['finding_id'])}</code></td>"
        f"<td>{html.escape(c['category'])}</td><td>{html.escape(c['severity'])}</td>"
        f"<td>{c['evidence_score']}</td><td class='t-{html.escape(c['tier'])}'>{html.escape(c['tier'])}</td>"
        f"<td>{html.escape(c['escalation_class'] or '')}</td></tr>"
        for c in s.get("confirmed", []))
    insights = "".join(
        f"<li><b>{html.escape(i['label'])}</b> ({html.escape(i['app'])}) — "
        f"{html.escape(i['note'])} <span class=boost>[{html.escape(i['boost'])}]</span></li>"
        for i in s.get("correlation_insights", []))
    return f"""<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="utf-8">
<title>ATL4SSTRIKE · {html.escape(s['app'])}</title><style>{_CSS}</style></head>
<body>
<header><span class="glyph">◎</span> ATL4S<b>STRIKE</b>
<span class="sub">validação ofensiva controlada · {html.escape(s['app'])}</span></header>
<main>
<section class="tiles">{tiles}</section>
<section><h2>Distribuição por tier de evidência</h2><div class="pills">{tiers or '—'}</div></section>
<section class="cols">
  <div><h2>Engines utilizadas</h2><table><tr><th>engine</th><th>findings</th></tr>{engines or ''}</table></div>
  <div><h2>Correlação</h2><ul class="insights">{insights or '<li>—</li>'}</ul></div>
</section>
<section><h2>Findings confirmados</h2>
<table class="wide"><tr><th>id</th><th>categoria</th><th>sev</th><th>score</th><th>tier</th><th>escalada</th></tr>
{confirmed or '<tr><td colspan=6>nenhum confirmado</td></tr>'}</table></section>
</main>
<footer>Gerado em {html.escape(s['generated_at'])} · Evidence Score é independente da severidade</footer>
</body></html>"""


_CSS = """
:root{--bg:#120a06;--fg:#f6ede6;--mut:#c9a;--line:#3a2418;--strike:#ff7a1a;--mag:#ff2d78;--card:#1b0f08}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 ui-sans-serif,system-ui,sans-serif}
header{display:flex;align-items:baseline;gap:.7rem;padding:1.1rem 1.5rem;border-bottom:1px solid var(--line);font-size:1.3rem}
header b{color:var(--strike)}.glyph{color:var(--strike)}.sub{color:var(--mut);font-size:.9rem;margin-left:auto}
main{padding:1.2rem 1.5rem;max-width:1100px;margin:auto}h2{font-size:1rem;color:var(--mut);text-transform:uppercase;letter-spacing:1px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem;margin-bottom:1.5rem}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem}
.tile .v{font-size:1.9rem;font-weight:800;color:var(--strike)}.tile .l{color:var(--mut);font-size:.85rem}
.tile .s{color:var(--mag);font-size:.75rem}
.pills{display:flex;gap:.5rem;flex-wrap:wrap}.pill{padding:.3rem .7rem;border-radius:99px;background:var(--card);border:1px solid var(--line)}
.t-strong{color:var(--strike)}.t-plausible{color:#ffcf99}.t-weak{color:#999}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:1.5rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{text-align:left;padding:.35rem .6rem;border-bottom:1px solid var(--line);font-size:.9rem}
th{color:var(--mut);font-weight:600}code{color:var(--mag)}
.insights{padding-left:1.1rem}.insights li{margin:.3rem 0}.boost{color:var(--strike);font-size:.8rem}
footer{padding:1rem 1.5rem;border-top:1px solid var(--line);color:var(--mut);font-size:.8rem}
@media(max-width:720px){.cols{grid-template-columns:1fr}}
"""
