"""Geração de poc.md para cada finding confirmado.

A PoC documenta a CONFIRMAÇÃO NÃO destrutiva: passo a passo, marcador
benigno utilizado, requisição/resposta e resultado. Ela prova que a
condição existe e é reproduzível — não é uma receita de exploração. O
caminho de exploração é apenas apontado (ver handoff/next_step).
"""

from __future__ import annotations

from pathlib import Path

from .evidence import EngineResult
from .findings import Finding
from .mapping import next_step_for


def build_poc_md(finding: Finding, result: EngineResult, handoff: dict) -> str:
    ns = next_step_for(result.engine, result.escalation_class)
    sc = result.score
    lines = [
        f"# PoC — {finding.id} · {result.engine}",
        "",
        f"- **Aplicação:** {finding.app}",
        f"- **Ativo:** {finding.url or finding.app}",
        f"- **Parâmetro:** {finding.param or '—'}",
        f"- **Categoria:** {finding.category} · **Severidade:** {finding.severity}",
        f"- **Status:** CONFIRMED",
        f"- **Evidence Score:** {sc.total}/100 ({sc.tier}) "
        f"[repro={sc.reproducibility} proof={sc.proof_nature} art={sc.artifacts} "
        f"det={sc.determinism} corr={sc.corroboration}]",
        f"- **Marcador benigno:** `{result.marker}`",
        f"- **Classe de escalada:** {result.escalation_class}",
        "",
        "## Passo a passo (confirmação não destrutiva)",
        "",
    ]
    for i, a in enumerate(result.attempts, 1):
        ev = a.get("evidence", {})
        req = ev.get("request", {})
        resp = ev.get("response", {})
        lines += [
            f"### {i}. {a['label']} — {'sucesso' if a['success'] else 'sem sinal'}",
            "",
            "```http",
            f"{req.get('method','')} {req.get('url','')}".strip(),
            (req.get("body") or "").strip(),
            "```",
            "",
            "```",
            f"HTTP {resp.get('status','')}  ({resp.get('elapsed_ms','?')} ms)",
            (resp.get("body_excerpt") or "")[:600],
            "```",
            "",
        ]
    lines += [
        "## Próximo passo (handoff — manual)",
        "",
        f"> {ns.get('operator_note','')}",
        "",
        f"- **Ferramenta sugerida:** {ns.get('tooling','manual')}",
    ]
    if ns.get("msf_search"):
        lines.append(f"- **Metasploit (busca):** `{ns['msf_search']}`"
                     + (f" · categoria `{ns['msf_category']}`" if ns.get("msf_category") else ""))
    lines += [
        f"- **Referência da técnica:** {ns.get('technique_ref','—')}",
        "",
        "_A exploração é conduzida manualmente pelo operador, dentro da autorização "
        "do engajamento. Este documento prova a existência da condição; não é uma "
        "receita pronta de ataque._",
        "",
    ]
    return "\n".join(lines)


def write_poc(finding: Finding, result: EngineResult, handoff: dict, out_dir: Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{finding.id}.poc.md"
    path.write_text(build_poc_md(finding, result, handoff), encoding="utf-8")
    return path
