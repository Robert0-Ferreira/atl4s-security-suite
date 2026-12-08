"""Orquestração: findings -> confirmação -> promoção -> evidência/poc/handoff -> relatórios.

Separação por aplicação é rígida: cada app tem findings, evidência, poc,
handoff e relatório totalmente independentes.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from .audit import AuditLog
from .config import RunConfig
from .correlation import correlate
from .dedup import deduplicate
from .engines import build_engines
from .evidence import write_evidence
from .findings import Finding, load_findings, load_technologies
from .handoff import build_handoff, write_handoff
from .httpclient import HttpClient
from .poc import write_poc
from .promotion import decide
from .ratelimit import RateLimiter
from .reporting import build_summary, write_reports
from .workspace import Workspace


def run(cfg: RunConfig, ws: Workspace, finding_paths: list[Path],
        tech_path: Path | None = None, verify_tls: bool = True) -> dict:
    cfg.gate()  # levanta AuthorizationError se não autorizado
    findings = deduplicate(load_findings(finding_paths))
    technologies = load_technologies(tech_path) if tech_path else []

    # agrupar por aplicação
    by_app: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_app[f.app].append(f)

    rate = RateLimiter(cfg.profile_params["req_per_sec"])
    http = HttpClient(rate, verify_tls=verify_tls)

    overall = {"apps": {}, "totals": {"promoted": 0, "validated": 0, "received": len(findings)}}

    for app, app_findings in by_app.items():
        audit = AuditLog(ws.exploit_log(app))
        audit.info("run start", app=app, mode=cfg.mode, profile=cfg.profile,
                   engagement=cfg.engagement.name, findings=len(app_findings))
        engines = build_engines(cfg.engines, cfg, http, audit)
        insights = [i.to_dict() for i in correlate(app_findings, technologies)]
        records = []

        for finding in app_findings:
            engine = next((e for e in engines if e.handles(finding)), None)
            if engine is None:
                continue
            result = engine.run(finding)
            thresholds = cfg.promote_thresholds
            decision = decide(result, thresholds)
            # auditoria da decisão
            audit.decision("promotion", finding.id, {
                "promoted": decision.promoted, "status": decision.new_status,
                "reasons": decision.reasons,
                "evidence_score": result.score.total, "tier": result.score.tier})

            ev_dir = ws.evidence_dir(app, result.engine, finding.id)
            ev_payload = write_evidence(result, ev_dir)

            if decision.promoted:
                finding.status = decision.new_status
                handoff = build_handoff(finding, result, ev_dir / "evidence.json")
                write_handoff(handoff, ws.handoff_dir(app))
                write_poc(finding, result, handoff, ws.poc_dir(app))
            records.append({
                "finding": finding.__dict__,
                "result": ev_payload,
                "decision": {"promoted": decision.promoted, "status": decision.new_status,
                             "reasons": decision.reasons},
            })

        summary = build_summary(app, records, insights,
                                {"suspected_received": len(app_findings)})
        jp, hp = write_reports(summary, ws.reports_dir(app))
        audit.info("run end", app=app, promoted=summary["metrics"]["promoted"],
                   report=str(hp))
        overall["apps"][app] = {
            "report_json": str(jp), "report_html": str(hp),
            "metrics": summary["metrics"],
        }
        overall["totals"]["promoted"] += summary["metrics"]["promoted"]
        overall["totals"]["validated"] += summary["metrics"]["validated"]

    return overall
