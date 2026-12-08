"""CLI do ATL4SSTRIKE."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .banner import banner
from .config import (MODE_AUTHORIZED, MODE_LAB, PROFILES, AuthorizationError,
                     Engagement, RunConfig)
from .engines import ALL_ENGINES, ENGINES_BY_NAME
from .runner import run as run_pipeline
from .version import __version__
from .workspace import Workspace


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--workspace", help="raiz do workspace (precedência máxima)")
    p.add_argument("--project", help="nome do projeto (subpasta sob a base/ATL4S_WORKSPACE)")
    p.add_argument("--no-color", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="atl4sstrike",
        description="ATL4SSTRIKE — validação ofensiva controlada da suíte ATL4S. "
                    "Confirma vulnerabilidades com marcadores benignos, pontua a "
                    "evidência e gera handoff para exploração manual. NÃO executa "
                    "RCE/webshell/exfiltração.")
    ap.add_argument("--version", action="version", version=f"ATL4SSTRIKE {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    # run
    r = sub.add_parser("run", help="executa a validação sobre findings do ATL4SVULN")
    _add_common(r)
    r.add_argument("--authorized", action="store_true",
                   help="declara ciência/autorização do engajamento (OBRIGATÓRIO)")
    r.add_argument("--engagement-file", required=True,
                   help="JSON de engajamento (escopo, janela, identidades de teste)")
    r.add_argument("--findings", nargs="+", required=True,
                   help="findings.jsonl / summary.json do ATL4SVULN")
    r.add_argument("--technologies", help="technologies.txt (para tech-aware strike)")
    r.add_argument("--mode", choices=[MODE_AUTHORIZED, MODE_LAB], default=MODE_AUTHORIZED)
    r.add_argument("--profile", choices=list(PROFILES), default="normal")
    r.add_argument("--engines", nargs="+", choices=list(ENGINES_BY_NAME),
                   help="subconjunto de engines (default: todos)")
    r.add_argument("--dry-run", action="store_true",
                   help="não dispara nada; valida escopo/config e registra intenção")
    r.add_argument("--secret-liveness", action="store_true",
                   help="habilita verificação read-only inócua de segredos (opt-in)")
    r.add_argument("--insecure", action="store_true", help="não verifica TLS do alvo")

    # list-engines
    le = sub.add_parser("list-engines", help="lista engines e categorias")
    _add_common(le)

    # scaffold
    sc = sub.add_parser("init-engagement", help="gera um engagement-file de exemplo")
    sc.add_argument("--out", default="engagement.json")
    return ap


def cmd_run(args) -> int:
    print(banner(args.no_color), file=sys.stderr)
    try:
        engagement = Engagement.load(args.engagement_file)
    except FileNotFoundError:
        print(f"[erro] engagement-file não encontrado: {args.engagement_file}", file=sys.stderr)
        return 2
    cfg = RunConfig(
        engagement=engagement, mode=args.mode, profile=args.profile,
        authorized=args.authorized, engines=args.engines, dry_run=args.dry_run,
        enable_secret_liveness=args.secret_liveness,
    )
    try:
        cfg.gate()
    except AuthorizationError as e:
        print(f"[gate de autorização] {e}", file=sys.stderr)
        return 3
    ws = Workspace.resolve(args.workspace, args.project)
    result = run_pipeline(cfg, ws, [Path(p) for p in args.findings],
                          Path(args.technologies) if args.technologies else None,
                          verify_tls=not args.insecure)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    t = result["totals"]
    print(f"\n[ok] recebidos={t['received']} validados={t['validated']} "
          f"promovidos={t['promoted']} · workspace={ws.root}", file=sys.stderr)
    return 0


def cmd_list_engines(args) -> int:
    print(banner(args.no_color), file=sys.stderr)
    for e in ALL_ENGINES:
        print(f"  {e.name:<18} {', '.join(e.categories)}")
        print(f"  {'':<18} escalada: {e.escalation_class}")
    return 0


def cmd_init_engagement(args) -> int:
    sample = {
        "name": "exemplo-engajamento",
        "operator": "operador@empresa",
        "ticket": "PENTEST-123",
        "start": "2026-12-01", "end": "2026-12-31",
        "authorized_targets": ["*.alvo.com", "portal.alvo.com"],
        "out_of_scope": ["billing.alvo.com"],
        "callback_base": "http://canary.meu-dominio-controlado.com:8099",
        "callback_hits_file": "/tmp/canary-hits.jsonl",
        "test_identities": [
            {"label": "userA", "headers": {"Authorization": "Bearer TOKEN_A"}},
            {"label": "userB", "headers": {"Authorization": "Bearer TOKEN_B"},
             "owns": "https://api.alvo.com/orders/1001"}
        ],
        "lfi_proof": {"path": "etc/hostname", "signature": ""},
        "sqlmap_extra_args": [],
        "secret_scanner_outputs": []
    }
    Path(args.out).write_text(json.dumps(sample, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[ok] engagement de exemplo escrito em {args.out}")
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "list-engines":
        return cmd_list_engines(args)
    if args.command == "init-engagement":
        return cmd_init_engagement(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
