"""SECRET VALIDATION ENGINE — consome Gitleaks/Trufflehog/SecretFinder.

Objetivo: avaliar com segurança se o segredo PARECE funcional, sem causar
impacto. Por padrão (report-only), NÃO usa o segredo: apenas classifica
formato/entropia e marca para validação manual. Uma verificação de liveness
BENIGNA e read-only só é feita com opt-in explícito (--secret-liveness) e,
ainda assim, apenas para provedores com endpoint de verificação inócuo.

O valor do segredo NUNCA é gravado na evidência (somente um fingerprint
redigido). A exploração fica para o handoff manual.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_DIRECT, PROOF_SEMIDIRECT
from .base import BaseEngine

PATTERNS = {
    "github_pat": re.compile(r"ghp_[A-Za-z0-9]{36}"),
    "github_fine": re.compile(r"github_pat_[A-Za-z0-9_]{60,}"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "aws_akid": re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
}

# apenas provedores com verificação read-only inócua
LIVENESS = {
    "github_pat": ("GET", "https://api.github.com/user", "Authorization", "token {secret}"),
    "github_fine": ("GET", "https://api.github.com/user", "Authorization", "Bearer {secret}"),
}


def _fingerprint(secret: str) -> str:
    return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()[:16] + f" len={len(secret)}"


class SecretValidationEngine(BaseEngine):
    name = "secret_validation"
    categories = ["secret", "secret_leak", "exposed_secret", "credential"]
    escalation_class = "Segredo exposto -> acesso autenticado"
    needs_http = False

    def _collect_secrets(self, finding: Finding) -> list[tuple[str, str]]:
        """Devolve [(kind, secret)]. Fontes: extra.secret, extra.scanner_output (path)."""
        out: list[tuple[str, str]] = []
        if finding.extra.get("secret"):
            out.append((self._classify(finding.extra["secret"]), finding.extra["secret"]))
        for src in (finding.extra.get("scanner_output"),
                    *self.cfg.engagement.raw.get("secret_scanner_outputs", [])):
            if not src:
                continue
            p = Path(src)
            if p.exists():
                txt = p.read_text(encoding="utf-8", errors="replace")
                for kind, rx in PATTERNS.items():
                    for m in rx.findall(txt):
                        out.append((kind, m))
        # dedup
        seen = set(); uniq = []
        for k, s in out:
            if s in seen:
                continue
            seen.add(s); uniq.append((k, s))
        return uniq

    @staticmethod
    def _classify(secret: str) -> str:
        for kind, rx in PATTERNS.items():
            if rx.fullmatch(secret) or rx.search(secret):
                return kind
        return "generic"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        secrets = self._collect_secrets(finding)
        if not secrets:
            result.error = "nenhum segredo fornecido (extra.secret / scanner_output)"
            return
        result.marker = f"{len(secrets)} segredo(s) classificado(s) (valor redigido)"
        any_live = False
        for kind, secret in secrets:
            entry = {"kind": kind, "fingerprint": _fingerprint(secret)}
            if self.cfg.enable_secret_liveness and kind in LIVENESS:
                method, url, hname, hval = LIVENESS[kind]
                r = self.http.request(method, url, {hname: hval.format(secret=secret)})
                live = r.status == 200
                entry["liveness"] = "functional" if live else f"http {r.status}"
                any_live = any_live or live
                # NÃO grava corpo (pode conter dados da conta): só status
                result.add_attempt(f"liveness {kind}", {
                    "request": {"method": method, "url": url, "headers": {hname: "[redacted]"}, "body": ""},
                    "response": {"status": r.status, "headers": {}, "body_excerpt": "[redigido]", "elapsed_ms": 0},
                    "error": r.error,
                }, live)
                self.audit.strike(self.name, url, f"liveness {kind}", {"fp": entry["fingerprint"]},
                                  tool="builtin", result=entry["liveness"], fid=finding.id)
            else:
                entry["liveness"] = "não verificado (report-only)"
            result.extra.setdefault("secrets", []).append(entry)

        if self.cfg.enable_secret_liveness and any_live:
            result.confirmed = True
            self.finalize_score(result, proof_nature=PROOF_DIRECT, successes=self.repro_attempts,
                                reqresp=True, payload=True)
        else:
            result.confirmed = False
            result.extra["pending_manual"] = (
                "validação de liveness desabilitada ou sem confirmação; validar manualmente "
                "(--secret-liveness habilita verificação read-only inócua)")
            self.finalize_score(result, proof_nature=PROOF_SEMIDIRECT, successes=0, payload=True)
