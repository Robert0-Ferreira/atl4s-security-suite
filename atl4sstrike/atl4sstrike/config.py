"""Configuração, gate de autorização, modos e perfis.

POSTURA ÉTICA (requisito obrigatório):
O STRIKE é um módulo ofensivo e NÃO inicia nenhum engine sem autorização
declarada. São exigidos, cumulativamente:

    --authorized                flag explícita de ciência do operador
    --engagement-file <json>    arquivo de engajamento com escopo e janela

Todo alvo é checado contra o escopo antes de qualquer ação. Alvo fora de
escopo é RECUSADO e registrado na trilha de auditoria — nunca tocado.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


class AuthorizationError(Exception):
    """Levantada quando o gate de autorização não é satisfeito."""


# --- Modos operacionais ------------------------------------------------------
MODE_AUTHORIZED = "authorized"   # padrão: produção / bug bounty / red team / cliente
MODE_LAB = "lab"                 # labs / CTFs / ambientes próprios

# --- Perfis (intensidade) ----------------------------------------------------
# req_per_sec e threads limitam o ritmo; promote_threshold ajusta o gate.
PROFILES = {
    "light":      {"req_per_sec": 0.5, "threads": 1, "repro_attempts": 1},
    "normal":     {"req_per_sec": 2.0, "threads": 2, "repro_attempts": 2},
    "aggressive": {"req_per_sec": 5.0, "threads": 4, "repro_attempts": 3},
    "deep":       {"req_per_sec": 3.0, "threads": 3, "repro_attempts": 4},
}

# Limiares de promoção do Evidence Score por modo (ver scoring.py).
PROMOTE_THRESHOLDS = {
    MODE_AUTHORIZED: {"min_total": 70, "min_proof_nature": 20, "min_reproducibility": 20},
    MODE_LAB:        {"min_total": 50, "min_proof_nature": 20, "min_reproducibility": 10},
}


@dataclass
class Engagement:
    """Arquivo de engajamento — define o escopo autorizado."""
    name: str
    operator: str = "unknown"
    authorized_targets: list[str] = field(default_factory=list)  # host globs
    out_of_scope: list[str] = field(default_factory=list)
    start: str | None = None   # ISO date
    end: str | None = None     # ISO date
    ticket: str | None = None
    notes: str | None = None
    # identidades de teste controladas p/ engine de autorização (IDOR etc.)
    test_identities: list[dict] = field(default_factory=list)
    # endpoint de callback controlado p/ SSRF/OOB
    callback_base: str | None = None
    raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Engagement":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            name=data.get("name") or Path(path).stem,
            operator=data.get("operator", "unknown"),
            authorized_targets=list(data.get("authorized_targets", [])),
            out_of_scope=list(data.get("out_of_scope", [])),
            start=data.get("start"),
            end=data.get("end"),
            ticket=data.get("ticket"),
            notes=data.get("notes"),
            test_identities=list(data.get("test_identities", [])),
            callback_base=data.get("callback_base"),
            raw=data,
        )

    def window_ok(self, today: date | None = None) -> bool:
        today = today or datetime.now(timezone.utc).date()
        if self.start and today < date.fromisoformat(self.start):
            return False
        if self.end and today > date.fromisoformat(self.end):
            return False
        return True

    @staticmethod
    def _host(target: str) -> str:
        if "://" in target:
            return (urlparse(target).hostname or "").lower()
        return target.split("/")[0].split(":")[0].lower()

    def in_scope(self, target: str) -> bool:
        host = self._host(target)
        if not host:
            return False
        for pat in self.out_of_scope:
            if fnmatch.fnmatch(host, pat.lower()):
                return False
        for pat in self.authorized_targets:
            if fnmatch.fnmatch(host, pat.lower()):
                return True
        return False


@dataclass
class RunConfig:
    engagement: Engagement
    mode: str = MODE_AUTHORIZED
    profile: str = "normal"
    authorized: bool = False
    engines: list[str] | None = None        # None = todos habilitados
    dry_run: bool = False
    enable_secret_liveness: bool = False     # validação ativa de segredo (opt-in)
    enable_screenshots: bool = False

    def gate(self) -> None:
        """Aplica o gate de autorização. Levanta AuthorizationError se falhar."""
        if not self.authorized:
            raise AuthorizationError(
                "Autorização ausente: use --authorized para declarar ciência do engajamento."
            )
        if not self.engagement or not self.engagement.authorized_targets:
            raise AuthorizationError(
                "Engagement sem escopo: forneça --engagement-file com authorized_targets."
            )
        if not self.engagement.window_ok():
            raise AuthorizationError(
                "Fora da janela do engajamento (start/end). Ajuste as datas ou o engagement-file."
            )

    @property
    def profile_params(self) -> dict:
        return PROFILES.get(self.profile, PROFILES["normal"])

    @property
    def promote_thresholds(self) -> dict:
        return PROMOTE_THRESHOLDS.get(self.mode, PROMOTE_THRESHOLDS[MODE_AUTHORIZED])
