"""Resolução de workspace agnóstico.

Nenhum caminho fixo (~/hacking etc.). A raiz do workspace vem, nesta ordem
de precedência:

    1. --workspace <path>            (argumento de linha de comando)
    2. --project <name>              (subpasta sob a base padrão)
    3. variável de ambiente ATL4S_WORKSPACE
    4. diretório atual

Layout por aplicação (nunca misturar aplicações):

    <workspace>/
      <app>/                         ex.: portal.alvo.com, api.alvo.com
        findings/                    entrada (cópia/symlink dos findings do VULN)
        evidence/<engine>/<fid>/     evidência por finding
        poc/                         poc.md por finding confirmado
        handoff/                     handoff.json por finding confirmado
        reports/                     summary.json / summary.html
        exploit-log.jsonl            trilha de auditoria da aplicação
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(name: str) -> str:
    name = _SAFE.sub("_", name.strip())
    return name.strip("._-") or "default"


class Workspace:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()

    @classmethod
    def resolve(cls, workspace: str | None = None, project: str | None = None,
                base: str | None = None) -> "Workspace":
        if workspace:
            root = Path(workspace)
        elif project:
            base_dir = Path(base or os.environ.get("ATL4S_WORKSPACE") or Path.cwd())
            root = base_dir / _slug(project)
        elif os.environ.get("ATL4S_WORKSPACE"):
            root = Path(os.environ["ATL4S_WORKSPACE"])
        else:
            root = Path.cwd()
        root.mkdir(parents=True, exist_ok=True)
        return cls(root)

    # --- paths por aplicação -------------------------------------------------
    def app_dir(self, app: str) -> Path:
        d = self.root / _slug(app)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def findings_dir(self, app: str) -> Path:
        return self._sub(app, "findings")

    def evidence_dir(self, app: str, engine: str, fid: str) -> Path:
        return self._sub(app, "evidence", _slug(engine), _slug(fid))

    def poc_dir(self, app: str) -> Path:
        return self._sub(app, "poc")

    def handoff_dir(self, app: str) -> Path:
        return self._sub(app, "handoff")

    def reports_dir(self, app: str) -> Path:
        return self._sub(app, "reports")

    def exploit_log(self, app: str) -> Path:
        return self.app_dir(app) / "exploit-log.jsonl"

    def _sub(self, app: str, *parts: str) -> Path:
        d = self.app_dir(app)
        for p in parts:
            d = d / p
        d.mkdir(parents=True, exist_ok=True)
        return d
