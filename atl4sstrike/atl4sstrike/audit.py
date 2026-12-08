"""Trilha de auditoria — exploit-log.jsonl.

TUDO que o STRIKE faz contra um ativo é registrado: ação, engine, alvo,
payload/marcador utilizado, parâmetros, horário (UTC ISO-8601), ferramenta
envolvida e resultado. Append-only: cada linha é um evento imutável.

Responde: o que foi feito? quando? contra qual ativo? qual marcador?
"""

from __future__ import annotations

import json
import os
import socket
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._run_id = uuid.uuid4().hex[:12]
        self._host = socket.gethostname()
        self._operator = os.environ.get("ATL4S_OPERATOR") or os.environ.get("USER") or "unknown"

    @property
    def run_id(self) -> str:
        return self._run_id

    def event(self, action: str, **fields) -> dict:
        rec = {
            "ts": utcnow(),
            "run_id": self._run_id,
            "operator": self._operator,
            "host": self._host,
            "action": action,
        }
        rec.update(fields)
        line = json.dumps(rec, ensure_ascii=False, sort_keys=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return rec

    # atalhos semânticos
    def strike(self, engine: str, target: str, marker: str, params: dict,
               tool: str, result: str, fid: str | None = None, **extra) -> dict:
        return self.event(
            "strike",
            engine=engine, finding_id=fid, target=target,
            marker=marker, params=params, tool=tool, result=result, **extra,
        )

    def decision(self, kind: str, fid: str, detail: dict) -> dict:
        return self.event("decision", kind=kind, finding_id=fid, detail=detail)

    def info(self, message: str, **extra) -> dict:
        return self.event("info", message=message, **extra)

    def refusal(self, reason: str, **extra) -> dict:
        return self.event("refusal", reason=reason, **extra)
