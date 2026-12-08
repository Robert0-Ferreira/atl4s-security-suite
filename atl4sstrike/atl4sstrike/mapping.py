"""Carrega a tabela de mapeamento classe -> próximo passo (next_step)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).parent / "data" / "mapping.json"


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def next_step_for(engine_name: str, escalation_class: str = "") -> dict:
    data = _load()
    entry = data.get("classes", {}).get(engine_name)
    if not entry:
        return {
            "escalation_class": escalation_class or "desconhecida",
            "tooling": "manual",
            "technique_ref": "sem mapeamento",
            "operator_note": "sem sugestão automática; conduzir manualmente",
            "map_version": data.get("version"),
        }
    out = dict(entry)
    out["map_version"] = data.get("version")
    return out
