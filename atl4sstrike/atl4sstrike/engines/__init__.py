"""Registro de engines do ATL4SSTRIKE.

Cada engine é responsável por UMA categoria (ou família). O registro mapeia
nome -> classe e permite seleção por --engines.
"""

from __future__ import annotations

from .authorization import AuthorizationEngine
from .base import BaseEngine
from .jwt import JWTEngine
from .lfi import LFIEngine
from .open_redirect import OpenRedirectEngine
from .path_traversal import PathTraversalEngine
from .secret_validation import SecretValidationEngine
from .session import SessionEngine
from .sqli import SQLiEngine
from .ssrf import SSRFEngine
from .ssti import SSTIEngine
from .tech_aware import TechAwareEngine
from .upload import UploadEngine

ALL_ENGINES: list[type[BaseEngine]] = [
    SQLiEngine,
    LFIEngine,
    PathTraversalEngine,
    SSTIEngine,
    UploadEngine,
    SSRFEngine,
    OpenRedirectEngine,
    JWTEngine,
    SessionEngine,
    AuthorizationEngine,
    SecretValidationEngine,
    TechAwareEngine,
]

ENGINES_BY_NAME = {e.name: e for e in ALL_ENGINES}


def build_engines(names, cfg, http, audit) -> list[BaseEngine]:
    selected = ALL_ENGINES if not names else [ENGINES_BY_NAME[n] for n in names
                                              if n in ENGINES_BY_NAME]
    return [cls(cfg, http, audit) for cls in selected]
