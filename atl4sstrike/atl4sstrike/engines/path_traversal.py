"""PATH TRAVERSAL ENGINE — confirma escape de diretório (marcador benigno)."""

from __future__ import annotations

from ._fileread import FileReadMixin
from .base import BaseEngine


class PathTraversalEngine(FileReadMixin, BaseEngine):
    name = "path_traversal"
    categories = ["path_traversal", "path-traversal", "traversal", "directory_traversal"]
    escalation_class = "Path Traversal -> leitura arbitrária de arquivo"
