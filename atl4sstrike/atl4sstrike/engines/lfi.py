"""LFI ENGINE — confirma inclusão/leitura local arbitrária (marcador benigno)."""

from __future__ import annotations

from ._fileread import FileReadMixin
from .base import BaseEngine


class LFIEngine(FileReadMixin, BaseEngine):
    name = "lfi"
    categories = ["lfi", "local_file_inclusion", "file_inclusion"]
    escalation_class = "LFI -> leitura arbitrária / possível RCE"
