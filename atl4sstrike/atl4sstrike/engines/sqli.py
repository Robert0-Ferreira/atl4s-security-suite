"""SQLi ENGINE — orquestra o SQLMap em MODO CONFIRMAÇÃO.

O STRIKE não escreve injeção de SQL: ele chama a ferramenta pública SQLMap
com um conjunto de flags restrito a confirmar e fazer fingerprint mínimo
(banner, usuário atual). Flags destrutivas/de extração em massa
(--dump, --dump-all, --os-shell, --os-pwn, --sql-shell, --file-write,
--file-read) são PROIBIDAS e removidas; se solicitadas, a execução é
recusada e registrada.

Coleta: confirmação da injeção + versão/usuário/fingerprint. Nada além do
mínimo. A exploração (extração de dados) fica para o handoff manual.
"""

from __future__ import annotations

import shutil
import subprocess

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_DIRECT, PROOF_INDIRECT
from .base import BaseEngine

FORBIDDEN = ["--dump", "--dump-all", "--os-shell", "--os-pwn", "--os-cmd",
             "--sql-shell", "--sql-query", "--file-write", "--file-read",
             "--file-dest", "--passwords", "--all"]

CONFIRM_FLAGS = ["--batch", "--banner", "--current-user", "--current-db",
                 "--fingerprint", "--technique=BEUST", "--level=1", "--risk=1"]


class SQLiEngine(BaseEngine):
    name = "sqli"
    categories = ["sqli", "sql_injection", "sqlinjection"]
    escalation_class = "SQLi -> extração de dados (via SQLMap, manual)"
    needs_http = False

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        sqlmap = shutil.which("sqlmap") or self.cfg.engagement.raw.get("sqlmap_path")
        if not sqlmap:
            result.error = "sqlmap não encontrado no PATH"
            result.extra["pending_manual"] = "instale o sqlmap ou defina sqlmap_path no engagement"
            return
        url = finding.url or f"http://{finding.app}"
        extra = self.cfg.engagement.raw.get("sqlmap_extra_args", [])
        bad = [a for a in extra if any(a.startswith(f) for f in FORBIDDEN)]
        if bad:
            result.error = f"flags proibidas recusadas: {bad}"
            self.audit.refusal("flags destrutivas de sqlmap recusadas", engine=self.name,
                               finding_id=finding.id, flags=bad)
            return

        cmd = [sqlmap, "-u", url]
        if finding.param:
            cmd += ["-p", finding.param]
        cmd += CONFIRM_FLAGS + [a for a in extra if a not in FORBIDDEN]
        result.marker = "sqlmap confirm-mode (" + " ".join(CONFIRM_FLAGS) + ")"
        self.audit.strike(self.name, url, " ".join(cmd), {"param": finding.param},
                          tool="sqlmap", result="launched", fid=finding.id)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        except subprocess.TimeoutExpired:
            result.error = "sqlmap timeout"
            return
        except Exception as e:  # noqa: BLE001
            result.error = f"falha ao executar sqlmap: {e}"
            return

        low = out.lower()
        vulnerable = ("is vulnerable" in low or "the back-end dbms is" in low
                      or "parameter" in low and "injectable" in low)
        result.add_attempt("sqlmap confirm", {
            "request": {"method": "cli", "url": " ".join(cmd), "headers": {}, "body": ""},
            "response": {"status": proc.returncode, "headers": {},
                         "body_excerpt": out[-4000:], "elapsed_ms": 0},
            "error": "",
        }, vulnerable)
        result.confirmed = vulnerable
        if vulnerable:
            self.finalize_score(result, proof_nature=PROOF_DIRECT,
                                successes=self.repro_attempts, reqresp=True,
                                tool_output=True, payload=True)
            result.extra["dbms"] = _grep(out, "back-end DBMS")
        else:
            self.finalize_score(result, proof_nature=PROOF_INDIRECT, successes=0,
                                tool_output=True)


def _grep(text: str, needle: str) -> str:
    for line in text.splitlines():
        if needle.lower() in line.lower():
            return line.strip()[:200]
    return ""
