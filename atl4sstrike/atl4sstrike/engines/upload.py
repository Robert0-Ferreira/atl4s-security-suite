"""UPLOAD ENGINE — valida upload abusável SEM subir webshell.

Prova a propriedade "tipo não permitido aceito e arquivo servido/alcançável"
com um ARQUIVO BENIGNO de prova (texto inofensivo com um canário). Confirma:
  (1) o upload de uma extensão que deveria ser rejeitada é aceito, e
  (2) o arquivo é recuperável em um caminho previsível.

NÃO sobe código executável, NÃO verifica execução de comando. A classe de
escalada (upload -> execução) é apontada no handoff para validação manual.
"""

from __future__ import annotations

import uuid

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_SEMIDIRECT
from .base import BaseEngine

# extensões tipicamente restritas — subimos o conteúdo BENIGNO sob elas só
# para provar que o filtro de tipo falha; o conteúdo não é executável.
PROBE_EXTS = ["atl4s-proof.txt", "atl4s-proof.php.txt", "atl4s-proof.phtml.txt"]


class UploadEngine(BaseEngine):
    name = "upload"
    categories = ["upload", "file_upload", "unrestricted_upload"]
    escalation_class = "Upload abusável -> possível execução (validar manualmente)"

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        upload_url = finding.url or f"http://{finding.app}"
        field = finding.param or self.cfg.engagement.raw.get("upload_field", "file")
        canary = f"ATL4S-UPLOAD-{uuid.uuid4().hex[:12]}"
        result.marker = f"benign proof file ({canary})"
        successes = 0

        for attempt in range(self.repro_attempts):
            for ext in PROBE_EXTS:
                boundary = "----atl4s" + uuid.uuid4().hex[:8]
                content = (f"benign proof uploaded by ATL4SSTRIKE\ncanary={canary}\n"
                           "this file contains NO executable code.\n")
                body = (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{field}"; filename="{ext}"\r\n'
                    f"Content-Type: text/plain\r\n\r\n{content}\r\n"
                    f"--{boundary}--\r\n").encode()
                headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
                r = self.http.request("POST", upload_url, headers, body)
                accepted = r.status in (200, 201, 204) and "error" not in r.body.lower()[:200]
                result.add_attempt(f"upload {ext} (try {attempt+1})", r.as_evidence(), accepted)
                self.audit.strike(self.name, upload_url, f"benign file {ext}",
                                  {"field": field, "canary": canary}, tool="builtin",
                                  result="accepted" if accepted else "rejected", fid=finding.id)
                # tentar recuperar o arquivo servido
                served = False
                for base in self._served_candidates(finding, ext):
                    g = self.http.request("GET", base)
                    if g.status == 200 and canary in g.body:
                        served = True
                        result.add_attempt(f"retrieve {base}", g.as_evidence(), True)
                        break
                if accepted and served:
                    successes += 1
                    result.extra["served"] = True
                    break
        result.confirmed = successes >= 1
        if result.confirmed:
            self.finalize_score(result, proof_nature=PROOF_SEMIDIRECT, successes=successes)
        else:
            result.extra["pending_manual"] = (
                "aceitação/recuperação não confirmadas automaticamente; validar caminho de upload")

    def _served_candidates(self, finding: Finding, ext: str) -> list[str]:
        hints = self.cfg.engagement.raw.get("upload_served_paths", ["/uploads/", "/files/", "/media/"])
        base = f"http://{finding.app}"
        return [f"{base}{h.rstrip('/')}/{ext}" for h in hints]
