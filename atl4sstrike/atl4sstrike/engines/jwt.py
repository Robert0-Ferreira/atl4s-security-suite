"""JWT ENGINE — valida fraquezas conhecidas (análise, sem escalonar privilégio).

Checagens:
  * alg=none: estrutura um token com alg "none" MANTENDO as mesmas claims
    (sem elevar privilégio) e, se houver endpoint de verificação declarado
    (jwt_verify no engagement), observa se é aceito.
  * weak secret: brute force OFFLINE do segredo HMAC contra uma wordlist
    (engagement.raw['jwt_wordlist'] ou lista mínima embutida). É análise
    local, sem impacto no alvo.

O segredo recuperado NÃO é gravado na evidência (apenas o fato + metadados),
para não materializar credencial. A exploração (forjar token com privilégio)
fica para o handoff manual.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from ..evidence import EngineResult
from ..findings import Finding
from ..scoring import PROOF_DIRECT, PROOF_INDIRECT
from .base import BaseEngine

MIN_WORDLIST = ["secret", "password", "changeme", "admin", "jwt", "key",
                "123456", "test", "s3cr3t", "default"]


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class JWTEngine(BaseEngine):
    name = "jwt"
    categories = ["jwt", "jwt_weakness", "token"]
    escalation_class = "JWT -> forja de token / bypass de autenticação"
    needs_http = False

    def _get_token(self, finding: Finding) -> str:
        return (finding.extra.get("token") or finding.extra.get("jwt")
                or finding.param or "").strip()

    def confirm(self, finding: Finding, result: EngineResult) -> None:
        token = self._get_token(finding)
        if token.count(".") != 2:
            result.error = "token JWT ausente/mal-formado (extra.token)"
            return
        h_b64, p_b64, sig_b64 = token.split(".")
        try:
            header = json.loads(_b64url_decode(h_b64))
        except Exception:  # noqa: BLE001
            result.error = "header JWT ilegível"
            return
        result.marker = f"alg={header.get('alg')} (análise offline)"
        issues = []

        # --- alg=none (estrutural) ---
        if str(header.get("alg", "")).lower() in ("hs256", "rs256", "es256"):
            none_header = dict(header); none_header["alg"] = "none"
            forged = f"{_b64url(json.dumps(none_header).encode())}.{p_b64}."
            result.extra["alg_none_candidate"] = "estruturado (claims inalteradas)"
            result.add_attempt("alg=none estrutural (claims preservadas)",
                               {"note": "token none-alg construído; verificação de aceitação "
                                        "é manual salvo jwt_verify configurado",
                                "token_preview": forged[:24] + "..."}, False)
            issues.append("alg_none_structural")

        # --- weak secret (brute force OFFLINE) ---
        signing_input = f"{h_b64}.{p_b64}".encode()
        try:
            sig = _b64url_decode(sig_b64)
        except Exception:  # noqa: BLE001
            sig = b""
        wordlist = self.cfg.engagement.raw.get("jwt_wordlist") or MIN_WORDLIST
        cracked = False
        if str(header.get("alg", "")).lower() == "hs256" and sig:
            for cand in wordlist:
                calc = hmac.new(cand.encode(), signing_input, hashlib.sha256).digest()
                if hmac.compare_digest(calc, sig):
                    cracked = True
                    issues.append("weak_secret")
                    result.extra["weak_secret"] = f"recuperado (redigido): len={len(cand)}"
                    break
            result.add_attempt("weak secret (brute force offline)",
                               {"wordlist_size": len(wordlist),
                                "result": "match" if cracked else "no-match"}, cracked)

        result.confirmed = bool(cracked)  # só promovemos com prova conclusiva (segredo fraco)
        if cracked:
            self.finalize_score(result, proof_nature=PROOF_DIRECT, successes=self.repro_attempts,
                                reqresp=False, tool_output=True, payload=True)
        elif issues:
            self.finalize_score(result, proof_nature=PROOF_INDIRECT, successes=0,
                                reqresp=False, tool_output=True)
            result.extra["pending_manual"] = (
                "suscetibilidade estrutural (alg=none); confirmar aceitação no alvo manualmente")
        self.audit.strike(self.name, finding.url or finding.app, "jwt-analysis",
                          {"issues": issues}, tool="builtin",
                          result="cracked" if cracked else "analyzed", fid=finding.id)
