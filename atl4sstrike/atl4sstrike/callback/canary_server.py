"""Infraestrutura de callback controlada (canário out-of-band).

Servidor HTTP mínimo que registra qualquer requisição recebida em um
arquivo JSONL (hits). Usado pelo SSRF ENGINE: o STRIKE injeta uma URL
apontando para este canário; se o alvo buscar a URL, o hit aparece aqui e
vira PROVA DIRETA de SSRF — sem tocar em rede interna.

Uso:
    python -m atl4sstrike.callback.canary_server --host 0.0.0.0 --port 8099 \
        --hits /caminho/canary-hits.jsonl

Em engajamentos reais pode-se usar uma infra pública equivalente
(ex.: interactsh); basta apontar callback_base no engagement-file e
alimentar o mesmo arquivo de hits, ou verificar manualmente.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _handler_factory(hits_path: str):
    class Handler(BaseHTTPRequestHandler):
        def _record(self):
            rec = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "path": self.path,
                "method": self.command,
                "client": self.client_address[0],
                "headers": {k: v for k, v in self.headers.items()},
            }
            with open(hits_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ATL4SSTRIKE-CANARY-OK")

        def do_GET(self):   # noqa: N802
            self._record()

        def do_POST(self):  # noqa: N802
            self._record()

        def log_message(self, *a):  # silencia stderr padrão
            return

    return Handler


def serve(host: str, port: int, hits_path: str) -> None:
    httpd = ThreadingHTTPServer((host, port), _handler_factory(hits_path))
    print(f"[canary] ouvindo em {host}:{port} -> hits em {hits_path}")
    httpd.serve_forever()


def main():
    ap = argparse.ArgumentParser(description="ATL4SSTRIKE canary callback server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--hits", required=True)
    args = ap.parse_args()
    serve(args.host, args.port, args.hits)


if __name__ == "__main__":
    main()
