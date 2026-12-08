# Changelog — ATL4SSTRIKE

Formato baseado em Keep a Changelog. Versionamento semântico.

## [1.0.0] — 2026-12-08

### Adicionado
- Primeiro release do ATL4SSTRIKE — quarto módulo da suíte ATL4S e primeiro
  ofensivo.
- **Gate de autorização** (`--authorized` + `--engagement-file`) com escopo
  (globs de host), janela de engajamento e recusa auditada fora de escopo.
- **Trilha de auditoria** append-only `exploit-log.jsonl` (strike / decision /
  refusal / info) com run_id, operador e host.
- **Evidence Score** (`scoring@v1`) independente da severidade, com gate de
  promoção por pisos de `proof_nature` e `reproducibility`.
- **Promoção** `SUSPECTED → CONFIRMED` gated pelo Evidence Score.
- **12 engines** de confirmação não destrutiva: sqli (SQLMap confirm-mode),
  ssti, lfi, path_traversal, upload, ssrf (canário OOB), open_redirect, jwt,
  session, authorization (IDOR com identidades de teste), secret_validation,
  tech_aware (Spring/Grafana/Jenkins/Keycloak).
- **Pacote de handoff** (`handoff.json`) com `next_step` apontando classe de
  escalada, termo de busca no Metasploit e referência da técnica — sinalização,
  não comando pronto.
- Tabela de mapeamento `data/mapping.json` (`map@v1`).
- **Evidência** por finding: `evidence.json` + `evidence.html`.
- **PoC** `poc.md` por finding confirmado (confirmação não destrutiva).
- **Relatórios**: `summary.json` + dashboard `summary.html`.
- **Correlação** por aplicação e **deduplicação** por chave.
- **Modos** `authorized` (padrão) / `lab`; **perfis** light/normal/aggressive/deep
  com rate limiting.
- Workspace agnóstico (`--workspace` / `--project` / `ATL4S_WORKSPACE`).
- Servidor de canário embutido (`atl4sstrike.callback.canary_server`).
- Instaladores `install.sh` / `uninstall.sh`, identidade visual Atlas (paleta
  ofensiva laranja/magenta).

### Princípios de segurança desta versão
- Confirmação por marcador benigno; sem RCE, webshell, exfiltração automática
  ou movimentação lateral.
- Flags destrutivas de SQLMap recusadas e auditadas.
- Conteúdo sensível (heapdump/env, corpo de arquivos, segredos) redigido na
  evidência.
