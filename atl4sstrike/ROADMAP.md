# ATL4SSTRIKE — Roadmap

O princípio-guia de toda evolução: **preferir menos explorações, porém mais
confiáveis e mais bem documentadas** — e nunca cruzar a linha de confirmação
não destrutiva. Toda nova capacidade mantém o gate de autorização, a auditoria
e o modelo de evidência.

## v1.1 — Robustez de evidência e reprodutibilidade

- **Replay engine**: reexecutar um finding a partir do `evidence.json` para
  reverificar o Evidence Score (detecção de regressão/flakiness).
- **Captura de screenshot** opcional via navegador headless (quando presente),
  alimentando o eixo `artifacts`.
- **Decay/staleness de score**: marcar evidência como "stale" quando o alvo
  muda (hash de baseline), exigindo reconfirmação.
- **Baseline diff mais forte** para LFI/traversal (assinaturas múltiplas).
- Exportador nativo para o **ATL4SREPORT** (contrato `summary.json` estável).

## v1.2 — Cobertura e correlação

- Novos engines de confirmação não destrutiva: **CRLF/Header injection**,
  **CORS misconfig**, **GraphQL introspection**, **XXE** (via OOB canário),
  **cache poisoning** (observacional).
- **Correlação encadeada** com grafo de ativos (ATL4SDNS/ATL4SAPP) — priorizar
  cadeias (ex.: subdomínio órfão + credencial vazada).
- **Perfil adaptativo**: ajustar ritmo automaticamente ao detectar WAF/rate
  limit do alvo.
- **Mapa de handoff ampliado**: mais classes → termos de busca/refs, com
  curadoria versionada (`map@v2`).

## v2.0 — Orquestração de engajamento

- **Modo campanha**: múltiplas aplicações/engajamentos com fila, retomada e
  orçamento de requisições global.
- **Trilha assinada**: assinatura criptográfica do `exploit-log.jsonl` para
  auditoria à prova de adulteração.
- **Integração de evidência OOB** com provedores públicos (interactsh-like) via
  adaptador, mantendo o modelo de canário.
- **API/daemon** para integração CI de segurança (bug bounty triage).
- **Pacote de handoff executável assistido** (ainda manual): gerar *checklists*
  passo a passo para o operador no ferramental dele, sem automatizar o disparo.
