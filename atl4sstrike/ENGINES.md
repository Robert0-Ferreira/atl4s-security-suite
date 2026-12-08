# ATL4SSTRIKE — Modelagem das engines

Todo engine obedece ao mesmo contrato, que também é o que o diferencia do
ATL4SVULN:

```
entrada do VULN  →  ação MÍNIMA de confirmação (marcador benigno)
                 →  artefato de evidência
                 →  classe de escalada apontada (handoff)
```

O ATL4SVULN **infere** ("parece vulnerável"); o ATL4SSTRIKE **prova** a
propriedade e **documenta**, sem executar a exploração destrutiva.

## Regras invioláveis (herdadas de `BaseEngine`)

1. **Escopo primeiro** — o alvo é checado contra o engagement antes de qualquer
   requisição; fora de escopo → recusa auditada, zero requisições.
2. **Marcador benigno** — nenhum engine executa RCE, sobe webshell, extrai
   dados sensíveis em massa ou faz movimentação lateral.
3. **Auditoria total** — toda ação vai para `exploit-log.jsonl`.
4. **Prova, não exploração** — o engine prova a condição; a exploração é
   apontada no `handoff.next_step` para condução manual.

## Evidence Score (resumo)

Pontuação 0–100 da **qualidade da prova**, independente da severidade:

| Eixo | Máx | Critério |
|------|-----|----------|
| reproducibility | 30 | 1 exec=10, 2–3=20, N determinístico=30 |
| proof_nature | 30 | indireto=10, semidireto=20, direto/OOB=30 |
| artifacts | 20 | req/resp=8, screenshot=4, payload=4, saída de ferramenta=4 |
| determinism | 10 | independe de estado volátil=5, sem ruído WAF/cache=5 |
| corroboration | 10 | confirmado por 2+ técnicas/engines |

**Gate de promoção**: além do total mínimo (por modo), exige
`proof_nature ≥ piso` e `reproducibility ≥ piso` — vários artefatos fracos
não somam até simular prova forte. Tiers: `weak` 0–39 · `plausible` 40–69 ·
`strong` 70–100.

---

## Catálogo de engines

| Engine | Categoria | Marcador benigno de confirmação | Prova | Escalada (handoff) |
|--------|-----------|-------------------------------|-------|--------------------|
| `sqli` | SQLi | SQLMap em modo confirmação (`--banner --current-user --fingerprint`; flags de dump/shell **proibidas**) | direta | extração de dados (manual) |
| `ssti` | SSTI | expressão aritmética inócua (`73*97→7081`, literal ausente) | direta | SSTI → RCE |
| `lfi` / `path_traversal` | leitura/inclusão | arquivo de prova controlado (sig) ou alvo benigno; corpo **redigido** | semidireta/indireta | leitura arbitrária / RCE |
| `ssrf` | SSRF | URL para canário OOB controlado; hit no callback = prova | direta | acesso a recurso interno |
| `open_redirect` | redirect | host controlado no `Location` (sem seguir) | direta | phishing / cadeia de auth |
| `jwt` | JWT | `alg=none` estrutural (claims preservadas) + brute force **offline** de segredo (segredo redigido) | direta (segredo fraco) | forja de token |
| `session` | cookie | inspeção de `Set-Cookie` (Secure/HttpOnly/SameSite) | semidireta | sequestro/fixação |
| `authorization` | IDOR/BOLA | acesso cruzado entre **identidades de teste controladas** do operador | semidireta | acesso indevido a objeto |
| `upload` | upload | **arquivo benigno** (sem código); confirma tipo aceito + servido | semidireta | upload → execução (manual) |
| `secret_validation` | segredo | classifica saída de Gitleaks/Trufflehog; liveness read-only inócuo **opt-in** | direta/semidireta | acesso autenticado |
| `tech_aware` | stack | exposição de endpoints sensíveis (Spring Actuator/env/heapdump, Grafana, Jenkins, Keycloak); corpo sensível **redigido** | semidireta | depende do serviço |

### Notas de segurança por engine

- **sqli** — a lista `FORBIDDEN` remove `--dump`, `--os-shell`, `--sql-shell`,
  `--file-*` etc. Pedir essas flags é **recusado e auditado**.
- **lfi/path_traversal** — por padrão apenas prova a propriedade; o corpo da
  resposta é redigido na evidência para não materializar conteúdo de arquivos.
  Declare `lfi_proof` (path+signature) no engagement para prova robusta com
  alvo benigno.
- **jwt** — o segredo recuperado **não** é gravado (apenas fingerprint/len).
- **authorization** — exige ≥ 2 identidades de teste; usa **somente** contas do
  operador, nunca dados de vítima real.
- **upload** — sobe um `.txt` benigno (inclusive sob extensões restritas) só
  para provar o bypass de tipo e que o arquivo é servido; **não** sobe webshell
  nem verifica execução de comando.
- **tech_aware** — confirma **exposição**; `env`/`heapdump`/`script` têm corpo
  redigido (só status/tamanho). Coleta de conteúdo é manual.

## Correlação

O `correlation` cruza contexto por aplicação (ex.: Spring + Actuator + Swagger →
prioridade máxima; SSRF + cloud → risco de metadata). Produz *insights* com
ajuste de prioridade; não executa nada.

## Deduplicação

Chave = `app|categoria|método|url|param`. Findings com a mesma chave são
colapsados no de maior severidade (e, em empate, no já CONFIRMED), registrando
os ids absorvidos em `extra.dedup_merged`.
