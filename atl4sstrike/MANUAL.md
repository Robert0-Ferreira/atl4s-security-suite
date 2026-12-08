# ATL4SSTRIKE — Manual operacional

## 1. Posicionamento na suíte

```
ATL4SDNS → ATL4SAPP → ATL4SVULN → ATL4SSTRIKE → ATL4SREPORT
```

O STRIKE consome os artefatos do ATL4SVULN (`findings.jsonl`, `summary.json`,
`technologies.txt`), valida o que for possível de forma **não destrutiva** e
promove `SUSPECTED → CONFIRMED` com evidência reproduzível e `Evidence Score`.

## 2. Instalação e desinstalação

```bash
sudo ./install.sh            # /opt/atl4sstrike + /usr/local/bin/atl4sstrike
sudo ./uninstall.sh          # remove o link e /opt/atl4sstrike
```

Pré-requisitos: Python 3.9+. Opcionais: `sqlmap` (SQLi ENGINE), Gitleaks/
Trufflehog/SecretFinder (SECRET ENGINE). Nenhuma dependência Python externa.

## 3. Workspace agnóstico

Sem caminhos fixos. Precedência:

1. `--workspace <path>`
2. `--project <name>` (subpasta sob a base / `ATL4S_WORKSPACE`)
3. `ATL4S_WORKSPACE` (variável de ambiente)
4. diretório atual

Layout por aplicação (separação rígida — **jamais** misturar aplicações):

```
<workspace>/<app>/
  findings/                      entrada
  evidence/<engine>/<fid>/       evidence.json + evidence.html
  poc/<fid>.poc.md
  handoff/<fid>.handoff.json
  reports/summary.json + summary.html
  exploit-log.jsonl
```

## 4. Arquivo de engajamento

Gere um modelo: `atl4sstrike init-engagement --out engagement.json`.

```json
{
  "name": "engajamento-x",
  "operator": "voce@empresa",
  "ticket": "PENTEST-123",
  "start": "2026-12-01",
  "end": "2026-12-31",
  "authorized_targets": ["*.alvo.com", "portal.alvo.com"],
  "out_of_scope": ["billing.alvo.com"],
  "callback_base": "http://canary.controlado.com:8099",
  "callback_hits_file": "/tmp/canary-hits.jsonl",
  "test_identities": [
    {"label": "userA", "headers": {"Authorization": "Bearer A"}},
    {"label": "userB", "headers": {"Authorization": "Bearer B"},
     "owns": "https://api.alvo.com/orders/1001"}
  ],
  "lfi_proof": {"path": "etc/hostname", "signature": ""},
  "sqlmap_extra_args": [],
  "secret_scanner_outputs": ["/caminho/gitleaks.json"]
}
```

Campos-chave:

- `authorized_targets` / `out_of_scope` — globs de host. **Fora do escopo o
  STRIKE não faz requisição alguma.**
- `start` / `end` — janela do engajamento; fora dela, o gate recusa.
- `callback_base` + `callback_hits_file` — infra de canário para SSRF OOB.
- `test_identities` — contas controladas para o AUTHORIZATION ENGINE (IDOR).
- `lfi_proof` — alvo benigno + assinatura para confirmação robusta de leitura.
- `sqlmap_extra_args` — flags extras (destrutivas são recusadas).

## 5. Comando `run`

```bash
atl4sstrike run \
  --authorized \
  --engagement-file engagement.json \
  --findings findings.jsonl [summary.json ...] \
  [--technologies technologies.txt] \
  [--project NOME | --workspace PATH] \
  [--mode authorized|lab] \
  [--profile light|normal|aggressive|deep] \
  [--engines ssti ssrf ...] \
  [--secret-liveness] \
  [--dry-run] [--insecure] [--no-color]
```

- `--dry-run` — valida escopo/config e registra intenção, sem disparar nada.
- `--secret-liveness` — habilita a verificação read-only inócua de segredos
  (opt-in; por padrão o SECRET ENGINE é report-only).
- `--insecure` — não verifica TLS do alvo (labs com certificado inválido).

Outros comandos: `list-engines`, `init-engagement`, `--version`.

## 6. Gate de autorização

O gate recusa (exit code 3) se faltar `--authorized`, se o engagement não tiver
`authorized_targets`, ou se a data corrente estiver fora da janela. Cada recusa
de escopo vai para o `exploit-log.jsonl` com `action=refusal`.

## 7. Evidence Score e promoção

Ver `ENGINES.md`. Em resumo: o score mede a **qualidade da prova** (0–100),
desacoplado da severidade. A promoção automática exige total ≥ limiar do modo,
`proof_nature ≥ piso` e `reproducibility ≥ piso`. Quem não atinge o gate
permanece `SUSPECTED` marcado para revisão manual (tier `plausible`).

O score é **imutável após a promoção**: reavaliações viram novas entradas no
`exploit-log.jsonl`, nunca sobrescrevem a anterior. A fórmula é versionada
(`scoring@v1`).

## 8. Infra de canário (SSRF OOB)

```bash
python -m atl4sstrike.callback.canary_server --host 0.0.0.0 --port 8099 \
    --hits /tmp/canary-hits.jsonl
```

Aponte `callback_base`/`callback_hits_file` para esse servidor (ou para uma
infra pública equivalente). O SSRF ENGINE injeta uma URL com token único; se o
alvo a buscar, o hit no canário é prova direta.

## 9. Pacote de handoff — mapa, não arma

Cada finding CONFIRMED gera `handoff/<fid>.handoff.json` com `next_step`:
classe de escalada, **termo de busca no Metasploit**, categoria de módulo e
referência da técnica. É **sinalização** — direção e recurso — e traz um
`DISCLAIMER` explícito de que **não** é um comando pronto para disparo. O
operador assume a exploração no seu ferramental (Metasploit, jwt_tool, etc.),
dentro da autorização.

## 10. Relatórios

`reports/summary.html` é o dashboard: Suspected recebidos, Validados,
Promovidos, Falsos positivos eliminados, Pendentes, Taxa de validação,
Evidence Score médio, distribuição por tier, engines utilizadas, insights de
correlação e tabela de confirmados. `summary.json` traz os mesmos dados para
consumo pelo ATL4SREPORT.

## 11. Postura ética

O ATL4SSTRIKE é para **pentest autorizado, red team autorizado, laboratórios,
ambientes próprios e CTFs**. Ele confirma condições de forma não destrutiva e
nunca executa RCE, webshell, exfiltração automática ou movimentação lateral. O
gate de autorização, o escopo, a auditoria total e o handoff manual existem
justamente para manter a operação dentro do que foi autorizado. Use somente
contra ativos para os quais você tem autorização por escrito.
