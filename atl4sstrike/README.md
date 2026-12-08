# ATL4SSTRIKE

**Validação ofensiva controlada** — quarto módulo da suíte **ATL4S** e o primeiro ofensivo.

```
        .-=-.
      / .--. \     ATL4SSTRIKE
     | (() )) |    validação ofensiva controlada
      \ `--' /     suíte ATL4S · módulo 4 (ofensivo)
        `-=-'
```

O ATL4SVULN responde *"o que merece atenção?"*. O ATL4SSTRIKE responde
**"isto é realmente explorável? Prove."** — e prova com evidência
reproduzível, promovendo `SUSPECTED → CONFIRMED` quando há prova suficiente.

```
ATL4SDNS → ATL4SAPP → ATL4SVULN → ATL4SSTRIKE → ATL4SREPORT
```

## Filosofia: provar, não destruir

O STRIKE confirma a **propriedade** que torna uma vulnerabilidade explorável,
usando **marcadores benignos**, e coleta evidência. Ele **não** executa a
exploração destrutiva:

- ❌ sem RCE, sem webshell, sem exfiltração automática, sem movimentação lateral;
- ✅ confirma com marcador benigno (ex.: SSTI via `73*97→7081`, SSRF via callback OOB);
- ✅ pontua a qualidade da prova com o **Evidence Score** (independente da severidade);
- ✅ gera um **pacote de handoff** que aponta o próximo passo (ex.: módulo do
  Metasploit) — **mapa, não arma**: direção e referência, nunca um comando
  pronto para disparo.

A exploração propriamente dita é conduzida **manualmente** pelo operador, no
ferramental do red team, dentro da autorização do engajamento.

## Instalação

```bash
sudo ./install.sh          # instala em /opt/atl4sstrike + link em /usr/local/bin
atl4sstrike --version
```

Sem dependências externas além do Python 3.9+ (apenas a biblioteca padrão).
O SQLi ENGINE usa o **SQLMap** se presente no PATH; o SECRET ENGINE consome
saídas de Gitleaks/Trufflehog/SecretFinder.

## Uso rápido

```bash
# 1. gere um arquivo de engajamento de exemplo e edite o escopo
atl4sstrike init-engagement --out engagement.json

# 2. rode a validação sobre os findings do ATL4SVULN
atl4sstrike run \
  --authorized \
  --engagement-file engagement.json \
  --findings findings.jsonl summary.json \
  --technologies technologies.txt \
  --project alvo-2026 \
  --mode authorized --profile normal
```

Saída (por aplicação, nunca misturada):

```
<workspace>/<app>/
  evidence/<engine>/<fid>/evidence.json + evidence.html
  poc/<fid>.poc.md
  handoff/<fid>.handoff.json
  reports/summary.json + summary.html   (dashboard)
  exploit-log.jsonl                     (trilha de auditoria)
```

## Gate de autorização (obrigatório)

Nenhum engine ofensivo inicia sem:

- `--authorized` — declaração explícita de ciência; **e**
- `--engagement-file` — escopo (`authorized_targets`), janela (`start`/`end`),
  identidades de teste, callback controlado.

Todo alvo é checado contra o escopo antes de qualquer ação. Fora de escopo →
recusa registrada, **nenhuma requisição é feita**.

## Modos e perfis

| Modo | Uso | Gate de promoção |
|------|-----|------------------|
| `authorized` (padrão) | produção, bug bounty, red team, cliente | total ≥ 70, proof ≥ 20, repro ≥ 20 |
| `lab` | labs, CTFs, ambiente próprio | total ≥ 50, proof ≥ 20, repro ≥ 10 |

Perfis (ritmo): `light`, `normal`, `aggressive`, `deep` (controlam
`req_per_sec`, `threads` e nº de tentativas de reprodução).

## Documentação

- [`MANUAL.md`](MANUAL.md) — manual operacional completo
- [`ENGINES.md`](ENGINES.md) — modelagem dos engines (contrato de confirmação)
- [`ROADMAP.md`](ROADMAP.md) — roadmap v1.1 / v1.2 / v2.0
- [`CHANGELOG.md`](CHANGELOG.md)

## Postura ética

Desenvolvido para pentest autorizado, red team autorizado, laboratórios,
ambientes próprios e CTFs. Toda a arquitetura reflete isto: gate de
autorização, escopo, auditoria total e confirmação não destrutiva. Ver a
seção *Postura ética* no `MANUAL.md`.
