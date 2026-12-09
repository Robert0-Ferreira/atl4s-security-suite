<div align="center">

<img src="assets/atl4s-lockup.png" alt="ATL4S — Atlas Security Suite" width="300">

# Atlas Security Suite

**Reconhecimento, descoberta, inteligência e validação de vulnerabilidades — em módulos encadeados, do ativo ao achado provado.**

![Módulos](https://img.shields.io/badge/módulos-4%20(+1%20roadmap)-1f6feb)
![Shell](https://img.shields.io/badge/shell-Bash%204.4%2B-4f8bf0)
![Python](https://img.shields.io/badge/python-3.9%2B%20(strike)-4f8bf0)
![Plataforma](https://img.shields.io/badge/plataforma-Linux%20%2F%20Kali-39b0d6)
![Uso](https://img.shields.io/badge/uso-somente%20autorizado-c62828)

</div>

---

## Visão geral

A **Atlas Security Suite (ATL4S)** é um conjunto de ferramentas de linha de comando para avaliação ofensiva de superfície de ataque. Cada módulo faz uma coisa bem e entrega artefatos padronizados para o próximo — formando uma esteira contínua que vai da **descoberta de ativos** até a **priorização** e a **validação ofensiva controlada** de vulnerabilidades.

O princípio da suíte não é gerar mais dados, e sim dados **melhores**: cada camada reduz ruído, acrescenta contexto e separa o que é **evidência** do que é **hipótese**. Todos os módulos são workspace-agnósticos (sem caminho fixo), instalam em `/opt/<módulo>` com atalho em `/usr/local/bin`, e compartilham o mesmo conceito de **projeto** — uma pasta por organização avaliada.

> **Uso responsável.** As ferramentas geram tráfego real contra o alvo. Use exclusivamente em ativos com autorização explícita: programas de bug bounty, contrato de Red Team ou ativos próprios.

---

## Módulos

<div align="center">

| | Módulo | O que faz | Versão | Visibilidade |
|:--:|:--|:--|:--:|:--:|
| <img src="assets/mod-dns.png" width="46"> | **[ATL4SDNS](atl4sdns)** · *DNS Recon Framework* | Enumera subdomínios, resolve registros DNS e identifica hosts vivos em **HTTP e HTTPS**. Monta a **superfície inicial de ativos** da organização. | `1.7` | 🟢 Público |
| <img src="assets/mod-app.png" width="46"> | **[ATL4SAPP](atl4sapp)** · *App Discovery* | Sobre os hosts do DNS, descobre URLs, parâmetros, APIs, Swagger/OpenAPI, GraphQL, arquivos JS faz fingerprint de **tecnologias** e gera um **mapa HTML** por host (HTTP × HTTPS lado a lado, divergências, tamanho, screenshots). | `1.13.0` | 🟢 Público |
| <img src="assets/mod-vuln.png" width="46"> | **[ATL4SVULN](atl4svuln)** · *Vulnerability Intelligence* | Consome os artefatos do DNS/APP, **descobre, correlaciona e prioriza** vulnerabilidades. Separa `CONFIRMED` de `SUSPECTED` e cruza CISA KEV + EPSS. | `1.1.0` | 🟢 Público |
| <img src="assets/mod-strike.png" width="46"> | **[ATL4SSTRIKE](atl4sstrike)** · *Offensive Validation* | Consome os achados do VULN e **prova** o que é explorável, de forma **não destrutiva** (marcadores benignos). Promove `SUSPECTED`→`CONFIRMED` com **Evidence Score** e gera handoff para exploração manual. | `1.0` | 🟢 Público |
| <img src="assets/mod-report.png" width="46"> | **ATL4SREPORT** · *Reporting* | Consolidação e relatórios executivos da suíte. | *roadmap* | — |

</div>

---

## Como os módulos se encadeiam

```mermaid
flowchart LR
    A["🌐 ATL4SDNS<br/>ativos & hosts vivos"] --> B["🧭 ATL4SAPP<br/>URLs · APIs · JS · tecnologias"]
    B --> C["🛡 ATL4SVULN<br/>achados correlacionados & priorizados"]
    C --> S["🎯 ATL4SSTRIKE<br/>achados provados (CONFIRMED) & handoff"]
    S -.-> D["📊 ATL4SREPORT<br/>relatório executivo (roadmap)"]
```

Cada etapa escreve seus artefatos dentro do **mesmo projeto**, e o módulo seguinte lê de lá:

| Produz | Consome |
|:--|:--|
| **ATL4SDNS** → `alive.txt`, `discovered-subs.txt`, `all-assets.txt` | — |
| **ATL4SAPP** → `urls.txt`, `api.txt`, `swagger.txt`, `graphql.txt`, `js.txt`, `technologies.txt` | artefatos do DNS |
| **ATL4SVULN** → `findings.jsonl`, `summary.json`, `findings.html`, `export/` | artefatos do DNS **e** do APP |
| **ATL4SSTRIKE** → `evidence/`, `poc/`, `handoff/`, `summary.json` (validação) | `findings.jsonl` / `summary.json` do VULN |

---

## Instalação

Cada módulo é independente e instala da mesma forma. Clone este repositório — os quatro módulos já vêm dentro dele — e instale o que precisar:

```bash
git clone https://github.com/Robert0-Ferreira/atl4s-security-suite
cd atl4s-security-suite

# instale os módulos na ordem da esteira
( cd atl4sdns  && sudo ./install.sh )
( cd atl4sapp  && sudo ./install.sh )
( cd atl4svuln && sudo ./install.sh --with-deps )
( cd atl4sstrike && sudo ./install.sh )

# confira o ambiente de cada um
atl4sdns  --check
atl4sapp  --check
atl4svuln --check
atl4sstrike list-engines
```

### Fluxo típico de uma avaliação

```bash
atl4sdns  --project ./eng/acme                      # 1. descobrir ativos
atl4sapp  --project ./eng/acme                      # 2. mapear a aplicação
# ou os dois em sequência:  atl4sdns --project ./eng/acme --then-app
atl4svuln --project ./eng/acme --profile normal --html   # 3. priorizar vulnerabilidades
atl4sstrike run --authorized --engagement-file engagement.json \
  --findings ./eng/acme/**/findings.jsonl --project ./eng/acme   # 4. validar (provar)
```

---

## Estrutura do repositório

```
atl4s-security-suite/
├── atl4sdns/     → Atlas DNS Recon Framework
├── atl4sapp/     → Atlas App Discovery
├── atl4svuln/    → Atlas Vulnerability Intelligence
├── atl4sstrike/  → Atlas Offensive Validation
└── assets/       → identidade visual da marca
```

Os módulos ficam como **diretórios do próprio repositório** — navegáveis e versionados aqui, tudo em um lugar só. Cada módulo também existe como repositório independente (`Robert0-Ferreira/atl4sdns`, `atl4sapp`, `atl4svuln`, `atl4sstrike`) para instalação e `--self-update` avulsos.

---

<div align="center">
<img src="assets/atl4s-mark.png" width="90"><br>
<sub><b>Atlas Security Suite</b> · ATL4SDNS · ATL4SAPP · ATL4SVULN · ATL4SSTRIKE<br>
Uso restrito a alvos com autorização explícita.</sub>
</div>
