# ATL4SSTRIKE — Uso autorizado e postura ética

O ATL4SSTRIKE é um módulo de **validação ofensiva controlada**, destinado
exclusivamente a:

- Pentest autorizado
- Red Team autorizado
- Laboratórios e ambientes próprios
- CTFs

## O que o STRIKE faz — e não faz

O STRIKE **confirma** que uma condição de exploração existe, usando marcadores
benignos, e **documenta** a prova. Ele **não** executa a exploração destrutiva:
não há RCE, upload de webshell, exfiltração automática de dados nem
movimentação lateral. A exploração é apontada no pacote de handoff e conduzida
**manualmente** pelo operador, no seu próprio ferramental, dentro da
autorização do engajamento.

## Controles embutidos

- **Gate de autorização** obrigatório (`--authorized` + `--engagement-file`).
- **Escopo** por host: alvos fora do escopo nunca recebem requisição.
- **Janela** de engajamento (datas de início/fim).
- **Auditoria total** append-only (`exploit-log.jsonl`).
- **Redação** de conteúdo sensível na evidência.
- **Recusa** de flags destrutivas em ferramentas orquestradas (ex.: SQLMap).

## Responsabilidade

Use somente contra ativos para os quais você possui **autorização por
escrito**. O operador é integralmente responsável pelo uso da ferramenta e por
respeitar as leis aplicáveis e os termos do engajamento.
