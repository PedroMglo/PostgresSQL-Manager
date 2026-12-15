# Arquitetura e referência

A implementação parte de a55b113ce595 do PostgresSQL-Manager. A análise verificou
a [main do Airflow-Management em aab22650aba1](https://github.com/PedroMglo/Airflow-Management/tree/aab22650aba186c3b283ad1902a81468718d334e)
e a fronteira no [issue #263](https://github.com/PedroMglo/Airflow-Management/issues/263).

| Padrão revisto no Airflow Manager | Aplicação PostgreSQL |
| --- | --- |
| resource_requests.py, resource_workflow.py e apresentação | Pedidos JSON em branches de origem registadas, leitura de um commit por árvore e issue canónico por SHA-256. |
| approval_registry.py, validation/approval.py, testes de snapshot e concorrência | Decisões append-only, PR de decisão, prova de merge do administrador e checks da main protegida. |
| reconcile_resources.py e workflows de validação e reconciliação | PostgreSQL advisory lock por instância, ordem por dependências, transações e observação dos catálogos após DDL/DCL. |
| organize_issues.py, github_projects.py, política e testes de organização | Projects separados, parentes por consumidor, dependências nativas e projeção consultada após escrever. |
| infrastructure/postgres, ensaios de privilégios, restauro e manutenção | Preservação de postgresctl, diagnósticos e backups nativos. |
| AGENTS.md, docs/AGENT-HARNESS.md, perfis e skills | Revisões especializadas opcionais e verificadores determinísticos. |

Há uma instância de autoridade e uma linha de deployment a partir da main
protegida. PostgreSQL 18 corresponde ao major do deployment inicial. As fixtures
Docker existem só durante os testes. GitHub Actions faz descoberta e reconciliação.
PostgreSQL guarda o journal de efeitos na base administrativa e nas bases criadas.

## Ciclo do pedido

1. A autoridade regista projeto, repositório, branch e prefixo físico. A descoberta
   lê JSON regular sob `requests/<project>/<id>.json` no commit observado.
   A identidade é SHA-256 sobre JSON compactado com chaves ordenadas e ASCII escapado.
2. O issue canónico apresenta hash, commit, âmbito e dependências. O comentário
   administrativo `/approve <hash>` pede a abertura de um PR. `/reject` regista
   indeferimento e `/revoke` referencia um grant exato. O PR é restrito ao registo.
3. Um administrador autorizado efetua o merge segundo o ruleset. O runner associa
   a introdução do ficheiro ao PR e confirma permissão, proteção e SHA da main.
   O workflow confiável publica o estado approval no head exato do PR. A
   reconciliação valida que a revisão independente e o estado de aprovação
   autenticado precederam o merge. Uma alteração na main interrompe a execução
   e o próximo run volta a ler o registo.
4. PRE valida dependências e identidade física. A criação transacional insere o OID
   no commit em que confirma POST. Database usa um nome de staging imprevisível
   persistido antes de CREATE DATABASE, com ligações desativadas. ACL, rename,
   ativação e estado interno são atómicos. A recuperação retoma o staging original.
5. POST mede o estado especificado. A retirada DCL executa pela ordem inversa
   das dependências e conserva a revogação mesmo se outro caminho ainda conceder
   acesso. Nesse caso o pedido fica Drift até corrigir ACLs externas ou terminar
   sessões afetadas. Reexecuções mantêm os OIDs.
6. Só VERIFIED com recibo Ed25519 após POST permite encerramento automático.
   Falha, drift, expiração e revogação conservam ou reabrem o issue. A prova inclui
   instância, projeto, pedido, commits, PR, âmbito, run, validade e PRE/POST.

Autenticação PostgreSQL, HBA, PKI PostgreSQL, bases, roles, schemas, ACLs e
recuperação PostgreSQL pertencem à autoridade física. O Airflow gere DAGs,
deployments, Connections, providers, validação do worker, Secrets Backend, perfis
dbt e coordenação de pausa, drain e retoma. A aplicação dos contratos PostgreSQL
funciona sem Airflow, dlt, dbt ou PIF.
