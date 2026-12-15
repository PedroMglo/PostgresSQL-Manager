# Database Control Plane

O PostgreSQL Manager administra instâncias, identidades, isolamento, configuração,
deployments autorizados, observabilidade e recuperação. A interface local é
`postgresctl`. O ponto de entrada Python direto e o script de monitorização
continuam disponíveis para os automatismos do host.

## Fronteira de autoridade

O Airflow gere DAGs, deployments Airflow, Connections, Secrets Backend, mounts,
workers, dbt profiles, verificação do provider e coordenação das janelas de
manutenção. A administração física de PostgreSQL permanece no executor atual
até validação em paralelo e decisão explícita com janela de mudança. A prova de
um Manager deve vincular o projeto, ambiente, instância, revisão, estado e prazo
que interessam ao outro. [Airflow #263](https://github.com/PedroMglo/Airflow-Management/issues/263)

Código SQL de negócio e planos de migração ficam no repositório consumidor.
O catálogo associa cada âmbito a um responsável entre Manager, Sqitch, dbt,
dlt e aplicação externa. A fronteira tem de ser aplicada no PostgreSQL por
identidades e privilégios separados por ambiente e âmbito.

## Layout e dados

| Âmbito | Diretório |
| --- | --- |
| Compose, storage e configuração das instâncias | `infrastructure/` |
| Formato de catálogo e exemplos sintéticos | `catalog/`, `templates/` |
| Contratos reutilizáveis fechados | `contracts/v1/` |
| Aprovação, isolamento e ciclo de vida | `policies/` |
| TLS, HBA e confiança | `security/` |
| Integração e promoção SQL | `deployments/` |
| Verificações e operação | `sql/`, `operations/` |
| Implementação e adapters | `src/postgres_manager/` |
| Ensaios, documentação e CI | `tests/`, `docs/`, `.github/` |

O código inclui formatos e fixtures sintéticas. O catálogo declarativo e as
decisões reais pertencem ao repositório privado de autoridade, com revisão protegida. Chaves CA,
certificados, credenciais, configurações de ligação, inventários, recibos
detalhados, backups e logs ficam em armazenamento privado do operador. As
ligações entre camadas usam identificadores e hashes.

## Compatibilidade e baseline

Baseline Manager `a55b113ce595`, Airflow `96c714859da8`. O Manager já expõe
consultas read-only, inventário, diagnóstico de segurança, backup lógico
cifrado, verificação de cópia independente e ensaio de recuperação. O Compose
existente recusa inicializar PGDATA vazio. O inventário inclui ACLs e
metadados, pelo que a saída continua privada. A monitorização usa estado
local e notificações do host. Os automatismos preservam
`POSTGRES_OPS_CONTAINER`, `POSTGRES_OPS_STATE`, `POSTGRES_OPS_DOCKER_CONTEXT`,
`POSTGRES_OPS_OFFSITE_MOUNT` e as variáveis do Compose.

Os issues #1–#7 da milestone v1 acompanham contratos, executor, GitOps,
Projects, recuperação e configuração do host. A milestone da evolução
acompanha os domínios complementares em #8–#13 e depende da integração
desses resultados.

## Verificações e prontidão local

- `make lint test` valida contratos, despacho da CLI, adoção, políticas, recibos
  e ciclo de vida OpenSSL em CA descartável.
- `tests/catalog_smoke.py` compara dois PostgreSQL 18, rejeita troca de ambiente,
  comprova adoção read-only e deteta drift de owner.
- `tests/sqitch_smoke.sh` comprova o adapter, a role confinada, a repetição de
  releases, a falha transacional e as restrições de cliente.
- `tests/manager_smoke.py`, `tests/manager_mtls.py` e `tests/smoke.py` exercitam
  provisionamento, isolamento, verificação do acesso, autenticação cliente e
  recuperação. A execução é em instâncias sintéticas.

Antes da ativação na máquina local, confirme que o runner e o repositório
privado cumprem a [ativação v1](ACTIVATION.md). Compare inventário, Catálogo,
HBA, certificados, privilégios e recuperação local em shadow. Confirme a
independência física da cópia de backups e a cadeia de custódia da CA. O
Airflow continua a atestar a ligação do worker e as janelas de operação.
O resultado de shadow, a revisão e a autorização explícita devem constar em
[Airflow #263](https://github.com/PedroMglo/Airflow-Management/issues/263) antes
de alterar o executor existente.
