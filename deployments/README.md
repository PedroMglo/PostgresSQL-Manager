# Releases SQL com Sqitch

O pedido v1 [sql-release](../examples/valid/sql-release.json) fixa a revisão do
consumidor, diretório do plano, tag, digest do catálogo e binding privado. A
descoberta e a aprovação são as do fluxo v1. A autoridade operacional tem de
estar num repositório privado com a main protegida. A release é explícita em
`postgresctl admin deploy-release <request_sha256>`, no runner operacional
de main autorizado. O ciclo periódico de provisionamento trata os pedidos DDL
e DCL do Manager. O Sqitch resolve as dependências do próprio plano.

O runner lê apenas os blobs Git da revisão autorizada num clone do consumidor.
O bundle inclui o plano e scripts deploy/revert/verify emparelhados. O Manager
gera a configuração Sqitch e usa um cliente psql atualizado, com
`\restrict`, e uma role exclusiva. A ligação usa socket Unix explícito ou TLS
verify-full. PRE e POST verificam identidade, schemas, registry e privilégios
efetivos. O fuso de execução, a credencial de ligação e os clones privados
são geridos no host. As migrações devem usar transações por change. Operações
PostgreSQL que exigem sair de uma transação precisam de revisão e recuperação
específicas antes da sua aprovação.

## Preparação local

Use um perfil em `PGSERVICEFILE` com o nome do binding Sqitch. A role de
deployment possui os schemas dedicados e o registry Sqitch. Prepare o registry
com a instalação nativa Sqitch antes de disponibilizar as credenciais de
deployment. O bootstrap pode usar uma role sob custódia do administrador e
um plano fixo sem operações de negócio. Retire a capacidade CREATE na base
antes de executar o primeiro plano do consumidor. A verificação exige schema
e registry próprios, CONNECT, ausência de memberships e de escrita ou
autoridade de alteração sobre objetos fora dos schemas autorizados. Para uma
release que escreve em vários schemas da mesma base, declare os IDs adicionais
em `bindings[].additional_schemas` no catálogo e os nomes físicos em
`spec.additional_schemas` no pedido. A lista tem de coincidir exatamente. Os
schemas pertencem à mesma role Sqitch do binding e o registry permanece
exclusivo. Vários planos Sqitch podem usar o mesmo binding e a mesma tag; a
identidade da release inclui o diretório do plano. A fronteira da auditoria
continua a ter binding e role próprios. Para
verificar a identidade física, conceda à role apenas EXECUTE sobre
`pg_control_system()` se a instalação o exigir.

O runner usa `PGMANAGER_AUTHORITY_ROOT` para o checkout privado verificado,
`PGMANAGER_CATALOG_FILE` para o catálogo, `PGMANAGER_SOURCE_ROOT` para os
clones `<owner>/<repo>`, e `PGMANAGER_RELEASE_STATE` para os recibos.
`PGMANAGER_RECEIPT_KEY_FILE` aponta para a chave Ed25519 privada. Na promoção
PRD, a decisão inclui o binding DEV e o hash do recibo DEV. Configure
`PGMANAGER_DEV_RECEIPT_FILE` e `PGMANAGER_DEV_RECEIPT_PUBLIC_KEY_FILE`. A assinatura
tem de corresponder à revisão SQL, ao repositório, à tag, ao plano e ao
conjunto de schemas comprovados em DEV numa instância distinta. Um recibo
anterior com apenas o schema principal continua a valer para esse âmbito. Cada execução grava o recibo como
`<pedido-sha256>.<recibo-sha256>.json`, conservando a evidência utilizada
por pedidos de promoção anteriores.

## Evidência do motor

Sqitch 1.3.1 e PostgreSQL 18.7 foram ensaiados com uma role confinada ao schema
e registry. A fixture aplicou tabela, view, função, procedure, trigger,
índice e constraints, repetiu a tag sem alterar o estado e verificou os
objetos. A migração negada abortou dentro da sua transação. As tabelas
`changes`, `tags` e `events` do registry fornecem o histórico nativo.

O ensaio integrado executa DEV, emite o recibo Ed25519 e valida a sua
promoção a PRD numa segunda instância. Inclui rejeição de recibo ou binding
incorretos e de uma role com escrita num schema de outro gestor. Os clusters
e as ligações Unix são reais e descartáveis. A resposta da autoridade GitHub
é simulada no ensaio, com testes separados de validação da revisão protegida.


O [modelo de workflow](../templates/approved-operation.workflow.yml) destina-se
ao repositório privado. Configure `PGMANAGER_CODE_ROOT` como checkout do código
do Manager validado e fixado pelo operador, separado da revisão administrativa.
O grupo de concorrência é o mesmo do provisionamento nesse repositório.

## Auditoria dos domínios

O plano [domain-audit](domain-audit/sqitch.plan) é a release do Manager para
o schema `audit` de uma base de domínio. Use o mesmo fluxo de aprovação e
promoção SQL. O catálogo privado vincula a role Sqitch a `audit` e ao seu
registry com `managed_plan: "domain-audit"`. O pedido privado do domínio
seleciona `plan_dir: deployments/domain-audit`, a revisão Git do artefacto
no PostgreSQL Manager e a tag. O executor lê o SQL dessa revisão no
histórico do checkout fixado do Manager. O recibo associa a origem do pedido
ao repositório, revisão e plano do artefacto. A promoção exige o mesmo
binding de auditoria em DEV e o recibo assinado com esta proveniência.
Prepare os valores de `audit.environment_binding` e
`audit.inventory_scope` numa alteração administrativa revista. A primeira
tabela tem uma única linha obrigatória antes de qualquer escrita em
`audit.execution`. A segunda inclui apenas relações aprovadas. Ambas
pertencem ao Manager. A release preserva o histórico e recusa um revert
que eliminaria bindings ou recibos existentes.

| Relação | Identidade e semântica |
| --- | --- |
| `execution` | Uma tentativa por projeto, DAG, hash do run, tarefa e índice de mapeamento. Fixa ambiente, SHA do bundle e o UUID OpenLineage observado quando disponível. |
| `source_check` | Uma verificação por tentativa e fonte. Distingue mudança, verificação sem mudança, ausência de dados, falta de acesso, falha e skip. |
| `dataset_load` | Uma tentativa de escrita por operação. A chave de operação admite um único recibo committed em todos os retries. Um recibo compensatório refere o anterior do mesmo dataset. |
| `partition_load` | Uma partição ou janela de um lote committed. Janela lógica usa limites absolutos ordenados. |
| `quality_result` | Uma verificação por tentativa, dataset, regra, versão e eventual partição. Um aggregate que autoriza publicação carrega os hashes exatos do input e transformação. |
| `product_publication` | Uma publicação validada para a combinação produto, versão, dataset, input e transformação. A referência de Asset só é admitida na publicação efetiva. |

Conceda ao writer `USAGE` no schema e `INSERT` apenas nas relações de
execução e recibos que usa. Permissões de consulta permanecem independentes
e limitadas a relações ou vistas aprovadas. A aplicação deve confirmar
replays contra um recibo autorizado quando precisar distinguir uma
repetição legítima de uma chave reutilizada. Para escritas atómicas na mesma
base, inserir o recibo committed na mesma transação que altera o dataset.
`committed_at` identifica a operação confirmada pelo commit dessa transação.
Falhas duráveis são escritas após o rollback, com nova tentativa e estado
apropriado. Usuários de runtime recebem escrita append-only. Cada célula de
contagem representa uma medição explícita, incluindo zero. Campos sem
medição ficam nulos. O envio do Asset ao Airflow ocorre após commit e segue
a reconciliação de publicação do standard de consumidores.

Use IDs técnicos aprovados, hashes de revisões, hashes de watermarks e
códigos de erro do enum. Para correlacionar uma execução, derive SHA-256
dos bytes UTF-8 do run ID Airflow; conserve o identificador original no
orquestrador. Recibos de entrega existentes continuam a reger a sequência e
o replay por consumidor. Por exemplo, a sequência e `receipt_id` de
Telemetry permanecem no feed versionado. A auditoria pode referir o hash
desse recibo ou reutilizar a respetiva identidade da operação sem duplicar
o histórico do feed. As políticas de retenção seguem aprovação por domínio.

A coleção de inventário usa `pg_catalog` e privilegia a visibilidade do
invocador. Uma relação só aparece quando consta do allowlist, com USAGE no
schema e SELECT na tabela. As vistas não contêm definições de expressões,
cláusulas de constraints, SQL ativo ou metadados de tabelas não autorizadas.
`v_partition_statistics` exige acesso ao pai e à partição; ao agregar
volumes, usar só as folhas. `v_storage_usage` mede os objetos físicos e
mantém os bytes do pai lógico nulos. `v_table_statistics` e
`v_index_statistics` mostram estimativas e contadores acumulados, com o
reset conhecido ao nível da base. Resets individuais podem alterar os
contadores independentemente desse instante.

`v_source_status` e `v_product_publications` são interfaces de consulta
redigidas. A primeira mantém última verificação, alteração e verificação
bem-sucedida distintas. A segunda preserva estados e tempos de publicação.
Freshness requer a política de cada produto. A federação posterior depende
da validação do #28. O smoke Sqitch exercita a release em clusters
descartáveis de DEV e PRD e verifica a ausência de scans de tabelas de
negócio com planos reais das vistas de inventário.
