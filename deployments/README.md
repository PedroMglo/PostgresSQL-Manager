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
verify-full. PRE e POST verificam identidade, schema, registry e privilégios
efetivos. O fuso de execução, a credencial de ligação e os clones privados
são geridos no host. As migrações devem usar transações por change. Operações
PostgreSQL que exigem sair de uma transação precisam de revisão e recuperação
específicas antes da sua aprovação.

## Preparação local

Use um perfil em `PGSERVICEFILE` com o nome do binding Sqitch. A role de
deployment possui o schema dedicado e o registry Sqitch. Prepare o registry
com a instalação nativa Sqitch antes de disponibilizar as credenciais de
deployment. O bootstrap pode usar uma role sob custódia do administrador e
um plano fixo sem operações de negócio. Retire a capacidade CREATE na base
antes de executar o primeiro plano do consumidor. A verificação exige schema
e registry próprios, CONNECT, ausência de memberships e de escrita ou
autoridade de alteração sobre objetos fora dos schemas autorizados. Para
verificar a identidade física, conceda à role apenas EXECUTE sobre
`pg_control_system()` se a instalação o exigir.

O runner usa `PGMANAGER_AUTHORITY_ROOT` para o checkout privado verificado,
`PGMANAGER_CATALOG_FILE` para o catálogo, `PGMANAGER_SOURCE_ROOT` para os
clones `<owner>/<repo>`, e `PGMANAGER_RELEASE_STATE` para os recibos.
`PGMANAGER_RECEIPT_KEY_FILE` aponta para a chave Ed25519 privada. Na promoção
PRD, a decisão inclui o binding DEV e o hash do recibo DEV. Configure
`PGMANAGER_DEV_RECEIPT_FILE` e `PGMANAGER_DEV_RECEIPT_PUBLIC_KEY_FILE`. A assinatura
tem de corresponder à revisão SQL, ao repositório e à tag, comprovados em DEV
por uma instância distinta. Cada execução grava o recibo como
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
