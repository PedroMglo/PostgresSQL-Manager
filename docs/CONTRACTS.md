# Contratos v1

Os schemas JSON Schema 2020-12 estão em [contracts/v1](../contracts/v1).
Há [exemplos válidos](../examples/valid), [inválidos](../examples/invalid) e um
[grafo completo sintético](../examples/fixture.json). A fixture fica fora
da descoberta de pedidos.

Todos os pedidos têm version 1, kind, id, project, operation, depends_on e spec.
O projeto tem 2–20 letras ASCII minúsculas ou dígitos, começando por letra.
Identificadores SQL têm até 63 caracteres ASCII, começam por letra minúscula e
aceitam letras minúsculas, dígitos e underscore. Databases e roles têm o prefixo
`<project>__` no fluxo geral de pedidos da v1. `depends_on` enumera hashes
completos de decisões aprovadas do mesmo projeto. A validação combina JSON
Schema com regras semânticas.

Para a arquitetura por domínio, o [mapa de bases e schemas](../catalog/data-mesh.md)
fixa os nomes aprovados em [ADR #26](https://github.com/PedroMglo/PostgresSQL-Manager/issues/26).
O manifesto de cada Data Product identifica a base, o schema de publicação e
as relações. O binding por ambiente vincula cada pedido à instância autorizada,
à base e à role. Um nome de base comum a DEV e PRD não torna os recibos CONNECT
intercambiáveis. A criação física com os nomes do mapa depende de suporte
revisto aos bindings de domínio e das aprovações do fluxo de recursos.

| Kind / operação | Campos spec | Dependências diretas mínimas e política |
| --- | --- | --- |
| database / create | name, connection_limit inteiro 1–500 | Cluster autorizado. UTF-8, owner executor, sem ACL de PUBLIC. |
| schema / create | database, schema, purpose | Database. Purpose managed, consumer ou extension. Owner executor. |
| role / create | name, login booleano | Identidade com INHERIT, sem privilégios de administração e sem password inicial. |
| membership / grant | group, member | Dois contratos Role. Grupo NOLOGIN, membro LOGIN, INHERIT TRUE, SET FALSE, ADMIN FALSE. |
| access / grant | target, database, grantee, privilege e schema/name conforme o alvo | Database, schema e role aplicáveis. CREATE apenas em schema consumer. Access a Table managed exige também Table. Table, Column, View, Function e Sequence do consumidor usam o objeto nativo existente. Column e View aceitam SELECT. Function aceita EXECUTE. |
| default_privileges / grant | database, schema, creator, grantee, object_type, privilege | Database, schema consumer e duas roles. Afeta objetos futuros criados como creator. |
| table / create | database, schema, name, columns | Database e schema managed. Até 32 colunas distintas com name, type, nullable. |
| index / create | database, schema, table, name, columns, unique booleano | Database, schema managed e Table. B-tree de até oito colunas distintas declaradas. |
| foreign_key / create | database, schema, table, name, columns, referenced_schema, referenced_table, referenced_columns | Database e ambos os schemas consumer do mesmo projeto e base. As relações já existem e a chave referenciada é única. |
| extension / create | database, schema, name, version | Database e schema extension. hstore, pg_trgm ou vector. A versão exata tem de existir no servidor. |
| migration / add_column | database, schema, table, column | Database, schema managed e Table. Coluna nova nullable, sem default ou SQL livre. |

Access admite CONNECT/TEMPORARY em Database, USAGE/CREATE em Schema,
SELECT/INSERT/UPDATE/DELETE/REFERENCES em Table e USAGE/SELECT/UPDATE em Sequence.
Default Privileges admite o conjunto correspondente a Table ou Sequence. Tipos
de coluna fixos incluem smallint, integer, bigint, text, boolean, numeric, date,
timestamptz, uuid e jsonb.

Grants admitem expires_at UTC ISO 8601 com sufixo Z. A decisão revoke copia
a aprovação imutável à exceção da ação. Um grant retirado mantém a identidade
no histórico. A v1 recusa contratos concorrentes sobre a mesma combinação física,
incluindo reemissão após expiração. Reemissão e alteração de autorização existente
exigem uma regra versionada de substituição.

A revogação de Default Privileges retira o template. Reveja as ACLs já
materializadas antes de considerar retirada integral. Um CONNECT revogado afeta
ligações novas. Sessões já abertas mantêm o pedido em Drift até terminarem.

Declare em `grants` o ID do schema consumer e o nome físico da relação.
`table` aceita SELECT, INSERT, UPDATE e DELETE em tabelas regulares e
particionadas. Aprove DELETE por nome de tabela quando o produto precisa
de retirar linhas da projeção publicada. Nas relações de `audit`, a escrita
declarativa permanece limitada a INSERT.
`view` aceita SELECT numa view comum com nome explícito. O compilador
gera o pedido v1 `access` correspondente. Declare também USAGE no schema
quando a role precisar de o resolver. O reconciliador aguarda enquanto a
relação não corresponder ao tipo aprovado. O catálogo verifica grants
diretos, deteta delegação e distingue acesso herdado. A release tem de
remover grants para `PUBLIC` da relação e das suas colunas. Uma exposição
detetada durante a reconciliação bloqueia a confirmação do pedido. A
correção da ACL pertence à release ou ao fluxo de alteração autorizado.
Um grant direto pode ser retirado durante a correção. A verificação só
confirma a revogação se o privilégio efetivo tiver terminado.
Uma role de execução
que acrescenta recibos mantém INSERT restrito à tabela aprovada, e o leitor
de uma interface recebe SELECT exclusivamente na view aprovada.

Para autorizar leitura ou atualização de uma única coluna, declare
`table`, `column` e o privilégio `SELECT` ou `UPDATE`. O schema
`audit` admite apenas leitura ao nível de coluna. A verificação recusa
uma concessão se a role já tiver esse privilégio sobre toda a tabela.
Para uma função, declare `function`, os `argument_types` ordenados
e `privilege: EXECUTE`. Use os nomes de tipos pg_catalog do contrato, por
exemplo `[text, uuid, int8]` ou `[]` para uma função sem argumentos. A
verificação exige a assinatura exata e a retirada prévia de EXECUTE de
PUBLIC pela release. Os grants sobre objetos permanecem restritos ao
schema consumer e ao âmbito de catálogo da instância e do projeto.

Uma FK que cruza fronteiras de ownership na mesma base pode ser declarada
em `foreign_keys` no catálogo privado. O reconciliador aplica a restrição
através do pedido v1 `foreign_key` já aprovado. Use os IDs dos dois schemas
no catálogo e os nomes físicos no pedido. O catálogo recusa scopes de outra
base, projeto ou ambiente. Instale primeiro as relações nas releases próprias.
O pedido fica bloqueado enquanto uma relação ou coluna estiver em falta. A restrição
nativa valida o histórico e conserva `MATCH SIMPLE`, `NO ACTION` e aplicação
imediata. A observação verifica colunas ordenadas, validação e identidade. A
role de deploy do consumidor mantém a sua ACL sem `REFERENCES` fora do binding.
Valide a FK antes de admitir writers, publicar a interface ou promover.

Schemas consumer permitem a dlt, dbt e outros consumidores gerir objetos com
as próprias roles e privilégios autorizados. Schemas managed acolhem os objetos
administrativos declarados. Os schemas managed e extension podem referenciar
a mesma role administrativa externa da instância, registada uma única vez
no catálogo. As restantes referências de ownership e grants mantêm o âmbito
do projeto e da instância. O catálogo v1 é aditivo para recursos duráveis.
Operações destrutivas, upgrades de extensão e migrações complexas exigem
um procedimento especializado e revisão administrativa separada.

A decisão adopt vincula um recurso durável já existente ao fingerprint obtido
num shadow autorizado. Aplica-se a Database, Schema, Role, Table, Index e
Extension. A decisão é um ficheiro separado, precisa da aprovação original
exata e de merge protegido. O opt-in para registar a adoção é operacional.
