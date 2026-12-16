# Catálogo

O [exemplo sintético](../templates/catalog.example.json) é validado pelo
[contrato v1](../contracts/v1/catalog.schema.json). Guarde o catálogo real num
checkout privado e use um perfil libpq local por identificador de instância.
O catálogo regista o system identifier da instância e a major esperada. A
verificação usa uma ligação read-only e repete a prova ao entrar numa base.

```sh
./postgresctl control validate-catalog templates/catalog.example.json
./postgresctl control catalog-plan "$CATALOG" db-dev
```

O plano indica recursos em falta, atributos em drift, adoção pendente, recursos
externos e recursos em sincronia com o estado aplicado fornecido pelo operador.
O parâmetro `--applied` recebe o ficheiro privado `adoptions.json` criado pela
execução protegida. A catalogação estabelece intenção. O pedido
[catalog-adoption](../examples/valid/catalog-adoption.json) vincula o digest do
catálogo, a observação e os recursos escolhidos. Execute
`postgresctl admin adopt-catalog <request_sha256>` no runner autorizado, com
`PGMANAGER_CATALOG_STATE` num diretório privado. A execução repete a leitura,
exige os mesmos hashes e regista a adoção e o recibo assinado sem escrever no
PostgreSQL. Um recurso ausente, externo ou em drift exige decisão própria
antes de poder ficar em sincronia.

Cada role, database, schema, extensão e acesso pertence ao seu projeto e
instância. As referências entre ambientes ou projetos são recusadas. Um schema
declara o responsável pelos objetos que contém. Os pedidos de negócio continuam
nos repositórios dos consumidores.

## Provisionar recursos novos com nomes físicos aprovados

O [exemplo sintético](../templates/domains.catalog.example.json) demonstra dois
ambientes isolados com os mesmos nomes físicos. O catálogo privado declara a
identidade de cada instância, o projeto, os recursos e o gestor de cada schema.
A base adicional da fixture prova segregação. Uma exceção física real requer
aprovação própria.

```sh
./postgresctl control validate-catalog "$CATALOG"
./postgresctl control catalog-scope "$CATALOG" "$CATALOG_PROJECT" "$INSTANCE"
./postgresctl control provisioning-requests "$CATALOG" "$CATALOG_PROJECT" "$INSTANCE"
./postgresctl control catalog-plan "$CATALOG" "$INSTANCE"
```

Use `catalog-scope` para preparar a entrada `catalog_scope` do projeto em
`policies/authority.json`, na autoridade privada e protegida do PostgreSQL
Manager. A política deve declarar a instância e o ambiente. As listas admitem
os nomes do projeto nessa instância. A política antiga continua a aplicar a
convenção `project__nome` aos projetos sem esse âmbito.

`provisioning-requests` produz os pedidos v1 e as dependências por hash para a
origem do consumidor registada no Manager. Os IDs normalizados têm de ser
únicos no projeto, porque todos os tipos partilham a mesma pasta de pedidos.
Use IDs de catálogo distintos para uma role e um schema que têm o mesmo nome
lógico. Os seus nomes físicos mantêm-se nos campos `name`.
O reconciliador compara esse conjunto
com as aprovações protegidas, a origem e o catálogo privado antes de abrir a
ligação de escrita. Um catálogo `new-only` recusa adoção e considera colisão um
recurso sem recibo nativo correspondente. A execução verifica a identidade
física, o OID criado, o owner, os privilégios e a configuração declarada.

Use o plano read-only para rever colisões, drift e recursos externos antes de
aprovar. A prontidão do runner, a PKI e as credenciais de ligação seguem os
gates operacionais próprios do PostgreSQL Manager.
