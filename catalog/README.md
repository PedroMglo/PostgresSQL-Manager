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
