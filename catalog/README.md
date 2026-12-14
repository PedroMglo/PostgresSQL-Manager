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
O parâmetro `--applied` recebe um ficheiro privado com pares de hashes
`desired_sha256` e `observed_sha256` por chave `instância/tipo/id`. É uma base de
comparação local. A autorização continua a exigir prova administrativa v1.
Mantenha a saída em armazenamento privado. A catalogação de um recurso
existente só estabelece intenção; um plano de observação deixa-o em adoção
pendente até haver registo aplicado.

Cada role, database, schema, extensão e acesso pertence ao seu projeto e
instância. As referências entre ambientes ou projetos são recusadas. Um schema
declara o responsável pelos objetos que contém. Os pedidos de negócio continuam
nos repositórios dos consumidores.
