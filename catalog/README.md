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

## Planear a federação virtual

O catálogo candidato marca a base dedicada com `purpose: federation`.
`federation_sources` vincula cada server à base de origem da mesma instância,
ao leitor remoto dedicado e ao owner local NOLOGIN. O destino, a credencial
e a CA são referenciados por identificadores privados. O plano fixa
`sslmode=verify-full` e impede escrita e `TRUNCATE` na definição do server.
O leitor declara CONNECT apenas na base de origem, com USAGE limitado aos
schemas das interfaces selecionadas. O preflight compara esses limites com os
privilégios efetivos, incluindo PUBLIC. Bloqueia TEMPORARY na base de origem,
CONNECT noutras bases disponíveis e opções de delegação. A observação testa a
sessão autenticada num snapshot REPEATABLE READ em leitura. O preflight não
altera as ACLs da origem.

`federation_interfaces` autoriza uma relação e uma lista tipada de colunas
num schema `dp_*` publicado. Cada entrada fixa o Data Product, a versão e
o hash do contrato, a relação local e a validade. Várias interfaces podem
usar o mesmo server. O plano regista interfaces expiradas sem as tratar
como candidatas ativas. O `scope_sha256` fixa o plano da instância e
permanece igual quando só muda outro ambiente.

Quando o contrato do produtor inclui colunas legíveis pelo leitor remoto que
não pertencem ao consumidor, declare-as em `origin_only_columns`. O preflight
exige a união exata de ambas as listas na origem e recusa nomes repetidos. Só
`columns` define a foreign table e as vistas locais. A lista adicional integra
o âmbito aprovado e não altera as ACLs do leitor nem a qualificação do schema.

~~~sh
./postgresctl control validate-catalog templates/mesh.catalog.example.json
./postgresctl control federation-plan templates/mesh.catalog.example.json mesh-dev
~~~

Sem opções adicionais o comando compila metadados para revisão sem abrir
uma sessão PostgreSQL. Com `--observe`, usa o serviço libpq privado com o
nome da instância, confirma a identidade física e compara os metadados da
base federada em leitura. O resultado `DRIFT` termina com código 2 e
identifica diferenças nos servers, mappings, relações, colunas e grants
locais. O comando confronta cada origem com o respetivo efeito local da
operação aprovada. A retirada registada exige a ausência do mapping, mantém
as relações virtuais declaradas e aparece como `withdrawn`. Um efeito em
falta, incoerente ou associado a outro endpoint gera `DRIFT`. A ligação às
origens e a verificação de TLS, credenciais e permissões remotas usam
`--probe-sources` na janela autorizada. Este modo usa o perfil libpq privado
identificado por `endpoint_ref`, verifica TLS, a identidade física, o login
dedicado e a lista exata de relações e colunas acessíveis. Também recusa
escrita e relações federadas encadeadas. O executor continua sujeito à
aprovação da PoC e aos gates de aplicação e validação PRE/POST.
[PoC da federação](../docs/FEDERATION-POC.md)

O contrato de recibos Energy 1.0.0 declara `energy_feed` na origem com a UUID
da stream, o owner de release e o digest das definições instaladas. Exige
mTLS, quatro vistas no mesmo schema e um leitor dedicado em ambos os lados.
O digest é calculado sobre a lista ordenada de tipo, identidade e SHA256 de
cada definição instalada de rotina ou vista no schema, com search_path fixo.
Para as vistas, a definição inclui as suas opções. O digest deve provir
da release revista. Um digest obtido apenas do destino não é aprovação.

A pré-validação verifica as definições e o owner antes de permitir somente
as duas assinaturas de leitura revistas, sem EXECUTE público nem delegação.
A sessão chama a validação de layout e âmbito do produtor e confirma uma
única linha de cursor na stream e no ambiente aprovados. As restantes
origens continuam com a regra geral. Nenhum grant na origem é criado por
este contrato. A verificação requer o comprovativo do material mTLS
aprovado. As vistas locais Energy filtram a stream e o ambiente em cada
consulta e aplicam o prazo da publicação. Quando estes campos não fazem
parte da interface de consumo, só a foreign table privada os recebe.
A inspeção pós-operação compara a função, o predicado, o prazo e os grants
das vistas antes de confirmar a instalação ou a renovação. Quando a operação
valida a vista do cursor, o login local precisa de obter uma única linha com
a stream, o ambiente e a versão aprovados. Uma publicação ainda sem lotes
tem sequência zero e nenhum recibo. O digest da evidência assinala a prova
do cursor apenas quando essa leitura passou.

A pré-validação por `--probe-sources` autentica o leitor com o perfil do
runner. A autenticação do mapping usa o processo PostgreSQL. Em PostgreSQL
18 descartável com SCRAM, um perfil no servidor com password foi
insuficiente para o mapping do owner NOLOGIN. O controlo positivo passou
com a password explícita no mapping e a verificação de password ativa. O observador
exige os nomes exatos das opções `user` e `password` desse perfil sem expor
os valores das credenciais. Uma credencial de cliente TLS ou outra opção
acrescentada diretamente ao mapping aparece como drift. A eventual adoção
de mTLS no FDW exige rever o perfil, as referências privadas para a rotação e
a retirada de sessões anteriores à revogação.

O bootstrap candidato resolve a credencial privada no runner. O ensaio com
`log_statement=all` confirmou que o log nativo da fixture preserva os
comandos sem os valores de password. Validar também a configuração de logs
e de backups do destino, que cobre os catálogos PostgreSQL.
[Opções de ligação e autenticação do postgres_fdw](https://www.postgresql.org/docs/18/postgres-fdw.html#POSTGRES-FDW-CONNECTION-OPTIONS)

### Perfil candidato com certificado de cliente

Uma origem pode declarar `client_tls` com referências distintas para o certificado e o emissor.
O material privado aprovado inclui os caminhos do certificado, chave e emissor, hashes públicos,
número de série e o DN do emissor observado pelo backend. Os ficheiros exigem custódia no
provisionador e projeção em leitura nos mesmos caminhos no processo PostgreSQL que executa FDW.
O modo requer certificado de cliente e mantém `verify-full` e password no mapping. O preflight
confirma a identidade cliente na sessão do leitor. Os efeitos incluem os caminhos autorizados.

O POST do perfil identifica a sessão aberta pelo FDW por um identificador temporário na ligação.
O mesmo leitor remoto verifica apenas série e emissor da sessão marcada. Uma sessão ausente ou
ambígua bloqueia o commit. A prova requer capacidade para o FDW e uma sessão observadora
simultânea por origem. O recibo inclui no digest os IDs das origens confirmadas, sem os valores
observados. A prova da rota, da regra HBA e da recusa após revogação continua por executar em
cada ambiente. A rotação de password conserva os caminhos TLS aprovados e não substitui a operação
PKI de instalar, revogar ou encerrar sessões antigas. Alterar esses caminhos exige revisão própria.

### Bootstrap protegido

O pedido `federation-operation` com ação `bootstrap-federation` vem da
autoridade administrativa privada. Fixa o ambiente, a instância e os hashes
do catálogo, do âmbito e do material privado. O workflow **PostgreSQL
approved operation** usa o mesmo runner, revisão protegida e recibos das
outras operações e exige `POSTGRES_FEDERATION_ENABLED=true` após aprovação.
O exemplo [`federation-operation.json`](../examples/valid/federation-operation.json)
usa impressões digitais sintéticas.

Antes da primeira instalação, `preflight-federation` usa o mesmo pedido
protegido de `bootstrap-federation` e as mesmas verificações de identidade,
material mTLS, âmbito, permissões e instalação inicial da base de destino.
Executa as consultas em leitura e termina sem assinar um recibo operacional
ou publicar estado. O bootstrap repete as verificações e mantém a sua
própria autorização e validação pós-operação.

O runner recebe `PGMANAGER_FEDERATION_MATERIAL_FILE` com um objeto de
entradas indexadas por ID de origem. Cada entrada declara `host`, `port`,
`ca_ref`, o caminho canónico `ca_file` e `ca_sha256`. O ficheiro da CA tem de
estar disponível no mesmo caminho no runner e no processo PostgreSQL. O
ficheiro privado `PGMANAGER_FEDERATION_CREDENTIAL_ROOT/<credential_ref>.password`
contém a credencial do leitor. O perfil libpq de cada origem tem de coincidir
com este material e autenticar com a role dedicada. A base, os schemas
privados, as roles e a extensão `postgres_fdw` devem estar provisionados por
pedidos próprios do Manager.

O executor verifica as origens e os grants, cria os objetos virtuais dentro
de uma transação e verifica a leitura através dos mappings antes do commit.
O registo de efeitos vincula os objetos à identidade aprovada. Repetir o
mesmo pedido verifica os objetos e republica o recibo quando necessário.
Objetos prévios, substituídos, expirados ou divergentes bloqueiam o bootstrap.

Para gerir uma origem já instalada, o pedido indica `source` e
`previous_sha256` do último efeito válido dessa origem. `rotate-federation-source`
confirma a nova credencial por TLS e atualiza só o mapping. A mudança da
password no produtor segue o procedimento próprio do emissor e é uma
transação distinta. `withdraw-federation-source` retira o mapping e o USAGE
do server sem contactar a origem. O server e as relações virtuais ficam
disponíveis para recuperar a configuração. `restore-federation-source`
exige novo pedido a substituir o efeito de retirada e coloca novamente o
mapping após validar a origem e a credencial. As três ações verificam os
OIDs já registados e emitem recibo depois do commit. Uma decisão antiga
deixa de poder alterar o último efeito.

O ensaio de retirada cobre a consulta seguinte numa ligação já aberta,
fora da transação anterior. A retirada do mapping continua a exigir uma
operação aprovada. A remoção no produtor e o tratamento de
consultas já em curso têm gates próprios. A operação continua candidata à
decisão FDW no [#28](https://github.com/PedroMglo/PostgresSQL-Manager/issues/28).

### Acesso do consumidor e validade

Para expor uma interface a um consumidor, declare `publication` com o ID
de um schema gerido distinto do schema da foreign table, o nome da vista
e os IDs das roles leitoras. Estas roles precisam de CONNECT na base
federada e de USAGE apenas no schema de publicação. O Manager cria a vista
com barreira de segurança, concede SELECT aos leitores declarados e mantém
a foreign table sem grants diretos. O consumidor precisa da vista para ler
a interface.

A vista avalia `expires_at` com a hora de início de cada instrução. Uma
consulta iniciada depois desse prazo recebe SQLSTATE `42501`, inclusive
se a transação tiver começado antes. A avaliação vale para consultas que
tentem ler a interface. O tratamento de consultas já em curso e a retirada
posterior do mapping continuam ações operacionais próprias.

Para renovar uma publicação, submeta `renew-federation-interface` com a
origem, a interface, o prazo anterior exato em `previous_expires_at` e o
`previous_sha256` do último efeito ativo dessa origem. O catálogo revisto
declara um prazo futuro e posterior ao anterior. O Manager usa o efeito
registado e a definição da vista para confirmar o contrato e a estrutura
anteriores. A renovação atualiza o prazo de uma vista, preserva o seu OID,
ownership e grants, verifica a leitura por TLS e emite recibo. Uma origem
retirada pode renovar o prazo com pré-validação TLS na origem. O acesso
continua retirado até uma reposição aprovada. Uma alteração de contrato,
de leitores ou de outras interfaces da origem exige uma decisão própria.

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
