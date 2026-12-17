# Aprovação de pedidos privados por impressão digital

A proposta mantém a revisão de PR, a assinatura e os checks da `main` protegida
em `PedroMglo/PostgresSQL-Manager`. O checkout público recebe um ficheiro
`sealed-approvals/<sha256>` com a impressão digital e uma quebra de linha.
O PR usa um título genérico e evita configuração, identificadores e metadados
do pedido privado. O catálogo, a política de instância, o pedido completo e os
resultados operacionais ficam sob custódia privada.

## Ensaio

1. No ambiente privado do operador, preparar um envelope JSON com `version: 1`,
   um `nonce` aleatório e exclusivo de 32 bytes em hexadecimal, `action`,
   `environment`, `instance`, `system_identifier`, `policy_sha256` e `request`.
   O campo `request` contém o contrato v1 completo. Calcular `policy_sha256`
   segundo a representação canónica `administration.contracts.digest` usada
   no Manager. Usar `openssl rand -hex 32` para criar cada `nonce`. Guardar o
   envelope fora do checkout público, em ficheiro regular `0600`.
2. A partir do checkout do código, indicar `PGMANAGER_AUTHORITY_ROOT` para a
   política privada e `PGMANAGER_SYSTEM_IDENTIFIER` para a identidade local
   da instância registada. Calcular a impressão digital.

   ~~~sh
   "$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin sealed-commitment \
     "$ENVELOPE" --action stage-security
   ~~~

3. Abrir o PR pelo processo de revisão nativo. A validação aceita apenas adições
   de novos compromissos ou remoções definitivas. A aprovação requer assinatura
   verificada, PR de origem na autoridade, revisão independente e merge por
   administrador autorizado. O revisor lê o pedido pelo canal privado e
   recalcula a impressão digital antes de aprovar no GitHub. A validação
   revisita os ficheiros do PR de origem ao verificar a prova do merge.
4. A partir do ambiente privado, obter a revisão atual da `main` protegida e
   verificar o envelope. O checkout de código tem de conter o histórico publicado.

   ~~~sh
   "$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin verify-sealed-request \
     "$ENVELOPE" --action stage-security --main-sha "$PUBLIC_MAIN_SHA"
   ~~~

O verificador devolve a impressão digital, o SHA atual da `main` e o PR de
aprovação. A retirada pela `main` impede a utilização da impressão digital,
incluindo uma tentativa posterior de a reintroduzir. Uma nova aprovação exige
um envelope com outro `nonce` e um novo PR.

## Integração operacional

No job privado, o PKI e o reconciliador confirmam a revisão no PRE e antes da
publicação dos recibos. O provisionamento valida as dependências e o catálogo
antes de abrir a ligação e confirma a identidade PostgreSQL antes de escrever.
O uso operacional depende das provas de revogação, recuperação e isolamento
DEV/PRD no destino autorizado.

### Pré-validação PKI em leitura

No ambiente privado, `preflight-sealed-security` reusa o binding PKI do
Manager. A operação compara o pedido com o ficheiro na origem privada e com
as referências do catálogo, a instância, o certificado público da CA e o
fingerprint do CSR ou do certificado anterior. O SHA da origem tem de ser
alcançável pela branch registada na política privada. O diretório
`PGMANAGER_PKI_STATE` deve existir antes da pré-validação. O emissor vem do
campo `client_ca_directory` da instância no catálogo privado. Quando esse
campo está ausente, o Manager usa `PGMANAGER_CLIENT_CA_ROOT/<instância>`.
O diretório selecionado deve existir. O digest do catálogo no pedido aprovado
vincula o caminho declarado, que deve apontar diretamente ao emissor,
livre de links simbólicos. O certificado da CA continua a ser validado pelo
fingerprint do pedido. A resolução do diretório não cria o ledger OpenSSL nem
move chaves.

Para contas com um grant `CONNECT` gerido pelo PostgreSQL Manager, use
`binding_kind: "connect"` e indique o ID do grant em `binding`. O catálogo
continua a validar o projeto, a instância, a base e a role com `LOGIN`. Os
pedidos que referenciam bindings de execução existentes mantêm `binding_kind`
omitido ou com o valor `"deployment"`.

~~~sh
"$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin preflight-sealed-security \
  "$ENVELOPE" --main-sha "$PUBLIC_MAIN_SHA" --source-sha "$PRIVATE_SOURCE_SHA"
~~~

O resultado comprova a pré-validação em leitura. A emissão e a verificação de
`CONNECT` têm evidências próprias no fluxo de execução autorizado.

### Execução PKI na autoridade privada

Na autoridade privada, **PostgreSQL approved operation** oferece
`execute-sealed-security` quando `POSTGRES_MANAGER_ENABLED` e
`POSTGRES_SEALED_SECURITY_ENABLED` estão aprovadas e ativas. O código executado
é o checkout limpo do SHA assinado fixado pelo repositório de autoridade. A
revisão pública atual tem de incluir esse SHA, e os workflows da autoridade
têm de corresponder ao código fixado. O checkout de autoridade é a `main` do
repositório privado do job e o issue canónico pertence a esse repositório.

No runner dedicado, configure `PGMANAGER_SEALED_SECURITY_ROOT` como diretório
privado absoluto, fora dos dois checkouts. Prepare um ficheiro regular `0600`
com `version: 1`, `envelope` com o pedido aprovado completo, `source_sha` com
o SHA Git da origem privada e `issue` com o número do issue canónico. Calcule o
digest canónico do objeto completo através de `administration.contracts.digest`.
Guarde o ficheiro em `$PGMANAGER_SEALED_SECURITY_ROOT/<digest>.json` e indique
apenas esse digest no campo `request_sha256` do workflow privado. O digest
identifica o ficheiro da execução; a aprovação pública continua a identificar
o envelope através de `sealed-commitment`.

~~~sh
"$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin execute-sealed-security \
  "$PACKET" --main-sha "$PUBLIC_MAIN_SHA" --packet-sha "$PACKET_SHA"
~~~

O job reusa o executor de `stage-sealed-security`, a custódia, a CA, o journal
e a chave de recibos já associados à instância. O executor confirma as duas
revisões e o issue antes da escrita e novamente
antes da publicação do recibo privado. Uma reexecução do mesmo pedido retoma
o journal da operação. Uma falha entre a emissão e o recibo pode deixar um
certificado em custódia, que permanece por entregar até uma execução autorizada
confirmar o resultado. O recibo PKI identifica a instância e a aprovação pública.
O teste TLS no consumidor e o recibo PostgreSQL `CONNECT` continuam a ser provas
separadas. A instalação e a autorização do job operacional seguem o processo
privado da plataforma.

### Pré-validação de um lote de provisionamento

Na autoridade privada, guarde um manifesto `0600` com `version: 1` e a lista
`requests`. Cada entrada identifica `request_sha256`, o `issue` canónico e a
`source` com `repository`, `commit` e `path`, tal como no contrato de decisão
v1. Guarde cada envelope com ação `reconcile` em `<request_sha256>.json` no
mesmo diretório. A política e o catálogo privados devem apontar para a instância
e o ambiente pretendidos.

~~~sh
"$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin preflight-sealed-provisioning \
  "$MANIFEST" --main-sha "$PUBLIC_MAIN_SHA"
~~~

O Manager valida cada origem, issue e compromisso, confere os pedidos com o
catálogo privado e resolve a ordem através do grafo nativo. Uma dependência
ausente bloqueia o lote. O comando devolve a contagem e o digest da ordem sem
abrir uma ligação PostgreSQL. O passo de execução continua a exigir os gates
próprios do reconciliador.

Um catálogo `new-only` pode abranger apenas os projetos do lote. Para cada
projeto do lote, o Manager exige o âmbito completo aprovado na autoridade
e recompila os pedidos a partir do catálogo antes de aceitar os respetivos
hashes. Também confere o âmbito protegido de outros projetos que o catálogo
inclua. Um projeto registado na autoridade pode ter o seu próprio catálogo e
calendário de provisionamento.

### Execução de um lote de provisionamento

O job privado aprovado define `PGMANAGER_ENABLED` e
`PGMANAGER_SEALED_PROVISIONING_ENABLED` como `true`. Utiliza o mesmo DSN,
identidade PostgreSQL, lock de escrita e chave de recibos do reconciliador.
O catálogo e o manifesto ficam fora dos checkouts, em ficheiros privados.
Se o token da autoridade privada não puder ler a proveniência no repositório
público do Manager, forneça `PGMANAGER_PUBLIC_APPROVAL_TOKEN_FILE` no runner.
O ficheiro `0600` deve pertencer ao utilizador do executor. Use um token
efémero da instalação da App limitado ao repositório público do Manager, com
`Metadata`, `Contents` e `Pull requests` em leitura. O Manager usa esse token
apenas em pedidos `GET` desse repositório. A emissão fica no operador e o
token deve ser revogado no fim do job. O GitHub token da autoridade mantém
a publicação dos recibos no repositório privado.
O código fixado pela autoridade deve ter assinatura verificada e pertencer
ao histórico da revisão pública atual que contém as aprovações.
Na autoridade privada, **PostgreSQL approved operation** usa a opção
`execute-sealed-provisioning` e recebe como entrada o digest canónico do
manifesto. No runner, o lote fica em
`$PGMANAGER_SEALED_PROVISIONING_ROOT/<digest>/manifest.json`, com os envelopes
no mesmo diretório. A política do runner precisa da revisão pública no
histórico Git local, mantendo o código executado fixado na revisão aprovada.

~~~sh
"$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin execute-sealed-provisioning \
  "$MANIFEST" --main-sha "$PUBLIC_MAIN_SHA" --manifest-sha "$MANIFEST_SHA"
~~~

O executor valida o lote completo antes da ligação. O reconciliador verifica
as revisões durante a aplicação, regista o resultado por pedido e assina o
recibo após POST. Cada recibo inclui a revisão pública e o PR da aprovação,
e só é publicado no issue canónico privado. Em caso de interrupção, repetir
o lote autorizado retoma os passos pendentes e verifica os efeitos já aplicados.
Retirar uma aprovação pública impede futuras aplicações do pedido. Para
revogar operacionalmente um grant, conservar o pedido, o envelope e as
dependências no lote e acrescentar o seu `request_sha256` à lista opcional
`withdrawals`. O Manager verifica a adição original e a remoção definitiva
na `main` protegida, antes de usar a revogação nativa e publicar a evidência
PRE e POST no issue privado. A mudança efetiva da ACL ocorre na execução do
lote. O lote de retirada aceita apenas grants e conserva
os recursos duráveis. Manter a política privada e os pedidos originais
disponíveis pelo menos até concluir a retirada operacional.
