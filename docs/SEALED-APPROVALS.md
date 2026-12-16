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

## Integração operacional pendente

O ensaio valida proveniência e âmbito. A operação PKI usa a mesma revisão no
PRE e antes de emitir o recibo no job privado. Para aplicar provisão e grants
pela mesma via, integrar a prova no reconciliador e validar dependências,
catálogo, identidade física e transições antes da escrita. Exercitar revogação,
recuperação e isolamento DEV/PRD com infraestrutura descartável antes de ativar
uma dessas operações em Knowledge DEV.

### Pré-validação PKI em leitura

No ambiente privado, `preflight-sealed-security` reusa o binding PKI do
Manager. A operação compara o pedido com o ficheiro na origem privada e com
as referências do catálogo, a instância, o certificado público da CA e o
fingerprint do CSR ou do certificado anterior. O SHA da origem tem de ser
alcançável pela branch registada na política privada. Os diretórios indicados
por `PGMANAGER_PKI_STATE` e `PGMANAGER_CLIENT_CA_ROOT/<instância>` já devem existir.
Se uma autoridade existente estiver em custódia noutro diretório, declare
`client_ca_directory` no registo da instância do catálogo privado. O caminho
absoluto efetivo fica vinculado ao digest do catálogo no pedido aprovado e
deve apontar diretamente ao emissor, livre de links simbólicos. O certificado
da CA continua a ser validado pelo fingerprint do pedido. A resolução do
diretório não cria o ledger OpenSSL nem move chaves.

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

Com o job privado aprovado e `PGMANAGER_ENABLED` e
`PGMANAGER_SEALED_SECURITY_ENABLED` definidos como `true` nesse destino, a
operação `stage-sealed-security` reusa o executor, o journal e os recibos PKI.
O código executado é o checkout limpo do SHA confirmado da `main` pública.
O checkout de autoridade é a `main` do repositório privado do job e o issue
canónico pertence a esse repositório. O comando utiliza a custódia, a CA e a
chave de recibos já associadas à instância.

~~~sh
"$PGMANAGER_PYTHON" -IB "$PGMANAGER_CODE_ROOT/postgresctl" admin stage-sealed-security \
  "$ENVELOPE" --main-sha "$PUBLIC_MAIN_SHA" --source-sha "$PRIVATE_SOURCE_SHA" \
  --private-issue "$PRIVATE_ISSUE"
~~~

O executor confirma as duas revisões e o issue antes da escrita e novamente
antes da publicação do recibo privado. Uma reexecução do mesmo pedido retoma
o journal da operação. Uma falha entre a emissão e o recibo pode deixar um
certificado em custódia, que permanece por entregar até uma execução autorizada
confirmar o resultado. O recibo PKI identifica a instância e a aprovação pública.
O teste TLS no consumidor e o recibo PostgreSQL `CONNECT` continuam a ser provas
separadas. A instalação e a autorização do job operacional seguem o processo
privado da plataforma.
