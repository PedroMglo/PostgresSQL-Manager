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

O ensaio valida proveniência e âmbito. As operações de provisão, acesso e
certificados continuam sujeitas aos gates atuais. Antes de ativar esta via,
integrar a prova no PRE do reconciliador e das operações aprovadas, na mesma
execução do runner privado. Verificar as dependências do pedido, o catálogo,
a identidade física da instância, a origem privada e a vigência antes de
qualquer escrita. Revalidar a revisão pública imediatamente antes das
alterações e publicar os recibos operacionais por canal privado. Exercitar a
revogação, recuperação, expiração e o isolamento DEV/PRD com infraestrutura
descartável antes de propor ativação para Knowledge DEV.

### Pré-validação PKI em leitura

No ambiente privado, `preflight-sealed-security` reusa o binding PKI do
Manager. A operação compara o pedido com o ficheiro na origem privada e com
as referências do catálogo, a instância, o certificado público da CA e o
fingerprint do CSR ou do certificado anterior. O SHA da origem tem de ser
alcançável pela branch registada na política privada. Os diretórios indicados
por `PGMANAGER_PKI_STATE` e `PGMANAGER_CLIENT_CA_ROOT` já devem existir.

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
