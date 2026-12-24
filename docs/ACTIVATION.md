# Ativação administrativa

Cada deployment PostgreSQL parte da `main` da sua autoridade. Mantenha desligadas as variáveis
de runtime até autorização explícita de shadow/cutover e confirmação do
anfitrião. A proteção e os Projects podem ser preparados sem ligação PostgreSQL.

## Código e autoridade

Use um checkout privado do PostgreSQL Manager para a autoridade de cada
instância. Mantenha no repositório público apenas o código, os schemas e os
exemplos sintéticos. Na autoridade privada, versionar `policies/authority.json`
com o seu repositório, `environment`, `instance` e os administradores aprovados.
Mantenha o catálogo físico, o material TLS e as credenciais nos caminhos privados
do runner, fora de ambos os checkouts.

A partir do checkout do código na revisão assinada e publicada na `main`, monte
os workflows da autoridade. Os comandos seguintes preparam ficheiros locais
para revisão no checkout da autoridade.

~~~sh
set -eu
code_sha=$(git -C "$CODE_ROOT" rev-parse HEAD)
install -d "$AUTHORITY_ROOT/.github/actions/manager-code" "$AUTHORITY_ROOT/.github/workflows" \
  "$AUTHORITY_ROOT/policies"
for workflow in approval ci maintenance projects reconcile requests security; do
  git -C "$CODE_ROOT" show "$code_sha:.github/workflows/$workflow.yml" > \
    "$AUTHORITY_ROOT/.github/workflows/$workflow.yml"
done
git -C "$CODE_ROOT" show "$code_sha:.github/actions/manager-code/action.yml" > \
  "$AUTHORITY_ROOT/.github/actions/manager-code/action.yml"
git -C "$CODE_ROOT" show "$code_sha:templates/approved-operation.workflow.yml" > \
  "$AUTHORITY_ROOT/.github/workflows/approved-operation.yml"
printf '%s\n' "$code_sha" > "$AUTHORITY_ROOT/policies/manager-code.sha"
~~~

Defina `.github/CODEOWNERS` com os revisores autorizados e valide a política e
os ficheiros antes de abrir o PR privado.

~~~sh
PGMANAGER_AUTHORITY_ROOT="$AUTHORITY_ROOT" "$PGMANAGER_PYTHON" -IB \
  "$CODE_ROOT/postgresctl" admin validate
~~~

Os workflows verificam a assinatura do SHA do código e a sua inclusão na
`main` protegida do Manager. O CI da autoridade compara os workflows com os
blobs Git desse SHA. No runner dedicado, defina `PGMANAGER_CODE_ROOT` no serviço
com o caminho absoluto para o código fixado. Mantenha esse checkout separado,
sem alterações nem ficheiros ignorados, e o venv fora dele. Reveja o SHA e os
workflows em conjunto a cada atualização. Após validação em DEV, prepare a
mesma revisão de código na autoridade da outra instância e valide as respetivas
proteções, runner e credenciais antes de pedir a promoção.

Na autoridade privada separada, `POSTGRES_AUTHORITY_SELF_HOSTED_CI_ENABLED=true`
encaminha `quality` e `secrets` em pushes a branches e em PRs da própria
autoridade para `main`. Assim, o primeiro PR produz os checks obrigatórios
mesmo antes de instalar os workflows em `main`. Confirme os resultados no
PR do SHA revisto. O workflow de proveniência usa o mesmo CI privado quando
se executa a partir da `main` protegida após um PR interno. Os três workflows
também admitem execução manual depois de instalados na branch predefinida.
O GitHub não usa execuções manuais para satisfazer os checks obrigatórios do
PR. O repositório público, os PRs de forks e outras execuções automáticas
continuam a usar runners hospedados pelo GitHub.

Registe os runners Linux x64 dedicados a esse repositório com a label
`postgresql-authority-ci`. Prepare um ambiente novo por job, com Git,
GitHub CLI, jq, curl e suporte a Python 3.12. Mantenha o CI isolado dos
endpoints PostgreSQL, do socket Docker, dos diretórios de custódia PKI e das
credenciais operacionais. A configuração, o catálogo e a chave de recibos
ficam no executor PostgreSQL de `main`, identificado pela label
`postgresql-manager`. Antes de promover, confirme que os checks privados
recebem um runner de CI e que os jobs operacionais preservam o seu executor.

Na autoridade privada separada, registe os runners efémeros de descoberta
com a label `postgresql-authority-requests` e confirme a sua disponibilidade
antes de definir `POSTGRES_AUTHORITY_SELF_HOSTED_REQUESTS_ENABLED=true`. O
workflow **PostgreSQL requests** executa a partir da `main` protegida e usa
as credenciais de leitura de origem e da App previstas no fluxo de pedidos.
O runner recebe apenas os acessos GitHub desse workflow. Mantenha-o isolado
dos endpoints PostgreSQL e da custódia PKI. Confirme no job o SHA da
autoridade e o issue gerado para a origem autorizada. Os runners de validação
`postgresql-authority-ci` e de operação `postgresql-manager` mantêm as
labels próprias.

## GitHub

1. Prepare um ruleset inicial de main a partir de
   [policies/main-ruleset.json](../policies/main-ruleset.json), com os checks
   quality e secrets e a regra nativa de assinaturas verificadas. O check
   approval usa a versão confiável presente em
   main. Reveja o PR inicial e faça merge protegido após revisão independente.
   Confirme primeiro o status `approval` num PR de prova. O workflow
   **PostgreSQL decision provenance** corre após o CI de PR e admite
   `workflow_dispatch` na main para recuperar a validação de um PR aberto.
   Aplique em seguida o ruleset completo com o check approval. Estes passos
   exigem uma identidade com Administration write.

   ~~~sh
   jq '(.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks) |= map(select(.context != "approval"))' policies/main-ruleset.json > /tmp/postgresql-manager-main-bootstrap.json
   gh api -X POST "repos/$AUTHORITY_REPOSITORY/rulesets" --input /tmp/postgresql-manager-main-bootstrap.json
   # Depois de o PR inicial chegar à main, use o ID do mesmo ruleset.
   gh api -X PUT "repos/$AUTHORITY_REPOSITORY/rulesets/$RULESET_ID" --input policies/main-ruleset.json
   ~~~
2. Confirme scope refs/heads/main, revisão independente, CODEOWNERS, assinaturas, checks
   atualizados da GitHub Actions e ausência de bypass. Garanta um segundo revisor
   elegível e ajuste CODEOWNERS para o grupo de manutenção quando aplicável.
   Verifique `gh api repos/PedroMglo/PostgresSQL-Manager/rules/branches/main`
   e protected: true em `gh api repos/PedroMglo/PostgresSQL-Manager/branches/main`.
3. Configure uma GitHub App privada instalada no repositório privado de autoridade,
   com Contents write e Pull requests write. Em Settings → Secrets and variables
   → Actions, registe `POSTGRES_DECISION_APP_ID` nas variáveis do repositório e
   `POSTGRES_DECISION_APP_PRIVATE_KEY` nos secrets do repositório. A main
   protegida emite um token de instalação de curta duração para criar o commit
   assinado e o PR. O administrador autorizado revê e faz Merge commit. Uma
   instalação anterior pode continuar a usar `POSTGRES_DECISION_TOKEN` quando
   o App ID estiver vazio. Sem identidade de escrita, o workflow continua a
   descobrir issues, e uma identidade autorizada pode abrir o PR manualmente.
4. Configure POSTGRES_PROJECTS_TOKEN com acesso Projects read/write sobre a
   conta proprietária. Para token clássico, use o scope project. Defina
   POSTGRES_PROJECTS_ENABLED=true e execute **PostgreSQL Projects**. Confirme
   URLs, cartões, campos e vistas de policies/projects.json. Se o agrupamento
   de uma vista existente divergir, ajuste Group by e execute novamente.
5. Registe um consumidor por PR em policies/authority.json, num repositório
   Git legível pela credencial de descoberta. Para consumidores privados, use
   um repositório de autoridade privado e configure `POSTGRES_CONSUMER_READ_TOKEN`
   com Contents read nos repositórios de origem autorizados. Os workflows usam
   essa credencial para ler os contratos e a credencial do repositório de
   autoridade para gerir issues e validar PRs. Publique o pedido em
   `requests/<project>/<id>.json` e execute **PostgreSQL requests**. Confirme
   issue, parent e bloqueios nativos. Submeta os contratos de pré-requisito
   primeiro. Comente `/approve <sha256>` e reveja o PR gerado. O administrador
   registado efetua o merge após revisão e checks. Para retirar use
   `/revoke <sha256>` no issue original.

### Consumidores Airflow

Para um consumidor Airflow, configure `environment` (`dev` ou `prd`) na política
PostgreSQL e acrescente `airflow_deployment` ao registo do projeto. Este objeto
identifica `repository` (o repositório Airflow-Management) e `project` (o ID do
manifesto Airflow). O `repository` e a `branch` do registo exterior continuam a
identificar a origem do consumidor, incluindo o diretório `requests/<project>/`.
Use a identidade PostgreSQL do projeto neste diretório.

Se DEV e PRD selecionarem o mesmo SHA Airflow e precisarem de pedidos físicos
independentes, configure `request_layout: "environment"` no projeto da
autoridade que usa o diretório `requests/<dev|prd>/<project>/`. O ambiente vem
sempre da política da autoridade. A descoberta, as decisões e a leitura da
origem usam exclusivamente o diretório selecionado. É possível manter
`requests/<project>/` na autoridade já em operação para preservar as origens
imutáveis e os recibos existentes, enquanto a outra autoridade usa o layout
por ambiente. Para uma revisão comum, preserve o conteúdo dos pedidos antigos
que continuam aplicáveis. A promoção Airflow e as aprovações PostgreSQL
continuam a ser processos próprios de cada ambiente.

**PostgreSQL requests** lê o manifesto da main Airflow protegida e assinada.
Descobre no SHA selecionado os pedidos declarativos publicados pelo consumidor
e abre os issues canónicos no PostgreSQL Manager. A agenda existente recupera
automaticamente novos manifestos. Um manifesto desativado suspende novos pedidos
e novas aprovações. As revogações continuam disponíveis. As operações de
manutenção, segurança, adoção e releases SQL têm os seus canais administrativos.
O workflow de descoberta utiliza acesso de leitura e os PRs de decisão continuam
a exigir autorização no PostgreSQL Manager.

Se uma origem contiver um pedido inválido, a descoberta exclui o conjunto desse
projeto e publica os pedidos dos projetos válidos. O workflow reporta os projetos
bloqueados e termina com erro para sinalizar a descoberta incompleta.

## Anfitrião privado

A ativação dos consumidores com nomes físicos explícitos usa a autoridade
privada e protegida do PostgreSQL Manager. A configuração do ambiente, o
`catalog_scope` e a emissão de pedidos seguem o [catálogo](../catalog/README.md).
Antes de habilitar o reconciliador, confirme os hashes autorizados, a ausência
de colisões e a correspondência entre catálogo, runner e instância.

1. Registe um runner Linux dedicado ao repositório com label postgresql-manager.
   Restrinja os workflows operacionais à main e o environment GitHub postgresql
   à branch protegida. O runner operacional só serve os workflows de main.
2. Fora do checkout, crie um venv Python 3.12, instale requirements.txt e
   exporte PGMANAGER_PYTHON no serviço do runner. Configure PGMANAGER_DSN com
   socket Unix explícito ou TCP com sslmode=verify-full. Para SCRAM prefira
   um passfile em modo 0600. A role v1 precisa de autoridade administrativa
   para criação de bases e catálogos. Declare PGMANAGER_SYSTEM_IDENTIFIER
   obtido por `SELECT system_identifier FROM pg_control_system();`.
3. Gere uma chave Ed25519 com `openssl genpkey -algorithm Ed25519` num
   diretório privado, modo 0600. Aponte PGMANAGER_RECEIPT_KEY_FILE para o ficheiro.
   Exporte a parte pública com `openssl pkey -pubout` e entregue-a por um canal
   que fixe a identidade do emissor e a versão da chave.
4. Prepare POSTGRES_OPS_STATE privado e o acesso ao container do postgresctl.
   Após autorização, ative POSTGRES_MAINTENANCE_ENABLED e execute
   **PostgreSQL maintenance** com health e inventory. Os resultados ficam
   no diretório privado configurado.
5. Siga a comparação em [Operações](OPERATIONS.md). Após autorização de cutover
   e exclusividade do writer, configure POSTGRES_MANAGER_ENABLED=true e
   execute **Reconcile PostgreSQL** em main. Confirme estado, assinatura e
   encerramento após POST. Verifique a agenda, incluindo retirada de um
   acesso de teste expressamente aprovado.
