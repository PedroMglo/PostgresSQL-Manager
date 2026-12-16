# Ativação administrativa

O único deployment postgresql parte de main. Mantenha desligadas as variáveis
de runtime até autorização explícita de shadow/cutover e confirmação do
anfitrião. A proteção e os Projects podem ser preparados sem ligação PostgreSQL.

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
   gh api -X POST repos/PedroMglo/PostgresSQL-Manager/rulesets --input /tmp/postgresql-manager-main-bootstrap.json
   # Depois de o PR inicial chegar à main, use o ID do mesmo ruleset.
   gh api -X PUT "repos/PedroMglo/PostgresSQL-Manager/rulesets/$RULESET_ID" --input policies/main-ruleset.json
   ~~~
2. Confirme scope refs/heads/main, revisão independente, CODEOWNERS, assinaturas, checks
   atualizados da GitHub Actions e ausência de bypass. Garanta um segundo revisor
   elegível e ajuste CODEOWNERS para o grupo de manutenção quando aplicável.
   Verifique `gh api repos/PedroMglo/PostgresSQL-Manager/rules/branches/main`
   e protected: true em `gh api repos/PedroMglo/PostgresSQL-Manager/branches/main`.
3. Configure uma GitHub App privada instalada apenas no PostgresSQL-Manager,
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

**PostgreSQL requests** lê o manifesto da main Airflow protegida e assinada.
Descobre no SHA selecionado os pedidos declarativos publicados pelo consumidor
e abre os issues canónicos no PostgreSQL Manager. A agenda existente recupera
automaticamente novos manifestos. Um manifesto desativado suspende novos pedidos
e novas aprovações. As revogações continuam disponíveis. As operações de
manutenção, segurança, adoção e releases SQL têm os seus canais administrativos.
O workflow de descoberta utiliza acesso de leitura e os PRs de decisão continuam
a exigir autorização no PostgreSQL Manager.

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
