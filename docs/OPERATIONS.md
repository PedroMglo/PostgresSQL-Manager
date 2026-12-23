# Operações PostgreSQL

O postgresctl oferece diagnósticos privados de inventário, roles, ACLs,
memberships, extensões, ligações, locks, settings, manutenção, HBA, credenciais por
tipo, backup, transferência cifrada e restauro isolado. Security-check inventaria
HBA e tipos de credenciais. A autoridade PostgreSQL/PKI realiza no host alterações
planeadas de HBA, emissão e rotação de credenciais e certificados. Os contratos
v1 tratam nomes, políticas e referências lógicas.

## Validação em Cloud

~~~sh
python -m pip install -r requirements.txt ruff==0.15.16
make test lint
POSTGRES_WORKLOAD_ROOT=/tmp/postgres-workload docker compose -f config/environments/fedora-local/compose.yml config --quiet
python tests/manager_smoke.py
python tests/manager_mtls.py
python tests/smoke.py
python -m scripts.pgmanager validate
~~~

O smoke de gestão cria um cluster isolado, com porta efémera de loopback,
autenticação SCRAM e armazenamento tmpfs. O ensaio de backup cria um container
sem rede, valida o backup cifrado com cópia offsite degradada e compara o
restauro em container independente. Os testes SQL usam roles representativas de
escrita dlt/dbt e de leitura. As aplicações dlt e dbt não são dependências da CI.

## Inicializar um cluster PG18 novo

Para um destino aprovado e vazio, prepare a raiz privada do workload e o
ficheiro `secrets/postgres_password` em modo `0600`. O ponto de montagem
`data/` deve existir e permitir travessia à conta PostgreSQL do container.
Cada ambiente usa a sua própria raiz, credencial e armazenamento. Em volumes
externos, mantenha a validação de identidade de armazenamento antes do Docker.
Escolha o image ID local do `pgvector` fixado no Compose após verificar o digest.

~~~sh
POSTGRES_WORKLOAD_ROOT="$DEV_WORKLOAD" ./postgresctl bootstrap-cluster \
  --bootstrap-environment dev --bootstrap-image "$APPROVED_IMAGE_ID"
~~~

O bootstrap usa um container efémero sem rede, valida a identidade do diretório
montado e prepara o cluster num diretório temporário. Só publica `data/18/docker`
após concluir a inicialização. Uma repetição válida devolve a identidade física
existente. Um diretório com dados não reconhecidos, uma tentativa interrompida ou
um destino vinculado ao outro ambiente exige inspeção antes de repetir.

Registe o `system_identifier` no catálogo privado e fixe
`PGMANAGER_EXPECTED_ENVIRONMENT=dev` no Compose para conferir o ambiente no
arranque. O estado inicial só admite o acesso local administrativo por socket.
A configuração revista de TLS, HBA, endpoints e rede antecede a abertura a
consumidores. Prepare PRD pela mesma via com configuração e autorização próprias.
O ensaio `tests/bootstrap_cluster_smoke.sh` usa apenas volumes descartáveis.

## Adoção futura e ligação aos consumidores

1. Recolha inventário privado por postgresctl inventory e security-check com
   autorização de leitura, mais metadados nativos de default ACLs, owners,
   dependências, autenticação e sessões. Classifique recursos existentes em
   geridos, externos ou partilhados. Identifique sistemas que ainda escrevem e
   mapeie origem, instância, projeto, base/schema/role, Connection e consumidores.
2. Compare um contrato via `python -m scripts.pgmanager shadow
   /caminho/privado/pedido.json`, com PGMANAGER_SHADOW_DSN e
   PGMANAGER_SYSTEM_IDENTIFIER no processo. Use a mesma identidade nominal do
   futuro executor para comparar owners, por uma ligação exclusivamente de
   leitura. A transação READ ONLY observa o catálogo sem inicializar o journal.
   Match indica equivalência dos campos suportados e a observação privada inclui
   OID. Compare também ACLs existentes, sessões e autenticação.
3. Reveja a preservação de owners, dados, ACLs, HBA, certificados e credenciais.
   Para um recurso durável com match confirmado, use a aprovação original mais
   uma decisão append-only `decisions/<hash>.adopt.json`. Copie os campos da
   aprovação, use `action: "adopt"` e adicione só o fingerprint adoption_sha256
   do shadow. O ficheiro tem de passar pela revisão e pelo merge protegido.
   Guarde o mapa com o OID, o cluster e as ACLs como evidência privada. Na janela
   autorizada, defina temporariamente POSTGRES_ADOPTION_ENABLED=true. O executor
   confirma fingerprint e estado nativo e escreve apenas a ligação ao OID no
   journal. Desative o opt-in após verificar a adoção. Diferenças nos campos
   administrados e recursos DCL fora do catálogo de adoção requerem decisão
   de compatibilidade e evidência separadas.
4. Para futura Connection, aponte o mapa para um recibo de Access CONNECT sobre
   a role e base corretas. A política privada de emissão inclui `environment`
   (`dev` ou `prd`). O executor compara essa política e a identidade física
   com o catálogo privado em `PGMANAGER_CATALOG_FILE`. Fixe a chave pública do
   emissor e preencha o
   [binding](../contracts/v1/binding.schema.json) a partir do catálogo
   aprovado. Em `scope`, use o ambiente e `system_identifier_sha256`, que é o
   SHA-256 do identificador PostgreSQL representado como string JSON
   canónica. A referência opaca à credencial permanece no consumidor.

   ```sh
   ./postgresctl admin verify-connect-receipt recibo.json binding.json emissor.pub "$ISSUANCE_SHA" --environment dev
   ```

   Este comando exige prova assinada do ambiente e da instância física.
   Use-o com o relatório canónico atual da autoridade em estado `VERIFIED`
   e fixe a revisão de emissão aprovada. A data da observação aparece em
   `verified_at`. Quando o pedido ou uma dependência direta ou transitiva
   tem prazo, o recibo assinado inclui `expires_at` e a verificação respeita
   esse prazo. Para a prontidão do Airflow, reconcilie o relatório atual e
   execute o teste nativo do provider no worker do ambiente da Connection.
   A chamada `verify-receipt` conserva o limite de duas horas para
   verificações pontuais e recibos locais.

5. Coordene pausa, drain e retoma no Airflow. O PostgreSQL Manager só assume a
   mutação física após equivalência e autorização. Faça backup e ensaio de
   restauro antes da janela. Defina um único executor e preserve rollback de
   ownership sem reverter dados por omissão.

## Retirar privilégios e recuperar uma falha

Confirme PRE/POST no issue. Dependências em falta bloqueiam a parte do grafo
afetada. Uma falha SQL transacional faz rollback da unidade e os demais pedidos
continuam. Um staging de base pode sobreviver com ligações desativadas. Volte
a correr a mesma main e decisão antes de inspecionar manualmente o journal.

Se a retirada DCL ficar em Drift, compare grants diretos, ACLs de PUBLIC,
memberships e sessões. Corrija pelo grant responsável e coordene o término
de sessões com o consumidor. Default privileges aplica-se a futuros objetos.
Reveja ACLs materializadas e resolva-as com autorização específica.

Para recuperação, use backup-status, backup e restore-test do postgresctl sob
a política de custódia do host. Aprove um destino independente para a cópia
cifrada e preserve a chave e os manifests privados. O restauro de teste é
isolado e compara conteúdo, definições PostgreSQL, roles, memberships e ACLs
com o arquivo autenticado. Divergências no SQL de metadados interrompem o
ensaio, incluindo diferenças que precisem de análise numa atualização de
versão. O workflow de manutenção exige a origem física registada no
manifesto cifrado. O comando local aceita `--expected-source SYSTEM_IDENTIFIER MAJOR`
para executar a mesma verificação. O restauro sobre serviço
ativo ou a transição de ownership exige uma janela autorizada.
