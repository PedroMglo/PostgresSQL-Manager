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
   ./postgresctl admin verify-receipt recibo.json binding.json emissor.pub "$AUTHORITY_SHA" --environment dev
   ```

   O parâmetro de ambiente exige prova assinada do ambiente e da instância
   física. Os recibos v1 anteriores continuam verificáveis na chamada legada.
   Para prontidão do Airflow, confirme a revisão por canal confiável, use o
   ambiente da Connection e execute também o teste nativo do provider no
   worker desse ambiente. O recibo tem validade máxima de duas horas e
   expira antes se o pedido ou alguma dependência direta ou transitiva expirar.
   O recibo comprova CONNECT. O teste do worker verifica a conectividade do consumidor.

5. Coordene pausa, drain e retoma no Airflow. O PostgreSQL Manager só assume a
   mutação física após equivalência e autorização. Faça backup e ensaio de
   restauro antes da janela. Defina um único executor e preserve rollback de
   ownership sem reverter dados por omissão.

## Retirar privilégios e recuperar uma falha

Um PR de decisão integrado autoriza o contrato. Aguarde o recibo assinado do
executor para confirmar o estado físico. Para um consumidor Airflow, compare o
SHA desejado com a revisão efetiva e confirme o teste da Connection no worker
do mesmo ambiente. Um rollout bloqueado pode deixar a autorização aberta à
espera dessa prova. Uma revisão substituta conserva o histórico da anterior até
à verificação efetiva dos recursos que a substituem.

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
isolado e compara conteúdo, catálogos, roles e ACLs. O restauro sobre serviço
ativo ou a transição de ownership exige uma janela autorizada.
