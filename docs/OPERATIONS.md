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
   a role e base corretas. Valide o documento binding.schema.json, fixe a chave
   pública do emissor e use `python -m scripts.pgmanager verify-receipt recibo.json
   binding.json emissor.pub <main-sha-atual>`. O binding inclui hash do pedido,
   hash do recibo, instância e referência privada à credencial. A idade máxima
   da prova é duas horas e também se aplicam a validade do pedido e a revisão atual
   do emissor. O consumidor confirma a revisão por canal confiável e testa
   provider/worker. O recibo CONNECT tem o âmbito do privilégio CONNECT.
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
isolado e compara conteúdo, catálogos, roles e ACLs. O restauro sobre serviço
ativo ou a transição de ownership exige uma janela autorizada.
