# PostgreSQL Manager

Ferramentas para estudar, administrar e recuperar um cluster PostgreSQL 18 com
pgvector. O projeto parte do código de operação do PostgreSQL local.

- `postgresctl` consulta bases, roles, ligações, locks, métricas e configuração.
- `sql/diagnostics/` contém as consultas usadas pela CLI.
- `config/environments/fedora-local/compose.yml` descreve o serviço Docker para
  um cluster existente. O arranque exige um PGDATA PostgreSQL 18 válido.
- `tests/` contém testes unitários e um ensaio de backup/restauro com dados
  sintéticos num container sem portas e sem rede.

## Diagnóstico local

Com acesso administrativo ao Docker, indique o container que pretende consultar.

```sh
export POSTGRES_OPS_CONTAINER=postgresql-manager
./postgresctl health
./postgresctl databases
./postgresctl roles
./postgresctl --help
```

As consultas usam transações de leitura. `inventory --json` recolhe metadados,
incluindo nomes e permissões. Guarde a saída numa pasta privada.

```sh
mkdir -p -m 700 local
(umask 077; ./postgresctl inventory --json > local/inventory.json)
```

Os snapshots para estudo ficam em `local/`. O manifesto de cada captura associa
as bases aos ficheiros SQL de esquema. Dumps com dados, credenciais e chaves
pertencem ao armazenamento privado da instância. Cada projeto consumidor gere as
suas migrações e os seus dados.

## Configuração e testes

`POSTGRES_WORKLOAD_ROOT` aponta para a raiz existente com `data/` e `secrets/`.
`POSTGRES_OPS_CONTAINER` define o container e `POSTGRES_CONSUMERS_NETWORK`
seleciona a rede Docker externa. Valide o Compose sem arrancar o serviço.

```sh
POSTGRES_WORKLOAD_ROOT=/caminho/do/workload \
  docker compose -f config/environments/fedora-local/compose.yml config --quiet
make test lint
```

Os backups cifrados usam `POSTGRES_OPS_STATE`. Defina
`POSTGRES_OPS_OFFSITE_MOUNT` para a cópia num disco independente montado.
`restore-test` ensaia a recuperação num cluster descartável.

## Custódia TLS dos ambientes Mesh

O README privado de cada workload em `local/` guarda o último percurso de
emissão confirmado, a referência ao custódio e a evidência de verificação. Para
localizar a CA já confiada, consulte `ssl_ca_file` no PostgreSQL atual, obtenha
a impressão digital do certificado público e compare-a com o certificado do
emissor na localização de custódia registada. Se a custódia estiver num volume
externo, confirme a identidade da montagem antes de aceder ao emissor.

Prepare uma chave e um CSR próprios do novo destino. Use no SAN o nome de DNS
que os consumidores vão usar para validação TLS. Encaminhe o pedido pelo canal
privado aprovado e conserve o material de emissão sob custódia. A autorização
de TLS/HBA e os testes de ligação pertencem ao ambiente que vai receber a
publicação. Os pedidos de cliente selados seguem a operação
`execute-sealed-security` no workflow privado **PostgreSQL approved operation**.
Consulte [a pré-validação PKI e o procedimento de execução](docs/SEALED-APPROVALS.md).

## Recuperação de recibos selados

Quando um lote aplicado fica sem recibos, `report-sealed-provisioning`
revalida a aprovação, o ledger, os efeitos e as referências por leitura de
metadados. Usa a qualificação e os observadores em transações só de leitura,
sem reaplicar o lote. O recibo representa a validade em UTC (`Z`), preservando
o instante e a precisão do pedido.

O workflow protegido usa o job `sealed-reporting` e a opção separada
`POSTGRES_SEALED_REPORTING_ENABLED`. Guarde o lote assinado em armazenamento
privado durável antes de o publicar. Se a publicação ficar parcial, retenha os
recibos e reveja os issues antes de qualquer retoma. Atualize o workflow da
autoridade e o pin do executor pelo fluxo de revisão protegida.
Consulte o [contrato de aprovações seladas](docs/SEALED-APPROVALS.md).

## Credenciais GitHub da autoridade

O leitor de consumidores privados e o writer de decisões são identidades distintas:

- **Leitura:** os workflows recebem o secret `POSTGRES_CONSUMER_READ_TOKEN` em
  `CONSUMER_READ_TOKEN`. A credencial precisa de **Contents read** e **Metadata
  read** nas origens autorizadas. Confirme o proprietário, os repositórios
  selecionados e a aprovação da organização, quando exigida, no PAT ou na
  instalação da App que fornece essa credencial.
- **Escrita de decisões:** `POSTGRES_DECISION_APP_ID` (variável) e
  `POSTGRES_DECISION_APP_PRIVATE_KEY` (secret) emitem um token da App limitado à
  autoridade, com **Contents write** e **Pull requests write**, para commits e
  PRs de decisão. `POSTGRES_DECISION_TOKEN` é o fallback quando o App ID está
  vazio. Esta App de escrita não comprova acesso de leitura aos consumidores.

Ao registar um consumidor em `policies/authority.json`, reveja também o âmbito
real do leitor: o registo não amplia um PAT nem uma instalação da App. Acrescente
apenas a origem autorizada e preserve os acessos existentes. Registe no README
privado da autoridade a referência de custódia e o nome do secret, sem valores,
e qualifique a leitura no próprio workflow nativo e na revisão fixada. Uma
consulta administrativa com outra credencial ou a leitura normal de um repo
público não atesta a identidade do workflow. Um HTTP 404, por si só, também não
identifica qual origem falhou. Não copie credenciais de outro ambiente nem use
uma credencial humana como substituição implícita.

Siga a [ativação GitHub](docs/ACTIVATION.md#github) e confira os workflows da
revisão em `policies/manager-code.sha` antes de atualizar a autoridade.

## Governação v1

- [Arquitetura, autoridade e ciclo do pedido](docs/ARCHITECTURE.md)
- [Contratos v1, operações e privilégios](docs/CONTRACTS.md)
- [Ativação de main, Projects e runner](docs/ACTIVATION.md)
- [Testes isolados, operações, adoção e recuperação](docs/OPERATIONS.md)
- [Agent Harness](docs/AGENT-HARNESS.md)

O [desenho do Control Plane](docs/CONTROL-PLANE.md) descreve a fronteira com o
Airflow e os pontos de entrada compatíveis. O
[catálogo privado](catalog/README.md) permite validar e comparar instâncias DEV/PRD.

Read-only references for existing parents: [contract and operational boundaries](docs/READ-ONLY-REFERENCES.md).
