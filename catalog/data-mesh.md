# Bases e schemas por domínio

O [ADR #26](https://github.com/PedroMglo/PostgresSQL-Manager/issues/26) fixa os
nomes das bases em `snake_case` minúsculo. DEV e PRD são instâncias PostgreSQL
independentes e usam os mesmos nomes. O ambiente é identificado pelos bindings,
pelas conexões e pela instância. Os nomes das bases não têm prefixos nem sufixos
de ambiente.

| Domínio ou capacidade | Base em DEV e PRD | Data Products aprovados |
| --- | --- | --- |
| Core | `home_core` | Home Asset Registry, Supply & Contract Registry |
| Telemetry | `home_telemetry` | IoT Device Registry, IoT Observations |
| Electricity | `home_electricity` | Electrical Infrastructure, Electricity Consumption, Electricity Billing & Tariffs, Electricity Cost & Intelligence |
| Water | `home_water` | Hydraulic Infrastructure, Water Billing & Consumption, Water Leakage (condicionado) |
| Climate | `home_climate` | Indoor Climate & Comfort (condicionado) |
| Device Health | `home_device_health` | Device Reliability (condicionado) |
| Knowledge Base | `knowledge_base` | Document Knowledge, Invoice Extracts, Semantic Knowledge |
| Data Federation | `data_federation` | Interfaces virtuais autorizadas dos Data Products |

O prefixo `home_` identifica os domínios da habitação. Knowledge Base e Data
Federation são capacidades transversais. A federação contém apenas foreign
tables e vistas autorizadas, expostas em leitura.

| Schema | Conteúdo |
| --- | --- |
| `raw` | Ingestão e revisões da origem |
| `refs` | Projeções locais versionadas de dados publicados por outros domínios |
| `staging` | Limpeza e normalização internas |
| `intermediate` | Transformações intermédias privadas |
| `dp_<nome_do_produto>` | Relações publicadas pelo Data Product, como `dp_iot_observations` |

Crie os schemas internos conforme a necessidade de cada domínio. O manifesto
declara o schema publicado e as relações do produto. Preserve os nomes dos
modelos lógicos já aprovados, usando `dim_`, `fact_`, `bridge_` e `mart_` quando
correspondem à sua função. O número de produtos mantém-se em 13 prioritários e
três condicionados à cobertura dos dados.

O [mapping físico #27](https://github.com/PedroMglo/PostgresSQL-Manager/issues/27)
liga relação existente ou nova, produto, owner e método de deployment. Os
destinos DEV e PRD são registados separadamente no catálogo privado. O
[plano de migração #30](https://github.com/PedroMglo/PostgresSQL-Manager/issues/30)
coordena preservação de histórico, checkpoints, paridade e cutover. A separação
física da documentação pessoal restrita permanece pendente. DDL, migração
física e alterações de produção seguem as suas próprias aprovações.
