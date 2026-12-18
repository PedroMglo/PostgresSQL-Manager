# Migração e recuperação multidatabase

| Autoridade | Dados e identidade a preservar | Reconciliação |
| --- | --- | --- |
| Telemetry | Inventário IoT, IDs de dispositivo e canal, gerações Recorder, Tapo e Matter admitidas, revisões e recibos dlt | Contagens por origem, métrica e intervalo, IDs preservados, lacunas e precedência |
| Knowledge | Original ou referência imutável, ID documental, raiz e versão Paperless, páginas, extrações, índices e ACL | Hash por versão, cobertura por coleção, proveniência e testes de acesso antes e depois do restauro |
| Core | IDs de sites, ativos, contadores, fornecedores, contratos, evidência e vigência | FKs locais, chaves estáveis e relações temporais sem sobreposição indevida |
| Electricity | Originais E-REDES já recolhidos e recibos, inventário, revisões de fatura, tarifas e medições projetadas | Originais por SHA, janelas, unidades, correções e custos reconciliados apenas onde houver cobertura |
| Water | Levantamento, topologia incompleta, faturas, leituras e bases de volume | Separação de observado, estimado e faturado, sem somar a mesma base por serviço |
| Climate e Device Health | Observações admitidas e histórico validado de conectividade | Medir presença, cobertura e perdas de recolha antes de qualquer ativação |
| Federação | Catálogo de interfaces, extensão, servers, mappings por referência privada, owners e grants | Recriar as relações virtuais a partir dos metadados e comparar consultas de controlo |

## Preparação por ambiente

1. Confirmar no catálogo privado o ambiente, o `system_identifier`, o major,
   os endpoints e a localização protegida dos backups. Confirmar a versão de
   cada consumidor, os recibos e a publicação selecionada de cada input.
2. Inventariar as origens e os writers em leitura. Fixar a fronteira de cada
   dataset, as contagens, os hashes, as chaves, as ACL e o watermark.
   Suspender apenas writers autorizados durante a janela aprovada se a prova
   exigir uma fronteira estável. Dumps independentes de bases ativas podem
   representar instantes diferentes.
3. Reutilizar os backups e recibos existentes do PostgreSQL Manager. Manter a
   cópia cifrada e o armazenamento independente por ambiente. A estratégia
   de restauro lógico por base e de PITR do cluster deve ter âmbito e RPO/RTO
   revistos. Conservar a custódia da CA, o arquivo documental, as chaves e as
   credenciais nos mecanismos privados autorizados.
4. Restaurar num cluster isolado com identidade nova. Repor roles e
   configurações por autoridade, depois as bases produtoras e consumidoras.
   Validar dados e ACL, incluindo negações. Repor projeções a partir de
   recibos publicados ou reconstruí-las. Recriar a federação por último e
   testar que a suspensão de uma origem não devolve resultados parciais
   como publicação válida.
5. Validar o baseline restaurado contra os recibos, correr as verificações
   dbt, comparar referências, qualidade e cobertura, e verificar a visibilidade
   dos eventos OpenLineage no Marquez. Manter o bundle anterior e a origem
   original disponíveis para rollback até concluir e aprovar a paridade.

## Prova sintética

`tests/mesh_recovery_smoke.sh` usa o catálogo sintético com sete BDs de
domínio e uma de federação por ambiente. Congela writers da fixture,
verifica o hash dos dumps e restaura cada domínio num cluster novo.
Compara histórico ordenado, chaves primárias e ausência de grants PUBLIC
em RAW. Deixa a federação vazia para replay declarativo. O replay virtual,
rotação e revogação foram ensaiados separadamente na PoC do #28.

`bash tests/mesh_recovery_smoke.sh --restore-security` exercita `restore-test`
com dois dumps cifrados. Além do conteúdo, o Manager compara a definição da
base, owners, grants, default privileges e políticas RLS com os metadados do
dump, e compara as roles, memberships e objetos globais. A comparação de
dados também abrange os bytes, proprietários e grants de large objects
incluídos pelo PostgreSQL no dump de dados. Se a representação SQL da
estrutura divergir, o Manager restaura apenas a estrutura do dump autenticado
num segundo cluster isolado com a mesma imagem. Compara os dois novos dumps
de estrutura integralmente, incluindo ACL, owners e RLS. O recibo identifica
se a comparação usou a representação direta do arquivo ou esse restauro
de referência. O SQL fica fora dos recibos. Um
recibo de restauro só é verificado para o hash aprovado e com as comparações
de dados e de segurança concluídas. Um pedido ainda válido com evidência
antiga apenas de dados volta a ensaiar o mesmo arquivo no destino descartável.

O manifesto cobre todos os ficheiros do arquivo, incluindo as roles e os
recursos globais. Antes de extrair, o ensaio confirma que cada base tem um
dump próprio e que cada dump pertence ao inventário. A comparação de
SHA-256 antecede o arranque do contentor de restauro.

O backup lógico regista o `system_identifier` e o major da origem no
manifesto cifrado e confirma a mesma origem no fim da captura. O workflow
de manutenção exige essa identidade no backup e no restauro, compara-a
com o catálogo aprovado e inclui o hash da identidade no recibo assinado.
Uma cópia com a origem errada, ou sem origem autenticada, é recusada
antes de arrancar o contentor de restauro. Os arquivos anteriores continuam
disponíveis para ensaio local isolado. O resultado desses ensaios tem
`source: null`; para uma nova prova assinada por ambiente, capturar um
backup com origem autenticada.

`bash tests/mesh_recovery_smoke.sh --pitr` verifica um backup físico e o
arquivo WAL num contentor descartável sem rede. `MESH-PITR-01` confirma
que o arranque falha quando faltam segmentos para atingir o ponto de
restauro. `MESH-PITR-02` confirma que duas bases recuperam até ao mesmo
ponto antes de uma publicação parcial. A origem arquiva também o WAL da
escrita posterior para testar que o ponto de restauro é respeitado.

Um restauro físico conserva o `system_identifier` do cluster de origem.
Manter o destino isolado e verificar o endpoint e a exclusão mútua dos
writers antes de qualquer novo binding. Os backups lógicos existentes e
o arquivo físico têm procedimentos de recuperação próprios.
[PITR no PostgreSQL 18](https://www.postgresql.org/docs/18/continuous-archiving.html)

Para validar a recuperação operacional, confirmar arquivo WAL contínuo
e independente, retenção, restauro dos cofres e certificados, volume real,
paridade histórica e mudança de endpoint. O comando de diagnóstico em leitura
`postgresctl metrics` mostra o modo de arquivo WAL, os totais de sucesso e
falhas e as respetivas datas, sem expor o comando de arquivo ou os paths.
Cruzar estas métricas com `postgresctl backup-status --verify-offsite` e o
ensaio de restauro antes de validar a recuperação. O comando confirma o
mount independente e relê ambas as cópias cifradas, comparando os SHA-256
com o recibo da transferência. A monitorização periódica confirma a presença
das cópias e os metadados registados na transferência, evitando a releitura
completa dos arquivos. Distingue cópia ausente, destino indisponível,
recibo por verificar e desvio. Um recibo anterior sem metadados dos ficheiros
continua verificável através do comando explícito. Usar um mount e um estado
privado próprios por ambiente. Uma repetição de `sync-offsite` volta a
verificar uma cópia existente e preserva-a se o conteúdo divergir. O ensaio
`bash tests/mesh_recovery_smoke.sh --offsite` verifica o fluxo num tmpfs
montado num namespace descartável, incluindo o destino desmontado.

Medir a duração com volumes
representativos antes de estabelecer RPO/RTO. O reset do Airflow e qualquer
cutover dependem de aprovação explícita e de ensaio operacional concluído.
