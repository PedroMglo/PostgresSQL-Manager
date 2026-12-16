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

A prova não exercita PITR, restauro dos cofres e certificados, volume real,
paridade histórica nem mudança de endpoint operacional. Medir a duração
com volumes representativos antes de estabelecer RPO/RTO. O reset do
Airflow e qualquer cutover dependem de aprovação explícita e de ensaio
operacional concluído.
