# Ensaio PostgreSQL de federação em leitura

O [ADR #26](https://github.com/PedroMglo/PostgresSQL-Manager/issues/26) define uma base por domínio e uma base de federação virtual em cada instância DEV/PRD. Este ensaio cobre o primeiro incremento do [#28](https://github.com/PedroMglo/PostgresSQL-Manager/issues/28). Os nomes usados são exclusivos das fixtures. Cada instância contém duas bases produtoras, uma base consumidora e uma base federada. As instâncias têm clusters, redes de container, certificados e passwords independentes. As fixtures correm em PostgreSQL 18, em tmpfs e sem portas no anfitrião.

```sh
bash tests/federation_smoke.sh
```

O ensaio reutiliza a imagem por digest dos smokes que o CI executa primeiro. Num ambiente local por preparar, `--pull` obtém a mesma imagem. No fim, Docker remove os containers do ensaio e o respetivo estado efémero.

## Fronteiras verificadas

- Cada origem publica uma view versionada com duas colunas explícitas. A RLS da tabela de origem aplica-se ao owner da view e exclui linhas privadas. A role remota tem `SELECT` sobre a view e permanece sem acesso a RAW ou escrita.
- Dois servidores federados usam TLS `verify-full` e SCRAM, com roles remotas distintas. O owner local é `NOLOGIN`. O consumidor só lê a view federada e fica sem acesso aos servidores, mappings e foreign tables subjacentes. O ensaio verifica a recusa de DML, `TRUNCATE`, identidade do outro ambiente e nome TLS errado.
- A federação contém apenas duas foreign tables e uma view de consumo. O `JOIN` é executado localmente e comparado com a baseline sintética. `EXPLAIN (ANALYZE, BUFFERS, VERBOSE)` regista o volume de linhas observado pelos scans e os tempos de planeamento e execução. Na consulta do ensaio, um predicado na saída do `JOIN` chegou a uma origem. Com limites explícitos para cada lado, ambos foram encaminhados. Os tempos são observações da fixture e os scans mostram linhas consumidas pelo plano, sem medição de bytes de rede. [Otimização de consultas remotas](https://www.postgresql.org/docs/18/postgres-fdw.html#POSTGRES-FDW-REMOTE-QUERY-OPTIMIZATION)
- O ensaio verifica a reutilização das duas ligações no mesmo backend e executa 64 transações com oito clientes, registando latência e taxa de execução. A revogação do SELECT bloqueia uma sessão com ligações remotas em cache e uma sessão nova. A rotação da password impede novas ligações até atualizar o mapping. Uma alteração incompatível da view e a indisponibilidade de uma origem fazem a consulta falhar. O restabelecimento volta a produzir o resultado da baseline. A reconstrução numa BD federada vazia relê as origens e mantém a recusa de acesso a uma role sem grants.
- Com a tabela de uma origem bloqueada, um `statement_timeout` de 500 ms no consumidor cancela a consulta federada com SQLSTATE `57014`. Depois de libertar o lock, a consulta volta a produzir o resultado da baseline.

## Decisões operacionais em aberto

O `JOIN` observa transações distintas por servidor. O modelo de publicação e projeção local do [#29](https://github.com/PedroMglo/PostgresSQL-Manager/issues/29) deve fixar as versões consumidas quando for necessário combinar estados de origens diferentes. Na arquitetura aprovada, as FKs permanecem nas bases que materializam as projeções. [Modelo de transações FDW](https://www.postgresql.org/docs/18/postgres-fdw.html#POSTGRES-FDW-TRANSACTION-MANAGEMENT)

Ainda faltam medições de tráfego e volumes representativos, limites operacionais de timeout, política de certificados e custódia das credenciais dos mappings e integração da reconstrução no mecanismo oficial do Manager. O ensaio de revogação verifica a consulta seguinte na sessão existente, depois de concluída a transação anterior. O ensaio usa passwords sintéticas em mappings efémeros. O contrato de operação a rever no #28 terá de vincular ambiente, versão do DP, relação/colunas, origem, roles, validade, revogação e referência privada à credencial. O [#30](https://github.com/PedroMglo/PostgresSQL-Manager/issues/30) acompanha a recuperação multidatabase. A extensão continua candidata à escolha explícita do proprietário.

## Projeção incremental para outra base

O mesmo ensaio inclui a prova sintética do [#29](https://github.com/PedroMglo/PostgresSQL-Manager/issues/29). Duas interfaces versionadas expõem revisões sintéticas de ativos e observações. A leitura pela federação usa apenas os intervalos de revisão selecionados. O COPY alimenta tabelas temporárias no destino. A base consumidora bloqueia e valida os dois checkpoints, aplica as dimensões antes dos factos e confirma os novos checkpoints na transação local.

Os checks PROJ-01 a PROJ-11 cobrem admissão inicial, replay com zero COPY, intervalo incompleto, órfão, rollback, retry, correção de observação tardia, tombstone e agregação. A FK aponta para uma identidade local que continua resolúvel após retirada. Uma revisão que referencia uma dimensão em falta bloqueia o lote inteiro nesta prova. O próximo ensaio deve comparar a opção de rejeição com quarentena explícita e avaliar a política para novas observações associadas a ativos retirados.

As fixtures assumem revisões contíguas e dois limites de publicação fixados externamente. Uma sequência SQL, por si só, não garante uma ordem de commit nem um limite publicado seguro. Em produção o produtor terá de publicar e validar a fronteira e a identidade do lote. A prova usa ficheiros privados em tmpfs e atualiza a última revisão no destino. Os produtores preservam o log de revisões. O comportamento final de retenção e reconstrução histórica, visibilidade de revogações, comparação com dlt, dbt, Assets e OpenLineage precisam de ensaios próprios.
