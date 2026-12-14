# Evidência de validação

A suite local e a CI do PR são os registos de execução. Os comandos
reproduzíveis estão em [Operações](OPERATIONS.md). O Docker de ensaio usa
a imagem imutável pgvector/pgvector no mesmo major do Compose existente.

| Verificação | Evidência sintética |
| --- | --- |
| 23 testes unitários, Ruff, actionlint e Gitleaks | Catálogo v1, JSON estrito, scopes físicos, conflitos, dependências, autoria dos comentários, identidade do merge, checks protegidos, assinatura e validade do recibo. |
| Integração PostgreSQL 18.7 | 26 pedidos das dez categorias, duas identidades de criação isoladas e um leitor, SCRAM positivo e negativo, objetos de consumo representativos de dlt/dbt. |
| Idempotência e falha parcial | Segunda execução sem mudanças; outra ligação é impedida pelo advisory lock. Uma base staging fica com conexões desativadas após interrupção. Um índice rejeitado por duplicados não deixa efeito e é retomado após correção. |
| Drift, expiração e revogação | Alteração de schema e membership privilegiada bloqueiam dependentes. Revogação retira a ACL administrada mesmo quando PUBLIC fornece caminho alternativo. CONNECT expirado impede novas sessões e exige resolver sessões ainda abertas. Default privileges revogado deixa de alcançar objetos futuros. |
| Adoção | Shadow em transação de leitura. Database sintética preexistente rejeitada sem decisão e sem opt-in. Fingerprint incorreto rejeitado. Adoção válida preserva OID e dados. |
| Autenticação mTLS e HBA | CA sintética, ligação verify-full, identidade do certificado validada contra a role e rejeição de CN e nome de instância incorretos. |
| Backup e recuperação | A cópia offsite degradada mantém o backup cifrado local. O restauro isolado comparou dados, roles e ACLs e devolveu PASS. |

A criação dos Projects de conta e a criação do ruleset através da credencial
integrada devolveram HTTP 403. A ativação e a confirmação ponta a ponta da
aprovação protegida ficam acompanhadas no [issue #7](https://github.com/PedroMglo/PostgresSQL-Manager/issues/7).
O [issue #5](https://github.com/PedroMglo/PostgresSQL-Manager/issues/5) acompanha
a configuração e leitura das projeções nativas com a credencial Projects.
