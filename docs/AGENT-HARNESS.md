# Agent Harness

Os perfis de revisão em .codex/agents usam leitura e as skills em .agents/skills
apontam para verificadores reproduzíveis. Verifique a disponibilidade do perfil e
o sandbox efetivo no cliente antes de o usar. Os perfis usam evidências sintéticas
e dispensam tokens operacionais.

| Trabalho | Perfil | Evidência |
| --- | --- | --- |
| Contrato ou schema | contract-compliance | Exemplos, JSON Schema v1, grafo e CI |
| ACL, autenticação ou segredo | security-governance | Catálogo, acessos diretos e herdados, custódia |
| Git, aprovação, recibo | gitops-operations | Origem imutável, revisão, estado e assinatura |
| Backup e recovery | maintenance-recovery | Backup cifrado e fingerprint de restauro |
| Locks, DDL, índices e falha parcial | database-reliability | Smoke PostgreSQL e estado do journal |
| Issues, milestones e Projects | issue-governance | Hierarquia, bloqueios, vistas e verificação por leitura |

Use o perfil por nome mediante autorização de delegação. A CI, o runtime e a
triagem usam lógica determinística em Python, GitHub Actions e PostgreSQL.
