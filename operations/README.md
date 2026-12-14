# Operações

O [runbook v1](../docs/OPERATIONS.md) descreve inventário, diagnóstico,
monitorização, backups cifrados e restauro isolado. Os automatismos usam
`postgresctl` ou o ponto de entrada legado `scripts/postgresctl.py`.
O ensaio em `tests/smoke.py` compara os dados restaurados com o dump autenticado,
num PostgreSQL descartável sem portas publicadas.
