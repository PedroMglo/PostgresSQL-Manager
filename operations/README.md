# Operações

O [runbook v1](../docs/OPERATIONS.md) descreve inventário, diagnóstico,
monitorização, backups cifrados e restauro isolado. Os automatismos usam
`postgresctl` ou o ponto de entrada legado `scripts/postgresctl.py`.
O ensaio em `tests/smoke.py` compara os dados restaurados com o dump autenticado,
num PostgreSQL descartável sem portas publicadas.

O [contrato maintenance-operation](../examples/valid/maintenance-operation.json)
abrange inventário, diagnóstico de manutenção, backup e ensaio de restauro. Um
ensaio vincula o digest do arquivo cifrado. O runner autorizado executa
`postgresctl admin execute-maintenance <request_sha256>`, verifica a instância
Docker antes e depois, reutiliza o comando existente e guarda a evidência em
`PGMANAGER_OPERATION_STATE`. A autoridade privada cria o pedido em nome da
instância. O roteiro preserva o restauro sintético isolado e o backup no
filesystem independente definido pelo anfitrião.
