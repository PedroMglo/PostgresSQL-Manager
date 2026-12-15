# PostgreSQL Manager

Usar as consultas de diagnóstico em leitura. Mudanças em instâncias reais,
incluindo arranque, restauro, alterações de acesso e configuração de serviços,
exigem autorização explícita. Os ensaios usam clusters descartáveis e dados
sintéticos.

O repositório de autoridade é privado. Inventários reais, SQL de clientes, dumps, logs,
credenciais e material TLS ficam em armazenamento privado. `local/` está
ignorado pelo Git. As integrações globais do Fedora pertencem a sysworkspace.

Manter hooks e assinatura ativos. Validar com `make test lint` e
`docker compose config --quiet`. Usar Gitleaks no diff preparado e no histórico.

Antes de entregar uma PR para análise final, confirmar no GitHub que todas as
conversas de revisão estão resolvidas. Responder a cada ponto com a revisão
que o corrige ou com a evidência conferida para o HEAD atual.
