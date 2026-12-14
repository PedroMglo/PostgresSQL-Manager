# Governação dos recursos

Os Projects Engineering e Operations acompanham trabalho de engenharia e
pedidos operacionais segundo a política v1. A aprovação é atribuída à revisão
do pedido numa PR administrativa protegida. Os checks PRE/POST comprovam os
efeitos antes da emissão de um recibo.

A catalogação associa cada objeto ao respetivo proprietário operacional.
Databases, roles, schemas e privilégios são administrados pelo Manager. O
responsável declarado pelo conteúdo de um schema pode ser Sqitch, dbt, dlt,
uma aplicação externa ou o próprio Manager. A role de deployment de um
consumidor fica confinada ao respetivo schema e registry.

A autorização PostgreSQL comprovada é um pré-requisito para o Airflow usar
uma Connection. O Airflow ainda verifica o provider no worker, coordena as
janelas de manutenção e preserva a capacidade de recuperação do runtime.
A transferência de autoridade usa comparação em shadow, um executor e
autorização explícita.
