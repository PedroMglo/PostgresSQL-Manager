# Configurações independentes DEV e PRD

Os exemplos `mesh-dev.env.example` e `mesh-prd.env.example` separam projetos
Compose, containers, porta local, dados, credencial de arranque, redes de
consumidores e diretórios de estado do Manager. Os valores publicados são
sintéticos. A configuração existente conserva a porta `5432` quando
`POSTGRES_HOST_PORT` não está definido.

Preparar ficheiros privados com nomes, portas e raízes revistos pelo
operador. Executar a validação do Compose com cada `--env-file`, evitando
variáveis do ambiente de shell que sobreponham o ficheiro. O Compose mantém
a verificação do marker do cluster PG18 e recusa um volume vazio. Os perfis
definem `PGMANAGER_EXPECTED_ENVIRONMENT` e recusam o arranque com um marker
do outro ambiente.
Para Mesh DEV com acesso por rede interna, acrescentar
`mesh-dev-no-host-port.compose.yml` como último ficheiro Compose. Validar o
render antes da intervenção. Este overlay remove apenas as publicações da
porta PostgreSQL no anfitrião. A manutenção recria exclusivamente o serviço
`postgres`, com a imagem, os volumes e as redes que já constam do deployment.
Conservar a configuração anterior para rollback e verificar a identidade,
o socket administrativo, a folha TLS e a conectividade na rede autorizada.
A reposição do mapeamento anterior usa a mesma recriação controlada.

O projeto atribui armazenamento, certificados, configuração e recuperação
por instância. Projetos Compose distintos precisam também de roots, redes,
endpoints e credenciais distintos. O catálogo autoritativo fixa os
`system_identifier` observados do servidor real antes de qualquer pedido
de provisionamento.

O [catálogo sintético](../../../templates/mesh.catalog.example.json) descreve
sete bases de domínio e uma base de federação em cada ambiente. Os nomes são
substituídos nos campos de binding do catálogo privado após aprovação.
Os exemplos não criam servidores FDW, mappings, schemas de produtos ou
acessos. Iniciar e provisionar os destinos segue os procedimentos nativos do
Manager, com backup, configuração TLS, autenticação e controlo de acessos por
instância. A escolha de dimensões e de RPO/RTO permanece em revisão.
