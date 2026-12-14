# PKI PostgreSQL

`postgresctl control certificate-status <certificado> <CA>` apresenta serial,
fingerprint, validade e validação da cadeia cliente através do OpenSSL. Guarde
a saída junto do inventário privado. A rotação emite um novo serial com a CA
existente e permite verificar a nova ligação antes da revogação. A revogação
exige a fingerprint do certificado e gera uma CRL verificável. Emissão e
revogação são separadas da instalação do certificado e da publicação de CRL no
servidor.

O adapter de lifecycle foi ensaiado com CA descartável. O diretório privado da
CA contém o certificado, chave, índice, serial, crlnumber e arquivo de emissão
OpenSSL. Antes de usar o adapter com a CA existente, compare em shadow o
índice, a cadeia, o perfil cliente e a correspondência CN–role, faça cópia
privada e confirme a identidade da CA e a custódia da chave. A prova de HBA
requer `pg_hba_file_rules`, ordem efetiva, TLS do cliente e receção da CRL
pelo servidor. A janela de rotação e o reload fazem parte da autorização
operacional local.

Para uma sessão de cliente dedicada, o PostgreSQL pode aplicar um binding
`hostssl <database> <role> <cidr> cert`, com CN igual à role e
`sslmode=verify-full` no cliente. A revisão inclui regras anteriores que
possam corresponder à mesma ligação. As regras e certificados atuais são
inventariados antes de planear qualquer mudança.

O [pedido security-operation](../examples/valid/security-operation.json) fixa
a instância, o catálogo, o binding, a fingerprint da CA e os digests do
material autorizado. O runner privado aceita
`postgresctl admin stage-security <request_sha256>` e guarda o recibo de
preparação. Configure `PGMANAGER_CLIENT_CA_ROOT/<instância>` e
`PGMANAGER_PKI_STATE`; coloque o CSR como `<sha256>.csr` e o certificado
anterior como `<fingerprint>.pem`. O certificado emitido permanece no arquivo
da CA. O recibo de preparação identifica o material preparado no host, e a
distribuição e o reload seguem a janela operacional aprovada.
