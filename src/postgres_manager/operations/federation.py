"""Protected lifecycle of virtual federation access."""

import hmac
import os
import re
import secrets
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from psycopg import sql
from psycopg.rows import tuple_row
from scripts.pgmanager.contracts import canonical, digest, expires, read
from scripts.pgmanager.github import report
from scripts.pgmanager.postgres import LOCK, Blocked, Postgres
from scripts.pgmanager.receipts import preflight_key

from ..adapters.postgres import confirm_instance, connection, secure_transport
from ..catalog.federation import federation_plan
from ..catalog.federation_energy import ENERGY_CURSOR_VIEW, mapping_columns, verify_energy_cursor
from ..catalog.federation_observation import compare_structure
from ..catalog.federation_probe import probe_federation
from ..catalog.federation_publication import create_publications, write_publication
from ..catalog.federation_state import effect_scope, make_source_effect, read_source_effects
from ..catalog.federation_tls import (
    client_options,
    verify_client_material,
    verify_client_session,
    verify_observed_client,
)
from ..security.requests import approved_directory
from .authority import instance_job, job_receipt, private_input
from .backup import sha256


def execute_federation(
    api, policy, revision, request_sha, verify_authority, *, action, preflight_only=False
):
    if preflight_only and action != "bootstrap-federation":
        raise Blocked("A pré-validação em leitura exige um pedido de bootstrap")
    if os.environ.get("PGMANAGER_FEDERATION_ENABLED") != "true":
        raise Blocked("O bootstrap FDW exige opt-in")
    grant, guard, catalog, instance = instance_job(
        api, policy, revision, request_sha, "federation-operation", verify_authority
    )
    if (
        policy.get("environment") != instance["environment"]
        or policy["instance"] != instance["id"]
        or grant["source"]["repository"] != policy["repository"]
    ):
        raise Blocked("O bootstrap FDW exige a autoridade administrativa da instância e opt-in")
    if not preflight_only:
        key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
        preflight_key(key)
    spec = grant["request"]["spec"]
    expected = federation_plan(catalog, instance["id"])
    if spec["action"] != action or expected["scope_sha256"] != spec["scope_sha256"]:
        raise Blocked("Ação ou plano divergem da revisão aprovada")
    material = directory = None
    if action != "withdraw-federation-source":
        material = read(private_input("PGMANAGER_FEDERATION_MATERIAL_FILE"))
        if digest(material) != spec["material_sha256"]:
            raise Blocked("Material privado diverge da revisão aprovada")
        directory = approved_directory(Path(os.environ["PGMANAGER_FEDERATION_CREDENTIAL_ROOT"]))
    if preflight_only:
        proof = preflight_federation(catalog, instance, expected, material, directory, guard)
        print(
            canonical(
                proof
                | {
                    "authority_revision": revision,
                    "request_sha256": request_sha,
                    "material_sha256": spec["material_sha256"],
                }
            ).decode()
        )
        return 0
    if action == "bootstrap-federation":
        verification = bootstrap_federation(
            catalog, instance, expected, material, directory, request_sha, guard
        )
    else:
        verification = change_federation_source(
            catalog, instance, expected, material, directory, grant, guard
        )
    grant = grant | {"system_identifier": instance["system_identifier"]}
    evidence = {"scope_sha256": expected["scope_sha256"], **verification}
    receipt = job_receipt(grant, key, revision, evidence)
    guard()
    report(api, policy, grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}, receipt)
    return 0


def source_material(expected, material, directory):
    if not isinstance(material, dict) or set(material) != {
        source["id"] for source in expected["sources"]
    }:
        raise Blocked("Material privado difere das origens aprovadas")
    credentials = {}
    for source in expected["sources"]:
        value = material[source["id"]]
        fields = {"host", "port", "ca_ref", "ca_file", "ca_sha256"}
        if "client_tls" in source:
            fields.add("client_tls")
        if (
            not isinstance(value, dict)
            or value.keys() != fields
            or value["ca_ref"] != source["ca_ref"]
            or not isinstance(value["host"], str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,253}", value["host"])
            or type(value["port"]) is not int
            or not 1 <= value["port"] <= 65535
        ):
            raise Blocked("Referência privada FDW inválida")
        ca = Path(value["ca_file"])
        if (
            not ca.is_absolute()
            or ca.resolve(strict=True) != ca
            or not ca.is_file()
            or sha256(ca) != value["ca_sha256"]
        ):
            raise Blocked("Cadeia CA FDW fora da revisão aprovada")
        if "client_tls" in source:
            verify_client_material(source, value, directory)
        descriptor = os.open(
            directory / (source["credential_ref"] + ".password"),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
        with os.fdopen(descriptor, "rb") as file:
            status = os.fstat(file.fileno())
            if (
                not stat.S_ISREG(status.st_mode)
                or status.st_uid != os.getuid()
                or status.st_mode & 0o077
            ):
                raise Blocked("Credencial FDW sem proteção privada")
            credential = file.read(4097).removesuffix(b"\n")
        if (
            not credential
            or len(credential) > 4096
            or any(char in credential for char in (b"\n", b"\r", b"\0"))
        ):
            raise Blocked("Credencial FDW inválida")
        try:
            credentials[source["id"]] = credential.decode("utf-8")
        except UnicodeError:
            raise Blocked("Credencial FDW inválida") from None
    return credentials


def verify_bound_sources(catalog, instance, expected, material, directory, *, source_id=None):
    sources = [item for item in expected["sources"] if source_id is None or item["id"] == source_id]
    credentials = source_material({"sources": sources}, material, directory)

    def check_binding(source, db):
        source_id = source["id"]
        verify_source_binding(db, source, material[source_id], credentials[source_id])

    proof = probe_federation(
        catalog, instance["id"], check_binding=check_binding, source_id=source_id
    )
    if proof["status"] != "PASS" or proof["scope_sha256"] != expected["scope_sha256"]:
        raise Blocked("A pré-validação das origens federadas não passou")
    return credentials


def verify_source_binding(db, source, endpoint, credential):
    params = db.info.get_parameters()
    if (
        not secure_transport(db)
        or not db.pgconn.ssl_in_use
        or params.get("host") != endpoint["host"]
        or params.get("port") != str(endpoint["port"])
        or params.get("sslrootcert") != endpoint["ca_file"]
        or not hmac.compare_digest(db.pgconn.password, credential.encode())
    ):
        raise ValueError("O perfil libpq diverge das referências aprovadas")
    verify_client_session(db, source, endpoint)


def observe_fdw_backend(instance, source, endpoint, credential, marker):
    with connection(source["endpoint_ref"], source["origin_database_name"]) as db:
        verify_source_binding(db, source, endpoint, credential)
        actual = confirm_instance(db, instance, source["origin_database_name"])
        if actual["role"] != source["origin_reader_name"]:
            raise Blocked("A observação FDW exige a identidade do leitor aprovado")
        rows = db.execute(
            """
            SELECT tls.ssl, tls.client_serial::text AS serial, tls.issuer_dn
            FROM pg_catalog.pg_stat_activity AS activity
            JOIN pg_catalog.pg_stat_ssl AS tls ON tls.pid = activity.pid
            WHERE current_user = session_user AND activity.usename = current_user
              AND activity.datname = current_database()
              AND activity.backend_type = 'client backend'
              AND activity.pid <> pg_catalog.pg_backend_pid()
              AND activity.application_name = %s
            LIMIT 2
        """,
            (marker,),
        ).fetchall()
        if len(rows) != 1:
            raise Blocked("Não foi possível distinguir a sessão cliente aberta pelo FDW")
        verify_observed_client(rows[0], endpoint)


@contextmanager
def federation_writer(catalog, instance, sources, interfaces, guard):
    database = next(iter(sources.values()))["database_name"]
    with connection(instance["id"], database, write=True) as db:
        if not secure_transport(db):
            raise Blocked("O destino federado exige socket explícito ou TLS verify-full")
        confirm_instance(db, instance, database, write=True)
        db.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
        guard()
        confirm_bootstrap_target(db, catalog, sources, interfaces)
        row_factory = db.row_factory
        db.row_factory = tuple_row
        try:
            Postgres.initialize(db)
        finally:
            db.row_factory = row_factory
        yield db
        guard()


def active_bootstrap_sources(expected):
    sources = {item["id"]: item for item in expected["sources"]}
    interfaces = expected["interfaces"]
    if (
        not interfaces
        or any(item["status"] != "CANDIDATE" for item in interfaces)
        or set(sources) != {item["source"] for item in interfaces}
    ):
        raise Blocked("O bootstrap exige interfaces ativas para todas as origens aprovadas")
    return sources


def preflight_federation(catalog, instance, expected, material, directory, guard):
    sources = active_bootstrap_sources(expected)
    interfaces = expected["interfaces"]
    guard()
    verify_bound_sources(catalog, instance, expected, material, directory)
    database = next(iter(sources.values()))["database_name"]
    with connection(instance["id"], database) as db:
        if not secure_transport(db):
            raise Blocked("O destino federado exige socket explícito ou TLS verify-full")
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        if confirm_instance(db, instance, database)["standby"]:
            raise Blocked("O bootstrap exige uma instância primária")
        confirm_bootstrap_target(db, catalog, sources, interfaces)
        confirm_empty_federation(db, expected, compare_structure(db, expected))
        if federation_plan(catalog, instance["id"]) != expected:
            raise Blocked("A autorização federada expirou durante a pré-validação")
        guard()
        db.rollback()
    return {
        "status": "PREFLIGHT_PASS_READ_ONLY",
        "environment": expected["environment"],
        "scope_sha256": expected["scope_sha256"],
        "sources_checked": len(sources),
        "interfaces_checked": len(interfaces),
    }


def bootstrap_federation(catalog, instance, expected, material, directory, request_sha, guard):
    sources = active_bootstrap_sources(expected)
    interfaces = expected["interfaces"]
    guard()
    credentials = verify_bound_sources(catalog, instance, expected, material, directory)
    with federation_writer(catalog, instance, sources, interfaces, guard) as db:
        drift = compare_structure(db, expected)
        effect = "federation:" + request_sha + ":"
        database_oid = db.execute(
            "SELECT oid FROM pg_database WHERE datname=current_database()"
        ).fetchone()["oid"]
        recorded = db.execute(
            "SELECT sha, oid, retired FROM manager_internal.effects WHERE sha LIKE %s",
            (effect + "%",),
        ).fetchall()
        if recorded:
            if drift or recorded != [
                {"sha": effect + object_fingerprint(db), "oid": database_oid, "retired": False}
            ]:
                raise Blocked("O bootstrap registado diverge da estrutura federada")
            for source in sources.values():
                if current_source_effect(db, source) != make_source_effect(
                    db, source, request_sha, interfaces
                ):
                    raise Blocked("O bootstrap foi sucedido por outra operação sobre a origem")
        else:
            confirm_empty_federation(db, expected, drift)
            create_structure(db, sources, interfaces, material, credentials)
            create_publications(db, interfaces, sources)
            db.execute(
                "INSERT INTO manager_internal.effects (sha, oid) VALUES (%s, %s)",
                (effect + object_fingerprint(db), database_oid),
            )
            for source in sources.values():
                record_source_effect(db, source, request_sha, interfaces)
        if compare_structure(db, expected):
            raise Blocked("A estrutura federada não passou a validação POST")
        verified = check_mappings(
            db, interfaces, sources, instance=instance, material=material, credentials=credentials
        )
        if federation_plan(catalog, instance["id"]) != expected:
            raise Blocked("A autorização federada expirou antes do commit")
    return verified


def confirm_empty_federation(db, expected, drift):
    sources = expected["sources"]
    interfaces = expected["interfaces"]
    publications = sum("publication" in item for item in interfaces)
    guards = any("publication" in item and "energy_scope" not in item for item in interfaces) + any(
        "energy_scope" in item for item in interfaces
    )
    if len(drift) != len(sources) + len(interfaces) + publications + guards or any(
        row["check"]
        not in {
            "SERVER_MISSING",
            "RELATION_MISSING",
            "PUBLICATION_MISSING",
            "LEASE_GUARD_MISSING",
            "ENERGY_SCOPE_GUARD_MISSING",
        }
        for row in drift
    ):
        raise Blocked(
            "A federação contém objetos prévios ou drift; não será adotada implicitamente"
        )
    if not db.execute(
        "SELECT 1 FROM pg_foreign_data_wrapper WHERE fdwname='postgres_fdw'"
    ).fetchone():
        raise Blocked("O Manager deve provisionar a extensão postgres_fdw antes do bootstrap")


def check_mappings(db, interfaces, sources, *, instance, material, credentials):
    certificate_sources = {
        item["source"] for item in interfaces if "client_tls" in sources[item["source"]]
    }
    verified = set()
    energy_cursors = set()
    marker = None
    if certificate_sources:
        marker = "mesh-fdw-proof-" + secrets.token_hex(16)
        db.execute("SELECT set_config('postgres_fdw.application_name', %s, true)", (marker,))
    for item in interfaces:
        source = sources[item["source"]]
        db.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(source["mapping_role_name"])))
        db.execute(
            sql.SQL("SELECT EXISTS (SELECT FROM {} LIMIT 1)").format(
                sql.Identifier(item["schema_name"], item["relation"])
            )
        )
        db.execute("RESET ROLE")
        source_id = source["id"]
        if source_id in certificate_sources and source_id not in verified:
            observe_fdw_backend(
                instance, source, material[source_id], credentials[source_id], marker
            )
            verified.add(source_id)
        if publication := item.get("publication"):
            for reader in publication["reader_names"]:
                db.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(reader)))
                relation = sql.Identifier(publication["schema_name"], publication["relation"])
                energy = item.get("energy_scope")
                if energy and item["origin_relation"] == ENERGY_CURSOR_VIEW:
                    verify_energy_cursor(db, relation, energy["stream"], energy["environment"])
                    energy_cursors.add(source_id)
                else:
                    db.execute(sql.SQL("SELECT EXISTS (SELECT FROM {} LIMIT 1)").format(relation))
                db.execute("RESET ROLE")

    evidence = {}
    if verified:
        evidence["fdw_mtls_verified_sources"] = sorted(verified)
    if energy_cursors:
        evidence["energy_cursor_verified_sources"] = sorted(energy_cursors)
    return evidence


def object_fingerprint(db):
    return digest(
        db.execute("""
        SELECT 'server' AS kind, oid FROM pg_foreign_server
        UNION ALL SELECT 'mapping', oid FROM pg_user_mapping
        UNION ALL SELECT 'table', ftrelid FROM pg_foreign_table
        ORDER BY kind, oid
    """).fetchall()
    )


def current_source_effect(db, source):
    rows = read_source_effects(db, source["id"])
    if len(rows) != 1:
        raise Blocked("A origem federada exige um único efeito ativo do Manager")
    return {key: value for key, value in rows[0].items() if key != "source"}


def record_source_effect(db, source, request_sha, interfaces, *, withdrawn=False):
    item = make_source_effect(db, source, request_sha, interfaces, withdrawn=withdrawn)
    db.execute(
        "INSERT INTO manager_internal.effects (sha, oid) VALUES (%s, %s)",
        (item["sha"], item["oid"]),
    )


def renew_publication(expected, interfaces, spec):
    interface = next((item for item in interfaces if item["id"] == spec["interface"]), None)
    if not interface or "publication" not in interface or interface["status"] != "CANDIDATE":
        raise Blocked("A renovação exige uma publicação federada e um novo prazo ativo")
    previous_expiry = spec["previous_expires_at"]
    if datetime.fromisoformat(previous_expiry) >= datetime.fromisoformat(interface["expires_at"]):
        raise Blocked("O novo prazo deve ser posterior ao prazo autorizado anterior")
    previous = expected | {
        "interfaces": [
            item | {"expires_at": previous_expiry} if item["id"] == interface["id"] else item
            for item in expected["interfaces"]
        ]
    }
    return interface, previous


def change_federation_source(catalog, instance, expected, material, directory, grant, guard):
    spec = grant["request"]["spec"]
    request_sha = grant["request_sha256"]
    source_id = spec["source"]
    source = next((item for item in expected["sources"] if item["id"] == source_id), None)
    interfaces = [item for item in expected["interfaces"] if item["source"] == source_id]
    if source is None or not interfaces:
        raise Blocked("Origem ou interfaces fora do plano FDW aprovado")
    withdraw = spec["action"] == "withdraw-federation-source"
    restore = spec["action"] == "restore-federation-source"
    renewed = None
    verified = {}
    predecessor = expected
    if spec["action"] == "renew-federation-interface":
        renewed, predecessor = renew_publication(expected, interfaces, spec)
    if not withdraw:
        checked = [renewed] if renewed else interfaces
        if any(item["status"] != "CANDIDATE" for item in checked):
            raise Blocked("A rotação ou reposição exige interfaces ativas")
        guard()
        credentials = verify_bound_sources(
            catalog, instance, expected, material, directory, source_id=source_id
        )

    with federation_writer(catalog, instance, {source_id: source}, interfaces, guard) as db:
        current = current_source_effect(db, source)
        revision, state = effect_scope(current, source_id)
        keeps_withdrawal = renewed is not None and state == "withdrawn"
        withdrawn_after = withdraw or keeps_withdrawal
        if revision == request_sha:
            if current != make_source_effect(
                db, source, request_sha, interfaces, withdrawn=withdrawn_after
            ):
                raise Blocked("O estado reexecutado da origem federada divergiu")
        else:
            previous = spec["previous_sha256"]
            withdrawn_before = restore or keeps_withdrawal
            if current != make_source_effect(
                db, source, previous, predecessor["interfaces"], withdrawn=withdrawn_before
            ) or compare_structure(
                db,
                predecessor,
                source_id=source_id,
                source_states={source_id: "withdrawn"} if withdrawn_before else None,
            ):
                raise Blocked("A origem federada diverge da revisão administrada anterior")
            owner, server = (
                sql.Identifier(source["mapping_role_name"]),
                sql.Identifier(source["server"]),
            )
            if withdraw:
                db.execute(sql.SQL("DROP USER MAPPING FOR {} SERVER {}").format(owner, server))
                db.execute(
                    sql.SQL("REVOKE USAGE ON FOREIGN SERVER {} FROM {}").format(server, owner)
                )
            elif renewed:
                write_publication(db, renewed, replace=True)
            else:
                verify_server_endpoint(db, source, material[source_id])
                if restore:
                    db.execute(
                        sql.SQL("GRANT USAGE ON FOREIGN SERVER {} TO {}").format(server, owner)
                    )
                prepare_mapping_input(db)
                write_mapping(db, source, credentials[source_id], rotate=not restore)
            db.execute(
                "UPDATE manager_internal.effects SET retired=true WHERE sha=%s", (current["sha"],)
            )
            record_source_effect(db, source, request_sha, interfaces, withdrawn=withdrawn_after)
        if compare_structure(
            db,
            expected,
            source_id=source_id,
            source_states={source_id: "withdrawn"} if withdrawn_after else None,
        ):
            raise Blocked("O estado POST da origem federada divergiu")
        if not withdraw:
            verify_server_endpoint(db, source, material[source_id])
            if not withdrawn_after:
                verified = check_mappings(
                    db,
                    checked,
                    {source_id: source},
                    instance=instance,
                    material=material,
                    credentials=credentials,
                )
            now = datetime.now(timezone.utc)
            if any(expires(item, now) for item in checked):
                raise Blocked("A autorização federada expirou antes do commit")
    return verified


def verify_server_endpoint(db, source, endpoint):
    observed = db.execute(
        """
        SELECT jsonb_object_agg(option_name, option_value) AS endpoint FROM pg_foreign_server AS s
        CROSS JOIN LATERAL pg_options_to_table(s.srvoptions)
        WHERE s.srvname=%s AND option_name IN (
            'host', 'port', 'sslrootcert', 'sslcert', 'sslcertmode', 'sslkey'
        )
    """,
        (source["server"],),
    ).fetchone()["endpoint"]
    if observed != {
        "host": endpoint["host"],
        "port": str(endpoint["port"]),
        "sslrootcert": endpoint["ca_file"],
    } | client_options(source, endpoint):
        raise Blocked("O endpoint do server FDW diverge do material aprovado")


def confirm_bootstrap_target(db, catalog, sources, interfaces):
    database = catalog.get("databases", next(iter(sources.values()))["database"])
    owner = catalog.get("roles", database["owner"])["name"]
    safe_database = db.execute(
        """
        SELECT pg_get_userbyid(d.datdba)=%s
               AND pg_encoding_to_char(d.encoding)='UTF8'
               AND NOT EXISTS (SELECT FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba)))
                               WHERE grantee=0)
               AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) AS safe
        FROM pg_database AS d WHERE d.datname=current_database()
        """,
        (owner,),
    ).fetchone()["safe"]
    if not safe_database:
        raise Blocked("A base de federação requer owner aprovado, administrador e acesso explícito")
    schemas = {
        (item["schema_name"], sources[item["source"]]["mapping_role_name"]) for item in interfaces
    }
    schemas.update(
        (item["publication"]["schema_name"], sources[item["source"]]["mapping_role_name"])
        for item in interfaces
        if "publication" in item
    )
    for schema, owner in sorted(schemas):
        observed = db.execute(
            """
            SELECT pg_get_userbyid(nspowner)=%s AND NOT EXISTS (
                SELECT FROM aclexplode(nspacl) WHERE grantee=0
            ) AS safe FROM pg_namespace WHERE nspname=%s
            """,
            (owner, schema),
        ).fetchone()
        if not observed or not observed["safe"]:
            raise Blocked("O schema FDW exige owner aprovado e acesso explícito")


def create_structure(db, sources, interfaces, material, credentials):
    db.execute("REVOKE USAGE ON FOREIGN DATA WRAPPER postgres_fdw FROM PUBLIC")
    prepare_mapping_input(db)
    for source_id, source in sources.items():
        endpoint = material[source_id]
        server = sql.Identifier(source["server"])
        options = {
            "host": endpoint["host"],
            "port": str(endpoint["port"]),
            "dbname": source["origin_database_name"],
            "sslrootcert": endpoint["ca_file"],
            "sslmode": "verify-full",
            "updatable": "false",
            "truncatable": "false",
        } | client_options(source, endpoint)
        db.execute(
            sql.SQL("CREATE SERVER {} FOREIGN DATA WRAPPER postgres_fdw OPTIONS ({})").format(
                server,
                sql.SQL(", ").join(
                    sql.SQL("{} {}").format(sql.Identifier(key), sql.Literal(value))
                    for key, value in options.items()
                ),
            )
        )
        db.execute(
            sql.SQL("GRANT USAGE ON FOREIGN SERVER {} TO {}").format(
                server, sql.Identifier(source["mapping_role_name"])
            )
        )
        write_mapping(db, source, credentials[source_id])
    for item in interfaces:
        source = sources[item["source"]]
        relation = sql.Identifier(item["schema_name"], item["relation"])
        columns = sql.SQL(", ").join(
            sql.SQL("{} {}").format(sql.Identifier(column["name"]), sql.SQL(column["type"]))
            for column in mapping_columns(item)
        )
        db.execute(
            sql.SQL("""
            CREATE FOREIGN TABLE {} ({}) SERVER {} OPTIONS (schema_name {}, table_name {})
        """).format(
                relation,
                columns,
                sql.Identifier(source["server"]),
                sql.Literal(item["origin_schema_name"]),
                sql.Literal(item["origin_relation"]),
            )
        )
        db.execute(
            sql.SQL("ALTER FOREIGN TABLE {} OWNER TO {}").format(
                relation, sql.Identifier(source["mapping_role_name"])
            )
        )


def prepare_mapping_input(db):
    db.execute("""
        CREATE TEMP TABLE fdw_mapping_input
        (local_role text, server_name text, remote_role text, credential text, rotate boolean)
        ON COMMIT DROP
    """)


def write_mapping(db, source, credential, *, rotate=False):
    with db.cursor().copy(
        "COPY pg_temp.fdw_mapping_input (local_role, server_name, remote_role, credential, rotate) FROM STDIN"
    ) as stream:
        stream.write_row(
            (
                source["mapping_role_name"],
                source["server"],
                source["origin_reader_name"],
                credential,
                rotate,
            )
        )
    db.execute(WRITE_MAPPING)


WRITE_MAPPING = """
DO $mapping$
DECLARE item pg_temp.fdw_mapping_input%ROWTYPE;
BEGIN
    SELECT * INTO STRICT item FROM pg_temp.fdw_mapping_input;
    IF item.rotate THEN
        EXECUTE format('ALTER USER MAPPING FOR %I SERVER %I OPTIONS (SET password %L)',
                       item.local_role, item.server_name, item.credential);
    ELSE
        EXECUTE format('CREATE USER MAPPING FOR %I SERVER %I OPTIONS (user %L, password %L)',
                       item.local_role, item.server_name, item.remote_role, item.credential);
    END IF;
    TRUNCATE pg_temp.fdw_mapping_input;
EXCEPTION WHEN query_canceled OR OTHERS THEN
    RAISE EXCEPTION 'Falhou a operação sobre o mapping FDW aprovado' USING ERRCODE=SQLSTATE;
END
$mapping$
"""
