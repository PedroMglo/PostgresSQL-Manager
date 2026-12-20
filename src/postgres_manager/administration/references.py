"""Observation of existing parents; this module issues catalog SELECTs only.

No observation adopts an object, initializes a ledger, or changes an ACL.
The caller supplies the protected instance identity and transaction/lock scope.
"""

import hashlib
from datetime import datetime, timezone

from .contracts import reference_system_identifier_sha256


def _one(db, query, *params):
    return db.execute(query, params).fetchone()


def _all(db, query, *params):
    return db.execute(query, params).fetchall()


def _blocked(message):
    # Lazy imports keep the observer usable by the existing Postgres executor.
    from .postgres import Blocked

    raise Blocked(message)


def _drift(message):
    from .postgres import Drift

    raise Drift(message)


def observe_reference(db, item, system_identifier, *, require_read_only=True, allow_expired=False):
    """Return the existing OID after exact observation, without recording effects.

    ``require_read_only=False`` is reserved for revalidation inside the caller's
    already-authorized GRANT transaction. It never enables writes in this helper.
    Pure reference operations and preflight must use the default. ``allow_expired``
    is only for identity checks when withdrawing a dependent grant, never admission.
    """
    if item.get("operation") != "reference" or item.get("kind") not in {"database", "schema"}:
        _blocked("Observação exige uma referência de base ou schema")
    try:
        deadline = datetime.fromisoformat(item["expires_at"])
        if deadline.tzinfo is None or (
            not allow_expired and deadline <= datetime.now(timezone.utc)
        ):
            _blocked("Referência expirada ou sem timezone")
    except (KeyError, ValueError, TypeError):
        _blocked("Referência sem prazo válido")
    if require_read_only and _one(db, "SELECT current_setting('transaction_read_only')") != ("on",):
        _blocked("Referência exige uma transação read-only")
    spec = item["spec"]
    expected = spec["reference"]
    actual = _one(db, "SELECT system_identifier::text FROM pg_control_system()")
    if (
        actual != (system_identifier,)
        or reference_system_identifier_sha256(system_identifier)
        != expected["system_identifier_sha256"]
    ):
        _drift("Referência resolveu outra instância física")
    if item["kind"] == "database":
        row = _one(
            db,
            """SELECT d.oid,d.datdba,r.rolname,d.datallowconn
               FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba
               WHERE d.datname=%s""",
            spec["name"],
        )
        if row != (expected["oid"], expected["owner_oid"], expected["owner"], True):
            _drift("OID, owner ou disponibilidade da base referida divergiu")
        return row[0]
    if _one(db, "SELECT current_database()") != (spec["database"],):
        _drift("Schema observado fora da base referida")
    row = _one(
        db,
        """SELECT n.oid,n.nspowner,r.rolname
           FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid=n.nspowner
           WHERE n.nspname=%s""",
        spec["schema"],
    )
    if row != (expected["oid"], expected["owner_oid"], expected["owner"]):
        _drift("OID ou owner do schema referido divergiu")
    for view in expected["views"]:
        state = _one(
            db,
            """SELECT c.oid,c.relkind,c.relowner,r.rolname,
                      pg_catalog.pg_get_viewdef(c.oid,false),
                      coalesce(c.reloptions,ARRAY[]::text[])
               FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid=c.relowner
               WHERE c.relnamespace=%s AND c.relname=%s""",
            expected["oid"],
            view["name"],
        )
        if (
            not state
            or len(state) != 6
            or state[:4] != (view["oid"], "v", view["owner_oid"], view["owner"])
        ):
            _drift("Identidade, tipo ou owner da vista referida divergiu")
        if (
            not isinstance(state[5], (list, tuple))
            or any(not isinstance(option, str) for option in state[5])
            or sorted(state[5]) != sorted(view["options"])
        ):
            _drift("Opções da vista referida divergiram")
        if hashlib.sha256(state[4].encode("utf-8")).hexdigest() != view["definition_sha256"]:
            _drift("Definição da vista referida divergiu")
        columns = _all(
            db,
            """SELECT attname,pg_catalog.format_type(atttypid,atttypmod)
               FROM pg_catalog.pg_attribute
               WHERE attrelid=%s AND attnum>0 AND NOT attisdropped ORDER BY attnum""",
            view["oid"],
        )
        if columns != [(c["name"], c["type"]) for c in view["columns"]]:
            _drift("Colunas da vista referida divergiram")
    return row[0]


def _privileges(db, role_oid, oid, kind):
    """Effective privileges, or PUBLIC privileges before a LOGIN exists."""
    queries = {
        "schema": (
            "pg_namespace",
            "nspacl",
            "nspowner",
            "n",
            "has_schema_privilege",
            ("USAGE", "CREATE"),
        ),
        "relation": (
            "pg_class",
            "relacl",
            "relowner",
            "r",
            "has_table_privilege",
            (
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
                "MAINTAIN",
            ),
        ),
        "sequence": (
            "pg_class",
            "relacl",
            "relowner",
            "S",
            "has_sequence_privilege",
            ("USAGE", "SELECT", "UPDATE"),
        ),
        "function": ("pg_proc", "proacl", "proowner", "f", "has_function_privilege", ("EXECUTE",)),
    }
    table, acl, owner, default, function, names = queries[kind]
    # Every interpolated token above is a local constant, never request content.
    if role_oid is None:
        rows = _all(
            db,
            f"SELECT a.privilege_type FROM pg_catalog.{table} o "
            f"CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(o.{acl},"
            f"pg_catalog.acldefault('{default}',o.{owner}))) a "
            "WHERE o.oid=%s AND a.grantee=0",
            oid,
        )
        return {r[0] for r in rows}
    privileges = set()
    for privilege in names:
        observed = _one(
            db, f"SELECT pg_catalog.{function}(%s::oid,%s::oid,%s)", role_oid, oid, privilege
        )
        if observed not in ((True,), (False,)):
            _blocked("Privilégios efectivos não observáveis")
        if observed == (True,):
            privileges.add(privilege)
        grantable = _one(
            db,
            f"SELECT pg_catalog.{function}(%s::oid,%s::oid,%s)",
            role_oid,
            oid,
            privilege + " WITH GRANT OPTION",
        )
        if grantable != (False,):
            _blocked("Reader pode delegar privilégios ou a delegação não é observável")
    return privileges


def check_reference_audience(
    control, connect, items, *, require_read_only=True, pending_roles=frozenset()
):
    """Refuse excess effective rights; never remove PUBLIC or inherited ACLs.

    ``connect(name)`` must return a read-only connection context manager. Only the
    native caller's approved GRANT transaction may set ``require_read_only=False``;
    all queries remain SELECTs and physical identity checks are never skipped.
    Database and relation checks include PUBLIC before a proposed LOGIN exists.
    ``pending_roles`` is executor-local state for LOGINs just created in this
    control transaction, never request input. Until visible in another database,
    only their object checks use PUBLIC; control-side checks still use the real
    new OID. The caller must repeat the complete audit after committing.
    """
    if not isinstance(pending_roles, (set, frozenset)) or any(
        not isinstance(name, str) for name in pending_roles
    ):
        _blocked("Identidades pendentes inválidas")
    if pending_roles and require_read_only:
        _blocked("Identidades pendentes exigem transação CREATE ROLE aprovada")
    refs = {
        x["spec"]["name"]: x["spec"]["reference"]
        for x in items.values()
        if x.get("operation") == "reference" and x["kind"] == "database"
    }
    if not refs:
        if pending_roles:
            _blocked("Identidades pendentes sem âmbito de referências")
        return
    identity = _one(
        control,
        "SELECT current_setting('transaction_read_only'),"
        "system_identifier::text FROM pg_control_system()",
    )
    if not identity or (require_read_only and identity[0] != "on"):
        _blocked("Auditoria de audiência exige controlo read-only")
    if any(
        reference_system_identifier_sha256(identity[1]) != ref["system_identifier_sha256"]
        for ref in refs.values()
    ):
        _drift("Controlo da audiência resolveu outra instância")
    grants = [
        x["spec"] for x in items.values() if x["kind"] == "access" and x["spec"]["database"] in refs
    ]
    reference_projects = {
        x.get("project")
        for x in items.values()
        if x.get("operation") == "reference" and x["kind"] == "database"
    }
    roles = {
        x["spec"]["name"]: x["spec"]
        for x in items.values()
        if x["kind"] == "role"
        and x["spec"].get("login") is True
        and x.get("project") in reference_projects
    }
    creations = {
        x["spec"]["name"]
        for x in items.values()
        if x["kind"] == "role"
        and x.get("operation") == "create"
        and x["spec"].get("login") is True
        and x.get("project") in reference_projects
    }
    if not pending_roles <= creations:
        _blocked("Identidade pendente fora dos pedidos CREATE LOGIN geridos")
    if not {s["grantee"] for s in grants} <= roles.keys():
        _blocked("Reader sem identidade LOGIN gerida no mesmo lote")
    # A newly created LOGIN inherits PUBLIC before its first explicit GRANT.
    # It therefore needs an audience check even when no access request is in the batch.
    for name in sorted(roles):
        limit = roles[name].get("connection_limit")
        if type(limit) is not int or not 1 <= limit <= 500:
            _blocked("Reader exige um limite finito e positivo previamente decidido")
        mine = [s for s in grants if s["grantee"] == name]
        allowed_db = {
            s["database"] for s in mine if s["target"] == "database" and s["privilege"] == "CONNECT"
        }
        role = _one(
            control,
            """SELECT oid,rolsuper,rolcreaterole,rolcreatedb,rolreplication,
                      rolbypassrls,rolcanlogin,rolconnlimit
               FROM pg_catalog.pg_roles WHERE rolname=%s""",
            name,
        )
        role_oid = role[0] if role else None
        if name in pending_roles and role is None:
            _blocked("Nova identidade não está visível na transação de controlo")
        if role and (
            any(role[1:6]) or not role[6] or role[7] != roles[name].get("connection_limit")
        ):
            _blocked("Reader possui atributos ou limite fora do contrato")
        if role and _one(
            control,
            "SELECT EXISTS(SELECT FROM pg_catalog.pg_auth_members WHERE member=%s)",
            role_oid,
        ) != (False,):
            _blocked("Reader herda outra identidade")
        dbs = _all(
            control,
            """SELECT d.oid,d.datname,
                      EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(d.datacl,
                        pg_catalog.acldefault('d',d.datdba))) a
                        WHERE a.grantee=0 AND a.privilege_type='CONNECT'),
                      EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(d.datacl,
                        pg_catalog.acldefault('d',d.datdba))) a
                        WHERE a.grantee=0 AND a.privilege_type='TEMPORARY'),
                      EXISTS(SELECT FROM pg_catalog.aclexplode(coalesce(d.datacl,
                        pg_catalog.acldefault('d',d.datdba))) a
                        WHERE a.grantee=0 AND a.privilege_type='CREATE')
               FROM pg_catalog.pg_database d WHERE d.datallowconn""",
        )
        if not allowed_db <= {row[1] for row in dbs}:
            _blocked("Base permitida ausente da observação de audiência")
        for oid, database, public_connect, public_temp, public_create in dbs:
            can_connect, temporary, create = public_connect, public_temp, public_create
            if role_oid is not None:
                state = _one(
                    control,
                    "SELECT pg_catalog.has_database_privilege(%s::oid,%s::oid,'CONNECT'),"
                    "pg_catalog.has_database_privilege(%s::oid,%s::oid,'TEMPORARY'),"
                    "pg_catalog.has_database_privilege(%s::oid,%s::oid,'CONNECT WITH GRANT OPTION'),"
                    "pg_catalog.has_database_privilege(%s::oid,%s::oid,'TEMPORARY WITH GRANT OPTION'),"
                    "pg_catalog.has_database_privilege(%s::oid,%s::oid,'CREATE'),"
                    "pg_catalog.has_database_privilege(%s::oid,%s::oid,'CREATE WITH GRANT OPTION')",
                    role_oid,
                    oid,
                    role_oid,
                    oid,
                    role_oid,
                    oid,
                    role_oid,
                    oid,
                    role_oid,
                    oid,
                    role_oid,
                    oid,
                )
                if state is None or any(x is None for x in state):
                    _blocked("Privilégios da base não observáveis")
                (
                    can_connect,
                    temporary,
                    connect_grantable,
                    temp_grantable,
                    create,
                    create_grantable,
                ) = state
                if connect_grantable or temp_grantable or create_grantable:
                    _blocked("Reader pode delegar privilégios de base")
            if (
                create
                or (can_connect and database not in allowed_db)
                or (temporary and database in allowed_db)
            ):
                _blocked("Reader herdaria CONNECT externo, CREATE ou TEMPORARY")
        for database in sorted(allowed_db):
            with connect(database) as db:
                mode = _one(db, "SELECT current_setting('transaction_read_only')")
                if mode is None or (require_read_only and mode != ("on",)):
                    _blocked("Auditoria de reader exige ligação read-only")
                identity = _one(db, "SELECT system_identifier::text FROM pg_control_system()")
                if (
                    not identity
                    or reference_system_identifier_sha256(identity[0])
                    != refs[database]["system_identifier_sha256"]
                    or _one(db, "SELECT current_database()") != (database,)
                ):
                    _drift("Auditoria de reader resolveu outra base ou instância")
                allowed_schema = {
                    s["schema"]
                    for s in mine
                    if s["database"] == database
                    and s["target"] == "schema"
                    and s["privilege"] == "USAGE"
                }
                allowed_views = {
                    (s["schema"], s["name"])
                    for s in mine
                    if s["database"] == database
                    and s["target"] == "view"
                    and s["privilege"] == "SELECT"
                }
                object_role_oid = role_oid
                if name in pending_roles:
                    visible = _one(db, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s", name)
                    if visible is None:
                        object_role_oid = None
                    elif visible != (role_oid,):
                        _drift("OID da identidade pendente divergiu entre ligações")
                _check_objects(db, object_role_oid, allowed_schema, allowed_views)


def _check_objects(db, role_oid, allowed_schema, allowed_views):
    schemas = _all(
        db,
        "SELECT oid,nspname FROM pg_catalog.pg_namespace "
        "WHERE nspname !~ '^pg_' AND nspname<>'information_schema'",
    )
    for oid, schema in schemas:
        privileges = _privileges(db, role_oid, oid, "schema")
        if privileges - ({"USAGE"} if schema in allowed_schema else set()):
            _blocked("Reader possui privilégios de schema fora da allowlist")
    objects = _all(
        db,
        "SELECT c.oid,n.nspname,c.relname,c.relkind FROM pg_catalog.pg_class c "
        "JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema' "
        "AND c.relkind IN ('r','p','v','m','f','S')",
    )
    for oid, schema, name, kind in objects:
        privileges = _privileges(db, role_oid, oid, "sequence" if kind == "S" else "relation")
        allowed = {"SELECT"} if kind == "v" and (schema, name) in allowed_views else set()
        if privileges - allowed:
            _blocked("Reader possui privilégios de relação fora da allowlist")
        if kind == "S":
            continue
        columns = _all(
            db,
            "SELECT attnum,attacl FROM pg_catalog.pg_attribute "
            "WHERE attrelid=%s AND attnum>0 AND NOT attisdropped",
            oid,
        )
        for number, _ in columns:
            if role_oid is None:
                extra = _all(
                    db,
                    "SELECT x.privilege_type FROM pg_catalog.pg_attribute a "
                    "CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x "
                    "WHERE a.attrelid=%s AND a.attnum=%s AND x.grantee=0",
                    oid,
                    number,
                )
                privileges = {r[0] for r in extra}
            else:
                privileges = set()
                for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                    observed = _one(
                        db,
                        "SELECT pg_catalog.has_column_privilege(%s::oid,%s::oid,%s::smallint,%s)",
                        role_oid,
                        oid,
                        number,
                        privilege,
                    )
                    if observed not in ((True,), (False,)):
                        _blocked("Privilégios efectivos de coluna não observáveis")
                    if observed == (True,):
                        privileges.add(privilege)
                    grantable = _one(
                        db,
                        "SELECT pg_catalog.has_column_privilege(%s::oid,%s::oid,%s::smallint,%s)",
                        role_oid,
                        oid,
                        number,
                        privilege + " WITH GRANT OPTION",
                    )
                    if grantable != (False,):
                        _blocked("Reader pode delegar privilégios de coluna")
            if privileges - allowed:
                _blocked("Reader possui privilégios de coluna fora da allowlist")
    functions = _all(
        db,
        "SELECT f.oid FROM pg_catalog.pg_proc f "
        "JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace "
        "WHERE n.nspname !~ '^pg_' "
        "AND n.nspname<>'information_schema'",
    )
    for (oid,) in functions:
        if _privileges(db, role_oid, oid, "function"):
            _blocked("Reader pode executar uma rotina externa fora da allowlist")
