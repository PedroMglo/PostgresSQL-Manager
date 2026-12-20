"""DDL/DCL estrutural e verificação via catálogos nativos PostgreSQL 18."""

import uuid
from contextlib import ExitStack, contextmanager, nullcontext

import psycopg
from psycopg import sql

from .contracts import adoption_fingerprint, resource_key
from .references import check_reference_audience, observe_reference

INTERNAL = "manager_internal"
LOCK = 317420261101


class Drift(RuntimeError):
    """Estado observado diferente do estado gerido."""


class Blocked(RuntimeError):
    """Pré-condição operacional em falta."""


def ident(*names):
    return sql.Identifier(*names)


def fixed(value, allowed):
    if value not in allowed:
        raise Blocked("Token SQL fora do catálogo")
    return sql.SQL(value)


def command(db, template, *parts):
    db.execute(sql.SQL(template).format(*parts))


def one(db, query, *params):
    return db.execute(query, params).fetchone()


def database_info(db, name, owner=None):
    return one(
        db,
        """
        SELECT d.oid,pg_get_userbyid(d.datdba)=coalesce(%s,current_user::text),
               d.datallowconn,d.datconnlimit,
               NOT EXISTS (SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',d.datdba)))
                           WHERE grantee=0), pg_encoding_to_char(d.encoding)
        FROM pg_database d WHERE d.datname=%s
    """,
        owner,
        name,
    )


def role_info(db, name):
    return one(
        db,
        """
        SELECT oid,rolcanlogin,rolinherit,rolsuper,rolcreaterole,rolcreatedb,
               rolreplication,rolbypassrls,rolconnlimit,rolvaliduntil
        FROM pg_roles WHERE rolname=%s
    """,
        name,
    )


def schema_info(db, name, owner=None):
    return one(
        db,
        """
        SELECT n.oid,r.rolname=coalesce(%s,current_user::text),
               NOT EXISTS (SELECT FROM aclexplode(n.nspacl) WHERE grantee=0)
        FROM pg_namespace n JOIN pg_roles r ON r.oid=n.nspowner WHERE n.nspname=%s
    """,
        owner,
        name,
    )


def relation(db, s, name):
    return one(
        db,
        """
        SELECT c.oid,c.relkind,r.rolname=current_user,c.relpersistence,
               c.relrowsecurity,c.relforcerowsecurity,c.relispartition
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname=%s AND c.relname=%s
    """,
        s["schema"],
        name,
    )


def foreign_key_state(db, spec):
    child = relation(db, spec, spec["table"])
    parent = relation(db, {"schema": spec["referenced_schema"]}, spec["referenced_table"])
    if any(row is None or row[1] not in {"r", "p"} or row[3] != "p" for row in (child, parent)):
        raise Blocked("FK local exige duas tabelas permanentes na base aprovada")
    current = one(
        db,
        """
        SELECT c.oid, c.contype = 'f' AND c.confrelid = %s::oid AND c.convalidated
                   AND NOT c.condeferrable AND c.confmatchtype = 's'
                   AND c.confupdtype = 'a' AND c.confdeltype = 'a'
                   AND coalesce((to_jsonb(c)->>'conenforced')::boolean, true)
                   AND NOT coalesce((to_jsonb(c)->>'conperiod')::boolean, false)
                   AND c.conparentid = 0 AS valid,
               ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY AS k(num, ord)
                     JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.num ORDER BY k.ord),
               ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY AS k(num, ord)
                     JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.num ORDER BY k.ord)
        FROM pg_constraint c WHERE c.conrelid = %s::oid AND c.conname = %s
        """,
        parent[0],
        child[0],
        spec["name"],
    )
    if current is None:
        for table, field in ((child, "columns"), (parent, "referenced_columns")):
            present = {row[0] for row in columns(db, table[0])}
            if not set(spec[field]) <= present:
                raise Blocked("FK local aguarda as colunas da release")
        return None, False
    oid, valid, local, referenced = current
    return oid, valid and local == spec["columns"] and referenced == spec["referenced_columns"]


def columns(db, oid):
    return db.execute(
        """
        SELECT attname, format_type(atttypid,atttypmod), NOT attnotnull,
               NOT atthasdef AND attidentity='' AND attgenerated=''
        FROM pg_attribute WHERE attrelid=%s AND attnum>0 AND NOT attisdropped ORDER BY attnum
    """,
        (oid,),
    ).fetchall()


def expected_column(column):
    kind = column["type"]
    return (
        column["name"],
        "timestamp with time zone" if kind == "timestamptz" else kind,
        column["nullable"],
        True,
    )


def membership(db, s):
    return db.execute(
        """
        SELECT m.admin_option,m.inherit_option,m.set_option,
               m.grantor=(SELECT oid FROM pg_roles WHERE rolname=current_user)
        FROM pg_auth_members m
        WHERE roleid=(SELECT oid FROM pg_roles WHERE rolname=%s)
          AND member=(SELECT oid FROM pg_roles WHERE rolname=%s)
        ORDER BY m.grantor
    """,
        (s["group"], s["member"]),
    ).fetchall()


def reject_public_relation_acl(db, oid):
    public = one(
        db,
        """
        SELECT EXISTS (
            SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) acl
            WHERE c.oid=%s AND acl.grantee=0
            UNION ALL
            SELECT FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) acl
            WHERE a.attrelid=%s AND a.attnum > 0 AND NOT a.attisdropped AND acl.grantee=0
        )
        """,
        oid,
        oid,
    )[0]
    if public:
        raise Blocked("A release deve revogar o acesso de PUBLIC à relação e às colunas")


def column_access_state(db, s, retired):
    target = one(
        db,
        """
        SELECT c.oid, a.attnum, has_table_privilege(%s, c.oid, %s)
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON a.attrelid=c.oid
        WHERE c.relkind IN ('r', 'p') AND n.nspname=%s AND c.relname=%s
          AND a.attname=%s AND a.attnum > 0 AND NOT a.attisdropped
        """,
        s["grantee"],
        s["privilege"],
        s["schema"],
        s["name"],
        s["column"],
    )
    if target is None:
        raise Blocked("Coluna Access indisponível")
    oid, ordinal, broader = target
    if broader and not retired:
        raise Blocked("A role já dispõe do privilégio sobre toda a tabela")
    rows = db.execute(
        """
        SELECT x.is_grantable, x.grantor=c.relowner
        FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
        CROSS JOIN LATERAL aclexplode(a.attacl) x
        WHERE c.oid=%s AND a.attnum=%s AND pg_get_userbyid(x.grantee)=%s
          AND x.privilege_type=%s ORDER BY x.grantor
        """,
        (oid, ordinal, s["grantee"], s["privilege"]),
    ).fetchall()
    return (
        oid,
        rows,
        one(
            db,
            "SELECT has_column_privilege(%s,%s::oid,%s::smallint,%s)",
            s["grantee"],
            oid,
            ordinal,
            s["privilege"],
        )[0],
    )


def function_access_state(db, s):
    target = one(
        db,
        """
        SELECT p.oid,
               EXISTS(SELECT FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner)))
                      WHERE grantee=0 AND privilege_type='EXECUTE')
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE p.prokind='f' AND n.nspname=%s AND p.proname=%s
          AND ARRAY(SELECT unnest(p.proargtypes::oid[])) = ARRAY(
              SELECT (SELECT t.oid FROM pg_type t
                      WHERE t.typname=a.name AND t.typnamespace='pg_catalog'::regnamespace)
              FROM unnest(%s::text[]) WITH ORDINALITY AS a(name, position)
              ORDER BY a.position
          )
        """,
        s["schema"],
        s["name"],
        s["argument_types"],
    )
    if target is None:
        raise Blocked("Assinatura da função Access indisponível")
    oid, public = target
    if public:
        raise Blocked("A release deve revogar EXECUTE de PUBLIC antes do grant")
    rows = db.execute(
        """
        SELECT x.is_grantable, x.grantor=p.proowner
        FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) x
        WHERE p.oid=%s AND pg_get_userbyid(x.grantee)=%s
          AND x.privilege_type='EXECUTE' ORDER BY x.grantor
        """,
        (oid, s["grantee"]),
    ).fetchall()
    return (
        oid,
        rows,
        one(db, "SELECT has_function_privilege(%s,%s::oid,'EXECUTE')", s["grantee"], oid)[0],
    )


def access_state(db, s, retired=False):
    if s["target"] == "column":
        return column_access_state(db, s, retired)
    if s["target"] == "function":
        return function_access_state(db, s)
    grantee = s["grantee"]
    privilege = s["privilege"]
    if s["target"] == "database":
        target = one(db, "SELECT oid FROM pg_database WHERE datname=%s", s["database"])
        query = """
            SELECT a.is_grantable, a.grantor=d.datdba
            FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a WHERE d.oid=%s
        """
        check = "SELECT has_database_privilege(%s,%s::oid,%s)"
    elif s["target"] == "schema":
        target = schema_info(db, s["schema"])
        query = """
            SELECT a.is_grantable, a.grantor=n.nspowner
            FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a WHERE n.oid=%s
        """
        check = "SELECT has_schema_privilege(%s,%s::oid,%s)"
    else:
        target = relation(db, s, s["name"])
        relation_types = {"table": {"r", "p"}, "view": {"v"}, "sequence": {"S"}}
        if target and target[1] not in relation_types[s["target"]]:
            raise Blocked("Tipo do objeto Access incompatível")
        query = """
            SELECT a.is_grantable, a.grantor=c.relowner
            FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE c.oid=%s
        """
        check = (
            "SELECT has_sequence_privilege(%s,%s::oid,%s)"
            if s["target"] == "sequence"
            else "SELECT has_table_privilege(%s,%s::oid,%s)"
        )
    if target is None:
        raise Blocked("Objeto Access indisponível")
    oid = target[0]
    rows = db.execute(
        query + " AND pg_get_userbyid(a.grantee)=%s AND a.privilege_type=%s ORDER BY a.grantor",
        (oid, grantee, privilege),
    ).fetchall()
    return (oid, rows, one(db, check, grantee, oid, privilege)[0])


def defaults(db, s):
    kind = {"tables": "r", "sequences": "S"}[s["object_type"]]
    return db.execute(
        """
        SELECT a.is_grantable,pg_get_userbyid(a.grantor)=%s
        FROM pg_default_acl d JOIN pg_namespace n ON n.oid=d.defaclnamespace
        CROSS JOIN LATERAL aclexplode(d.defaclacl) a
        WHERE n.nspname=%s AND pg_get_userbyid(d.defaclrole)=%s AND d.defaclobjtype=%s
            AND pg_get_userbyid(a.grantee)=%s AND a.privilege_type=%s ORDER BY a.grantor
    """,
        (s["creator"], s["schema"], s["creator"], kind, s["grantee"], s["privilege"]),
    ).fetchall()


class Postgres:
    def __init__(
        self,
        dsn,
        expected_system_identifier,
        maintenance_db="postgres",
        *,
        expected_role=None,
        initialize_control=True,
    ):
        self.dsn = dsn
        self.maintenance_db = maintenance_db
        self._control_initialized = False
        self.control = self.connect(maintenance_db)
        try:
            actual, version, role, admin = one(
                self.control,
                """
                SELECT system_identifier::text,current_setting('server_version_num')::int,
                       current_user,
                       (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
                FROM pg_control_system()
            """,
            )
            if (
                actual != expected_system_identifier
                or not (180000 <= version < 190000)
                or not admin
                or (expected_role is not None and role != expected_role)
            ):
                raise Blocked("Identidade, major PostgreSQL ou autoridade incompatível")
            self.system_identifier = actual
            if not one(self.control, "SELECT pg_try_advisory_lock(%s)", LOCK)[0]:
                raise Blocked("Outra reconciliação possui o lock PostgreSQL")
            if initialize_control:
                self._ensure_control()
        except BaseException:
            self.control.close()
            raise

    def close(self):
        self.control.close()

    def connect(self, name, *, readonly=False):
        options = "-c search_path=pg_catalog -c statement_timeout=30000 -c lock_timeout=4000"
        if readonly:
            options += " -c default_transaction_read_only=on"
        return psycopg.connect(
            self.dsn,
            dbname=name,
            autocommit=True,
            connect_timeout=10,
            options=options,
            application_name="postgresql-manager",
        )

    @staticmethod
    def initialize(db, stages=False, *, create=True):
        with db.transaction():
            if create:
                db.execute("CREATE SCHEMA IF NOT EXISTS manager_internal")
            schema_safe = one(
                db,
                """
                SELECT pg_get_userbyid(nspowner)=current_user AND NOT EXISTS (
                    SELECT FROM aclexplode(nspacl) WHERE grantee<>nspowner
                )
                FROM pg_namespace WHERE nspname='manager_internal'
            """,
            )
            if schema_safe != (True,):
                raise Blocked("Schema do registo possui owner ou privilégios inesperados")
            if create:
                db.execute("""CREATE TABLE IF NOT EXISTS manager_internal.effects
                           (sha text PRIMARY KEY, oid oid, retired boolean NOT NULL DEFAULT false)""")
            objects = ["effects"]
            if stages:
                if create:
                    db.execute("""CREATE TABLE IF NOT EXISTS manager_internal.database_stages
                               (sha text PRIMARY KEY, name name NOT NULL UNIQUE)""")
                objects.append("database_stages")
            for name in objects:
                valid = one(
                    db,
                    """
                    SELECT c.relkind='r' AND c.relpersistence='p' AND NOT c.relispartition
                        AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
                        AND pg_get_userbyid(c.relowner)=current_user
                        AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) WHERE grantee<>c.relowner)
                        AND NOT EXISTS (SELECT FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
                        AND NOT EXISTS (SELECT FROM pg_rewrite w WHERE w.ev_class=c.oid)
                    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname='manager_internal' AND c.relname=%s
                """,
                    name,
                )
                if valid != (True,):
                    raise Blocked("Registo operacional possui definição ou ACL inesperada")

    def _ensure_control(self):
        if not getattr(self, "_control_initialized", True):
            self.initialize(self.control, stages=True)
            self._control_initialized = True

    def reference(self, item, guard):
        spec = item["spec"]
        database = spec["name"] if item["kind"] == "database" else spec["database"]
        guard()
        with self.connect(database, readonly=True) as db:
            with db.transaction():
                oid = observe_reference(db, item, self.system_identifier)
        guard()
        return False, oid

    def preflight_references(self, items, guard=lambda: None):
        references = [item for item in items.values() if item["operation"] == "reference"]
        if not references:
            return
        for item in references:
            self.reference(item, guard)
        guard()
        with self.connect(self.maintenance_db, readonly=True) as control:
            check_reference_audience(control, lambda name: self.connect(name, readonly=True), items)
        databases = {item["spec"]["name"] for item in references if item["kind"] == "database"}
        targets = {
            item["spec"]["database"]
            for item in items.values()
            if item["operation"] != "reference"
            and item["spec"].get("database") in databases
            and not (item["kind"] == "access" and item["spec"].get("target") == "database")
        }
        for name in sorted(targets):
            # The source owner must provision the native audit ledger separately.
            # A reference or its grants must never bootstrap it incidentally.
            with self.connect(name, readonly=True) as db:
                self.initialize(db, create=False)
        guard()

    def reference_parents(self, item, items):
        pending = list(item["depends_on"])
        seen = set()
        result = []
        while pending:
            sha = pending.pop()
            if sha in seen:
                continue
            seen.add(sha)
            parent = items[sha]
            if parent["operation"] == "reference":
                result.append(parent)
            pending.extend(parent["depends_on"])
        return result

    @contextmanager
    def reference_connections(self, db, item, items):
        parents = self.reference_parents(item, items)
        if not parents:
            yield {}
            return
        current_database = one(db, "SELECT current_database()")[0]
        connections = {current_database: db}
        names = {
            parent["spec"]["name"] if parent["kind"] == "database" else parent["spec"]["database"]
            for parent in parents
        }
        with ExitStack() as stack:
            for name in sorted(names):
                if name in connections:
                    continue
                target = stack.enter_context(self.connect(name, readonly=True))
                stack.enter_context(target.transaction())
                connections[name] = target
            # The caller enters its DCL transaction after this context, so
            # source locks survive until that transaction commits or aborts.
            yield connections

    def revalidate_references(self, db, item, items, connections, *, retire=False):
        parents = sorted(
            self.reference_parents(item, items),
            key=lambda parent: (
                parent["spec"].get("database", parent["spec"].get("name")),
                parent["spec"].get("schema", ""),
            ),
        )
        for parent in parents:
            name = (
                parent["spec"]["name"]
                if parent["kind"] == "database"
                else parent["spec"]["database"]
            )
            target = connections[name]
            if parent["kind"] == "schema":
                for view in sorted(
                    parent["spec"]["reference"]["views"], key=lambda view: view["name"]
                ):
                    command(
                        target,
                        "LOCK TABLE {} IN ACCESS SHARE MODE",
                        ident(parent["spec"]["schema"], view["name"]),
                    )
            observe_reference(
                target,
                parent,
                self.system_identifier,
                require_read_only=target is not db,
                allow_expired=retire,
            )

    def audit_reference_grant(self, db, item, items, connections, *, pending_roles=frozenset()):
        if not self.reference_parents(item, items):
            return
        current_database = one(db, "SELECT current_database()")[0]

        def connect(name):
            # Include our uncommitted DCL in the target database's POST check.
            if name == current_database:
                return nullcontext(db)
            if name in connections:
                return nullcontext(connections[name])
            return self.connect(name, readonly=True)

        check_reference_audience(
            db, connect, items, require_read_only=False, pending_roles=pending_roles
        )

    def apply(
        self,
        sha,
        item,
        items,
        *,
        retire=False,
        adoption=None,
        allow_adoption=False,
        guard=lambda: None,
    ):
        kind = item["kind"]
        s = item["spec"]
        if item["operation"] == "reference":
            if adoption is not None or allow_adoption:
                raise Blocked("Uma referência não pode adotar ou gerir o objeto existente")
            if retire:
                # Only the observation expires; no object or ACL is owned here.
                return False, None
            return self.reference(item, guard)
        if not retire:
            self.preflight_references(items, guard)
        if adoption is not None and self.reference_parents(item, items):
            raise Blocked("Recursos apoiados em referências não podem ser adotados")
        self._ensure_control()
        for dep in item["depends_on"]:
            value = items[dep]
            if value["operation"] == "reference":
                continue
            if value["kind"] not in ("database", "role"):
                continue
            name = value["spec"]["name"]
            observed = (database_info if value["kind"] == "database" else role_info)(
                self.control, name
            )
            expected = one(
                self.control, "SELECT oid FROM manager_internal.effects WHERE sha=%s", dep
            )
            if not observed or expected != (observed[0],):
                raise Blocked("OID de Database ou Role dependente divergiu do registo")
        if kind == "database":
            return self.database(sha, s, guard, adoption, allow_adoption)
        if "database" not in s or (kind == "access" and s["target"] == "database"):
            return self.transaction(
                self.control, sha, item, items, retire, guard, adoption, allow_adoption
            )
        with self.connect(s["database"]) as db:
            if (
                one(db, "SELECT system_identifier::text FROM pg_control_system()")[0]
                != self.system_identifier
            ):
                raise Blocked("A ligação para a base resolveu outra instância")
            referenced = any(
                parent["kind"] == "database" for parent in self.reference_parents(item, items)
            )
            self.initialize(db, create=not referenced)
            return self.transaction(db, sha, item, items, retire, guard, adoption, allow_adoption)

    def database(self, sha, s, guard, adoption, allow_adoption):
        db = self.control
        name = s["name"]
        owner = s.get("owner")
        current = database_info(db, name, owner)
        recorded = one(db, "SELECT oid FROM manager_internal.effects WHERE sha=%s", sha)
        if recorded:
            expected = (recorded[0], True, True, s["connection_limit"], True, "UTF8")
            if current != expected:
                raise Drift("POST Database divergiu do OID, owner, ACL ou configuração")
            return False, recorded[0]
        if current:
            expected_shape = (True, True, s["connection_limit"], True, "UTF8")
            if current[1:] != expected_shape:
                raise Drift("PRE Database preexistente diverge do contrato")
            with db.transaction():
                if database_info(db, name, owner) != current:
                    raise Drift("POST Database mudou durante adoção")
                return self.record_adoption(db, sha, current[0], adoption, guard, allow_adoption)
        if adoption is not None:
            raise Drift("PRE Database de adoção está ausente")
        row = one(db, "SELECT name FROM manager_internal.database_stages WHERE sha=%s", sha)
        if not row:
            stage = "manager_stage_" + uuid.uuid4().hex
            db.execute("INSERT INTO manager_internal.database_stages VALUES (%s,%s)", (sha, stage))
        else:
            stage = row[0]
        guard()
        state = database_info(db, stage)
        if not state:
            command(
                db,
                "CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8' ALLOW_CONNECTIONS false CONNECTION LIMIT {}",
                ident(stage),
                sql.Literal(s["connection_limit"]),
            )
            state = database_info(db, stage)
        if state[1:4] != (True, False, s["connection_limit"]) or state[5] != "UTF8":
            raise Drift("PRE Database staging inesperada")
        with db.transaction():
            guard()
            command(db, "REVOKE ALL ON DATABASE {} FROM PUBLIC", ident(stage))
            command(db, "ALTER DATABASE {} RENAME TO {}", ident(stage), ident(name))
            command(db, "ALTER DATABASE {} ALLOW_CONNECTIONS true", ident(name))
            if owner:
                command(db, "ALTER DATABASE {} OWNER TO {}", ident(name), ident(owner))
            observation = database_info(db, name, owner)
            if observation != (state[0], True, True, s["connection_limit"], True, "UTF8"):
                raise Drift("POST Database falhou")
            db.execute(
                "INSERT INTO manager_internal.effects (sha,oid) VALUES (%s,%s)",
                (sha, observation[0]),
            )
            db.execute("DELETE FROM manager_internal.database_stages WHERE sha=%s", (sha,))
        return True, observation[0]

    def record_adoption(self, db, sha, oid, adoption, guard, allow_adoption):
        if adoption is None or adoption != adoption_fingerprint(self.system_identifier, sha, oid):
            raise Drift("PRE recurso preexistente sem fingerprint de adoção autorizado")
        if not allow_adoption:
            raise Blocked("Adoção exige opt-in operacional explícito")
        guard()
        db.execute("INSERT INTO manager_internal.effects (sha,oid) VALUES (%s,%s)", (sha, oid))
        return True, oid

    def transaction(self, db, sha, item, items, retire, guard, adoption, allow_adoption):
        failure = None
        with self.reference_connections(db, item, items) as connections, db.transaction():
            self.revalidate_references(db, item, items, connections, retire=retire)
            if not retire:
                self.audit_reference_grant(db, item, items, connections)
            current = one(db, "SELECT oid,retired FROM manager_internal.effects WHERE sha=%s", sha)
            if not current and retire:
                # A revogação/expiração de algo nunca aplicado não toca em ACL externas.
                return False, None
            before, ok = observe(db, item, items, retired=retire, pre=retire)
            oid = current[0] if current else before
            if retire:
                if before != oid:
                    raise Drift("PRE revogação: o objeto original foi substituído")
                guard()
                mutate(db, item, retire=True)
                reference_observer = None
                if kind_is_connect(item):
                    reference_observer = connections.get(item["spec"]["database"])
                observer_pid = (
                    reference_observer.info.backend_pid
                    if reference_observer is not None and reference_observer is not db
                    else None
                )
                _, removed = observe(
                    db, item, items, retired=True, reference_observer_pid=observer_pid
                )
                db.execute("UPDATE manager_internal.effects SET retired=true WHERE sha=%s", (sha,))
                if not removed:
                    failure = "POST revogação: persiste outro caminho de acesso ou sessão"
            elif current:
                if current[1] or not ok or oid != before:
                    raise Drift("POST: identidade ou estado efetivo divergiu")
            else:
                if adoption is not None:
                    if not ok or before is None:
                        raise Drift("PRE/POST: recurso de adoção ausente ou diferente")
                    return self.record_adoption(db, sha, before, adoption, guard, allow_adoption)
                if before is not None and item["kind"] not in (
                    "access",
                    "default_privileges",
                    "membership",
                ):
                    raise Drift("PRE recurso preexistente sem decisão de adoção")
                if item["kind"] in ("access", "default_privileges", "membership"):
                    _, absent = observe(db, item, items, retired=True, pre=True)
                    if not absent:
                        raise Drift("PRE grant direto preexistente sem autoridade")
                guard()
                mutate(db, item, retire=False)
                oid, ok = observe(db, item, items, retired=False)
                if not ok:
                    raise Drift("POST após DDL/DCL falhou")
                db.execute(
                    "INSERT INTO manager_internal.effects (sha,oid) VALUES (%s,%s)", (sha, oid)
                )
            self.revalidate_references(db, item, items, connections, retire=retire)
            if not retire:
                pending_roles = (
                    {item["spec"]["name"]}
                    if item["kind"] == "role" and not current and before is None
                    else frozenset()
                )
                self.audit_reference_grant(
                    db, item, items, connections, pending_roles=pending_roles
                )
        if failure:
            raise Drift(failure)
        return (not current or (retire and not current[1])), oid


def kind_is_connect(item):
    return (
        item["kind"] == "access"
        and item["spec"]["target"] == "database"
        and item["spec"]["privilege"] == "CONNECT"
    )


def observe(db, item, items, retired, pre=False, *, reference_observer_pid=None):
    s = item["spec"]
    kind = item["kind"]
    if kind == "role":
        row = role_info(db, s["name"])
        if not row:
            return None, False
        memberships = db.execute(
            """
            SELECT pg_get_userbyid(roleid), admin_option, inherit_option, set_option
            FROM pg_auth_members WHERE member=%s
        """,
            (row[0],),
        ).fetchall()
        authorized = {
            other["spec"]["group"]
            for other in items.values()
            if other["kind"] == "membership" and other["spec"]["member"] == s["name"]
        }
        flags = row[1:] == (
            s["login"],
            True,
            False,
            False,
            False,
            False,
            False,
            s.get("connection_limit", -1),
            None,
        )
        edges = all(
            group in authorized and (admin, inherit, set_) == (False, True, False)
            for group, admin, inherit, set_ in memberships
        )
        return row[0], flags and edges
    if kind == "schema":
        row = schema_info(db, s["schema"], s.get("owner"))
        return (row[0], row[1:] == (True, True)) if row else (None, False)
    if kind == "membership":
        row = membership(db, s)
        if retired:
            effective = one(db, "SELECT pg_has_role(%s,%s,'MEMBER')", s["member"], s["group"])[0]
            return None, not row and (pre or not effective)
        effective = one(db, "SELECT pg_has_role(%s,%s,'USAGE')", s["member"], s["group"])[0]
        return None, row == [(False, True, False, True)] and effective
    if kind == "access":
        oid, rows, effective = access_state(db, s, retired)
        if retired:
            sessions = (
                s["privilege"] == "CONNECT"
                and one(
                    db,
                    """
                SELECT EXISTS(SELECT FROM pg_stat_activity
                              WHERE datname=%s AND usename=%s AND backend_type='client backend')
            """,
                    s["database"],
                    s["grantee"],
                )[0]
            )
            if s["privilege"] == "CONNECT" and not pre:
                effective = (
                    effective
                    or one(
                        db,
                        """
                    SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=%s
                        AND backend_type='client backend'
                        AND usesysid IS NOT NULL
                        AND pid IS DISTINCT FROM %s::integer
                        AND pg_has_role(usesysid,%s,'USAGE'))
                """,
                        s["database"],
                        reference_observer_pid,
                        s["grantee"],
                    )[0]
                )
            return oid, not rows and (pre or not (effective or sessions))
        if s["target"] in {"table", "view", "sequence", "column"}:
            reject_public_relation_acl(db, oid)
        return oid, rows == [(False, True)] and effective
    if kind == "default_privileges":
        rows = defaults(db, s)
        return None, not rows if retired else rows == [(False, True)]
    if kind == "extension":
        row = one(
            db,
            """
            SELECT e.oid,e.extversion,n.nspname,r.rolname=current_user
            FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace
            JOIN pg_roles r ON r.oid=e.extowner WHERE e.extname=%s
        """,
            s["name"],
        )
        return (row[0], row[1:] == (s["version"], s["schema"], True)) if row else (None, False)
    if kind == "foreign_key":
        return foreign_key_state(db, s)
    if kind == "migration":
        row = relation(db, s, s["table"])
        if row is None or row[1:] != ("r", True, "p", False, False, False):
            raise Blocked("Tabela de migração ausente ou fora da autoridade")
        existing = next((col for col in columns(db, row[0]) if col[0] == s["column"]["name"]), None)
        return (row[0], existing == expected_column(s["column"])) if existing else (None, False)
    row = relation(db, s, s["name"])
    if row is None:
        return None, False
    if kind == "index":
        shape = one(
            db,
            """
            SELECT t.relname, i.indisunique, i.indisvalid AND i.indisready AND i.indislive,
                   a.amname, i.indpred IS NULL AND i.indexprs IS NULL, i.indnatts=i.indnkeyatts,
                   ARRAY(SELECT attname FROM unnest(i.indkey) WITH ORDINALITY AS k(num,ord)
                         JOIN pg_attribute ON attrelid=t.oid AND attnum=k.num ORDER BY k.ord),
                   i.indisprimary OR i.indisexclusion OR i.indnullsnotdistinct,
                   (SELECT bool_and(opt=0) FROM unnest(i.indoption) opt)
            FROM pg_index i JOIN pg_class x ON x.oid=i.indexrelid
                JOIN pg_am a ON a.oid=x.relam JOIN pg_class t ON t.oid=i.indrelid
            WHERE i.indexrelid=%s
        """,
            row[0],
        )
        return row[0], row[1:] == ("i", True, "p", False, False, False) and shape == (
            s["table"],
            s["unique"],
            True,
            "btree",
            True,
            True,
            s["columns"],
            False,
            True,
        )
    added = {}
    for sha, other in items.items():
        spec = other["spec"]
        if other["kind"] != "migration" or resource_key(other)[1:4] != (
            s["database"],
            s["schema"],
            s["name"],
        ):
            continue
        if one(db, "SELECT oid FROM manager_internal.effects WHERE sha=%s", sha) == (row[0],):
            added[spec["column"]["name"]] = expected_column(spec["column"])
    observed = columns(db, row[0])
    base = [expected_column(col) for col in s["columns"]]
    return row[0], (
        row[1:] == ("r", True, "p", False, False, False)
        and observed[: len(base)] == base
        and {col[0]: col for col in observed[len(base) :]} == added
    )


def column_sql(column):
    kind = fixed(
        column["type"],
        (
            "smallint",
            "integer",
            "bigint",
            "text",
            "boolean",
            "numeric",
            "date",
            "timestamptz",
            "uuid",
            "jsonb",
        ),
    )
    nullability = sql.SQL("") if column["nullable"] else sql.SQL(" NOT NULL")
    return sql.SQL("{} {}{}").format(ident(column["name"]), kind, nullability)


def mutate(db, item, retire):
    kind = item["kind"]
    s = item["spec"]
    match kind:
        case "role":
            command(
                db,
                "CREATE ROLE {} {} INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT {}",
                ident(s["name"]),
                sql.SQL("LOGIN" if s["login"] else "NOLOGIN"),
                sql.Literal(s.get("connection_limit", -1)),
            )
        case "schema":
            if "owner" in s:
                command(
                    db, "CREATE SCHEMA {} AUTHORIZATION {}", ident(s["schema"]), ident(s["owner"])
                )
            else:
                command(db, "CREATE SCHEMA {}", ident(s["schema"]))
        case "membership":
            template = (
                "REVOKE {} FROM {} RESTRICT"
                if retire
                else "GRANT {} TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE"
            )
            command(db, template, ident(s["group"]), ident(s["member"]))
        case "access" | "default_privileges":
            privilege = fixed(
                s["privilege"],
                (
                    "CONNECT",
                    "TEMPORARY",
                    "USAGE",
                    "CREATE",
                    "SELECT",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                    "REFERENCES",
                    "EXECUTE",
                ),
            )
            tail = sql.SQL("FROM {} RESTRICT" if retire else "TO {}").format(ident(s["grantee"]))
            action = sql.SQL("REVOKE" if retire else "GRANT")
            if kind == "access":
                syntax = "table" if s["target"] in {"view", "column"} else s["target"]
                target = fixed(syntax, ("database", "schema", "table", "sequence", "function"))
                if syntax in {"database", "schema"}:
                    obj = ident(s[syntax])
                else:
                    obj = ident(s["schema"], s["name"])
                if syntax == "function":
                    arguments = sql.SQL(", ").join(
                        ident("pg_catalog", arg) for arg in s["argument_types"]
                    )
                    obj = sql.SQL("{}({})").format(obj, arguments)
                if s["target"] == "column":
                    privilege = sql.SQL("{} ({})").format(privilege, ident(s["column"]))
                command(db, "{} {} ON {} {} {}", action, privilege, target, obj, tail)
            else:
                command(
                    db,
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {} IN SCHEMA {} {} {} ON {} {}",
                    ident(s["creator"]),
                    ident(s["schema"]),
                    action,
                    privilege,
                    fixed(s["object_type"], ("tables", "sequences")),
                    tail,
                )
        case "foreign_key":
            command(
                db,
                "ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY ({}) REFERENCES {} ({})",
                ident(s["schema"], s["table"]),
                ident(s["name"]),
                sql.SQL(", ").join(map(ident, s["columns"])),
                ident(s["referenced_schema"], s["referenced_table"]),
                sql.SQL(", ").join(map(ident, s["referenced_columns"])),
            )
        case "table":
            command(
                db,
                "CREATE TABLE {} ({})",
                ident(s["schema"], s["name"]),
                sql.SQL(", ").join(map(column_sql, s["columns"])),
            )
        case "index":
            command(
                db,
                "CREATE {} INDEX {} ON {} USING btree ({})",
                sql.SQL("UNIQUE" if s["unique"] else ""),
                ident(s["name"]),
                ident(s["schema"], s["table"]),
                sql.SQL(", ").join(map(ident, s["columns"])),
            )
        case "extension":
            command(
                db,
                "CREATE EXTENSION {} WITH SCHEMA {} VERSION {}",
                ident(s["name"]),
                ident(s["schema"]),
                sql.Literal(s["version"]),
            )
        case "migration":
            command(
                db,
                "ALTER TABLE {} ADD COLUMN {}",
                ident(s["schema"], s["table"]),
                column_sql(s["column"]),
            )
