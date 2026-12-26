"""Publish receipts for already-applied sealed effects, using only PostgreSQL reads."""

import os
import re
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row, tuple_row

from postgres_manager.adapters.postgres import confirm_instance, secure_transport
from postgres_manager.catalog import Catalog
from postgres_manager.operations.authority import private_input
from postgres_manager.security.requests import approved_directory

from .contracts import ROOT, Invalid, canonical, digest, read, validate
from .git_state import authority_root, git, revision, verified_commit, verify_authority_layout
from .github import BOT, assert_ticket, main_protection, report
from .postgres import LOCK, Blocked, Postgres, command, database_info, ident, observe, one
from .receipts import payload, sign
from .references import check_reference_audience, observe_reference
from .sealed_approvals import HASH, MANAGER, OID, code_git, read_envelope
from .sealed_provisioning import qualify_sealed_provisioning

WORKFLOW = ".github/workflows/approved-operation.yml"
REPORT_JOB = "sealed-reporting"
RUN_ID = re.compile(r"[1-9][0-9]{0,19}")


def job_guard(api, policy, snapshot, manifest, incident):
    repository = policy["repository"]
    checkout = authority_root()
    run = os.environ.get("GITHUB_RUN_ID", "")
    if (
        os.environ.get("PGMANAGER_ENABLED") != "true"
        or os.environ.get("PGMANAGER_SEALED_REPORTING_ENABLED") != "true"
        or os.environ.get("PGMANAGER_SEALED_PROVISIONING_ENABLED") == "true"
        or os.environ.get("PGMANAGER_SEALED_SECURITY_ENABLED") == "true"
        or os.environ.get("GITHUB_REPOSITORY") != repository
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"
        or os.environ.get("GITHUB_JOB") != REPORT_JOB
        or not RUN_ID.fullmatch(run)
        or checkout == ROOT
        or any(
            not path.is_absolute() or path.is_relative_to(checkout) for path in (manifest, incident)
        )
    ):
        raise Blocked("Relatório selado exige job dedicado e opt-in de relatório")
    private = revision()
    code = code_git("rev-parse", "HEAD").decode().strip()
    if (
        os.environ.get("GITHUB_SHA") != private
        or not OID.fullmatch(snapshot)
        or code_git("merge-base", code, snapshot).decode().strip() != code
        or not verified_commit(api, MANAGER, code)
        or code_git("status", "--porcelain", "--untracked-files=all", "--ignored")
        or git("status", "--porcelain", "--untracked-files=all", "--ignored")
    ):
        raise Blocked("Relatório selado exige checkouts fixados e limpos")
    verify_authority_layout(policy)
    root = f"repos/{repository}"
    detail = api.get(f"{root}/actions/runs/{run}")
    if (
        detail["id"] != int(run)
        or detail["event"] != "workflow_dispatch"
        or detail["head_sha"] != private
        or detail["head_branch"] != "main"
        or detail["path"] != WORKFLOW
        or detail["run_attempt"] != 1
        or detail["status"] != "in_progress"
    ):
        raise Blocked("Run de relatório fora do workflow protegido")

    def guard():
        main_protection(api, MANAGER, snapshot)
        branch = api.get(root + "/branches/main")
        if (
            not branch["protected"]
            or branch["commit"]["sha"] != private
            or api.get(root).get("visibility") != "private"
        ):
            raise Blocked("A autoridade privada mudou durante o relatório selado")

    main_protection(api, repository, private)
    guard()
    return root, run, guard


def incident_evidence(api, root, run, incident, incident_sha, manifest_sha):
    proof = read_envelope(incident)
    if (
        digest(proof) != incident_sha
        or not isinstance(proof, dict)
        or set(proof)
        != {
            "version",
            "run",
            "job",
            "attempt",
            "authority",
            "manifest_sha256",
            "post_sha256",
            "databases",
            "oids",
        }
        or type(proof["version"]) is not int
        or proof["version"] != 1
        or not isinstance(proof["run"], str)
        or not RUN_ID.fullmatch(proof["run"])
        or proof["run"] == run
        or type(proof["job"]) is not int
        or proof["job"] <= 0
        or type(proof["attempt"]) is not int
        or proof["attempt"] != 1
        or not isinstance(proof["authority"], str)
        or not OID.fullmatch(proof["authority"])
        or proof["manifest_sha256"] != manifest_sha
        or not isinstance(proof["post_sha256"], str)
        or not HASH.fullmatch(proof["post_sha256"])
        or not isinstance(proof["databases"], dict)
        or not isinstance(proof["oids"], dict)
        or not all(type(oid) is int and oid > 0 for oid in proof["oids"].values())
    ):
        raise Invalid("Prova do incidente fora do manifesto de relatório")
    old = api.get(f"{root}/actions/runs/{proof['run']}")
    if (
        old["id"] != int(proof["run"])
        or old["event"] != "workflow_dispatch"
        or old["head_sha"] != proof["authority"]
        or old["head_branch"] != "main"
        or old["path"] != WORKFLOW
        or old["run_attempt"] != proof["attempt"]
        or old["status"] != "completed"
        or old["conclusion"] != "failure"
        or not verified_commit(api, root.removeprefix("repos/"), proof["authority"])
        or git("merge-base", proof["authority"], "HEAD").decode().strip() != proof["authority"]
    ):
        raise Blocked("Run anterior sem proveniência de incidente protegido")
    jobs = api.get(f"{root}/actions/runs/{proof['run']}/attempts/1/jobs")["jobs"]
    if not any(
        job["id"] == proof["job"]
        and job["name"] == "sealed-operation"
        and job["status"] == "completed"
        and job["conclusion"] == "failure"
        for job in jobs
    ):
        raise Blocked("Job anterior não corresponde à operação selada falhada")
    return proof


@contextmanager
def read_database(
    dsn,
    name,
    instance,
    expected_role,
    expected_database,
    *,
    ledger=True,
    control_lock=False,
    reference_views=(),
):
    with psycopg.connect(
        dsn,
        dbname=name,
        autocommit=True,
        connect_timeout=5,
        row_factory=dict_row,
        options=(
            "-c default_transaction_read_only=on -c search_path=pg_catalog"
            " -c statement_timeout=15000 -c lock_timeout=3000"
        ),
    ) as db:
        if not secure_transport(db):
            raise Blocked("Relatório exige socket Unix explícito ou TLS verify-full")
        if control_lock:
            # Acquire in an independent autocommit statement, before the observation snapshot.
            # The dedicated connection owns and releases the session lock on exit.
            lock = db.execute("SELECT pg_try_advisory_lock(%s) AS acquired", (LOCK,)).fetchone()
            if lock != {"acquired": True}:
                raise Blocked("Outra operação possui o lock PostgreSQL")
        with db.transaction():
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            # LOCK precedes the first SELECT so the view snapshot follows the relation locks.
            for schema, view in reference_views:
                command(db, "LOCK TABLE {} IN ACCESS SHARE MODE NOWAIT", ident(schema, view))
            actual = confirm_instance(db, instance, database=name)
            db.row_factory = tuple_row
            if (
                actual["standby"]
                or (expected_role is not None and actual["role"] != expected_role)
                or one(
                    db,
                    """
                    SELECT session_user=current_user AND rolsuper,
                           current_setting('transaction_read_only')='on'
                    FROM pg_roles WHERE rolname=current_user
                    """,
                )
                != (True, True)
                or one(
                    db,
                    "SELECT oid,datconnlimit FROM pg_database WHERE datname=current_database()",
                )
                != (expected_database["oid"], expected_database["connection_limit"])
            ):
                raise Blocked("Identidade, OID ou limite da base divergiu da observação aplicada")
            if ledger:
                Postgres.initialize(db, stages=name == "postgres", create=False)
            yield db


def observe_approval(control, db, item, items, sha, instance, expected_oid):
    ledger = one(db, "SELECT oid,retired FROM manager_internal.effects WHERE sha=%s", sha)
    if item["operation"] == "reference":
        oid = observe_reference(db, item, instance["system_identifier"])
        if ledger is not None:
            raise Blocked("Uma referência observada não pode ter efeito no ledger")
    else:
        if item["kind"] == "database":
            spec = item["spec"]
            row = database_info(control, spec["name"], spec["owner"])
            if (
                not row
                or row[1:] != (True, True, spec["connection_limit"], True, "UTF8")
                or one(control, "SELECT 1 FROM manager_internal.database_stages WHERE sha=%s", sha)
                is not None
            ):
                raise Blocked("Base aplicada divergiu do estado esperado")
            oid = row[0]
        else:
            oid, matches = observe(db, item, items, retired=False)
            if not matches:
                raise Blocked("Recurso aplicado divergiu do estado esperado")
        if ledger != (oid, False):
            raise Blocked("Ledger não comprova o efeito aplicado e ativo")
    if oid != expected_oid:
        raise Blocked("OID divergiu da prova do incidente")
    return oid


def observe_batch(stack, dsn, instance, role, items, proof):
    databases = {"postgres"}
    locations = {}
    views_by_database = {}
    for sha, item in items.items():
        spec = item["spec"]
        if item["kind"] == "database":
            databases.add(spec["name"])
        database = (
            spec["name"]
            if item["kind"] == "database" and item["operation"] == "reference"
            else spec.get("database", "postgres")
        )
        databases.add(database)
        if item["operation"] == "reference" and item["kind"] == "schema":
            views = views_by_database.setdefault(database, set())
            views.update((spec["schema"], view["name"]) for view in spec["reference"]["views"])
        locations[sha] = (
            "postgres" if item["kind"] == "access" and spec["target"] == "database" else database
        )
    targets = proof["databases"]
    if (
        set(proof["oids"]) != set(items)
        or set(targets) != databases
        or not all(
            isinstance(row, dict)
            and set(row) == {"oid", "connection_limit"}
            and type(row["oid"]) is int
            and row["oid"] > 0
            and type(row["connection_limit"]) is int
            and row["connection_limit"] >= -1
            for row in targets.values()
        )
    ):
        raise Invalid("A observação anterior não cobre precisamente as bases e os pedidos")
    settings = conninfo_to_dict(dsn)
    if not settings.get("host") or "," in settings["host"] or settings.get("hostaddr"):
        raise Blocked("Relatório exige um destino PostgreSQL explícito")
    control = stack.enter_context(
        read_database(
            dsn,
            "postgres",
            instance,
            role,
            targets["postgres"],
            control_lock=True,
            reference_views=sorted(views_by_database.get("postgres", ())),
        )
    )
    if one(
        control,
        "SELECT EXISTS(SELECT FROM pg_prepared_xacts WHERE database=ANY(%s))",
        sorted(databases),
    ) != (False,):
        raise Blocked("Relatório exige ausência de transações preparadas nas bases")
    connections = {"postgres": control}
    for name in sorted(databases - {"postgres"}):
        connections[name] = stack.enter_context(
            read_database(
                dsn,
                name,
                instance,
                role,
                targets[name],
                ledger=name in locations.values(),
                reference_views=sorted(views_by_database.get(name, ())),
            )
        )
    for sha, item in items.items():
        observe_approval(
            control, connections[locations[sha]], item, items, sha, instance, proof["oids"][sha]
        )
    if any(item["operation"] == "reference" for item in items.values()):
        check_reference_audience(control, lambda name: nullcontext(connections[name]), items)


def prepare_payloads(approvals, order, policy, snapshot, run, instance, now):
    deadlines = {}
    values = {}
    for sha in order:
        grant = approvals[sha]
        item = grant["request"]
        candidates = [item.get("expires_at"), *(deadlines[dep] for dep in item["depends_on"])]
        deadline = min(filter(None, candidates), key=datetime.fromisoformat, default=None)
        if deadline and datetime.fromisoformat(deadline) <= now:
            raise Blocked("Pedido ou dependência expirou durante a recuperação")
        deadlines[sha] = deadline
        state = {"pre": "PASS", "post": "PASS", "expires_at": deadline}
        value = payload(
            sha,
            grant,
            state,
            policy,
            snapshot,
            run,
            now,
            system_identifier=instance["system_identifier"],
        )
        validate(value, "receipt")
        values[sha] = value
    return values


def require_waiting(api, root, grant):
    path = f"{root}/issues/{grant['issue']}"
    issue = api.get(path)
    assert_ticket(issue, grant)
    marker = f"<!-- postgres-status:v1 {grant['request_sha256']} -->"
    if (
        issue["state"] != "open"
        or {row["name"] for row in issue["labels"] if row["name"].startswith("pg-state:")}
        != {"pg-state:AWAITING_APPROVAL"}
        or any(
            row["user"]["login"] == BOT and (row.get("body") or "").splitlines()[:1] == [marker]
            for row in api.pages(path + "/comments")
        )
    ):
        raise Blocked("Pedido já tem relatório ou deixou de aguardar recuperação")


def persist_batch(root, run, incident_sha, manifest_sha, receipts):
    directory = approved_directory(root)
    target = directory / f"{run}.json"
    value = {"incident_sha256": incident_sha, "manifest_sha256": manifest_sha, "receipts": receipts}
    with os.fdopen(
        os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb"
    ) as stream:
        stream.write(canonical(value) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def report_sealed_provisioning(
    api, policy, manifest, snapshot, manifest_sha, incident, incident_sha
):
    root, run, guard = job_guard(api, policy, snapshot, manifest, incident)
    proof = incident_evidence(api, root, run, incident, incident_sha, manifest_sha)
    approvals, withdrawals, order, role = qualify_sealed_provisioning(
        api, policy, manifest, snapshot, manifest_sha=manifest_sha
    )
    if withdrawals:
        raise Invalid("Relatório não pode processar retiradas")
    catalog = Catalog(read(private_input("PGMANAGER_CATALOG_FILE"), max_bytes=4 * 1024 * 1024))
    instance = catalog.get("instances", policy["instance"])
    items = {sha: grant["request"] for sha, grant in approvals.items()}
    for grant in approvals.values():
        require_waiting(api, root, grant)
    # Reject unrepresentable payloads before creating a PostgreSQL session.
    prepare_payloads(approvals, order, policy, snapshot, run, instance, datetime.now(timezone.utc))
    destination = approved_directory(Path(os.environ["PGMANAGER_SEALED_REPORT_STATE"]))
    if destination.is_relative_to(ROOT) or destination.is_relative_to(authority_root()):
        raise Blocked("Relatório assinado exige custódia privada fora dos checkouts")
    if os.path.lexists(destination / f"{run}.json"):
        raise Blocked("Run já possui prova preservada; não repetir o relatório")

    with ExitStack() as stack:
        observe_batch(stack, os.environ["PGMANAGER_DSN"], instance, role, items, proof)
        guard()
        values = prepare_payloads(
            approvals, order, policy, snapshot, run, instance, datetime.now(timezone.utc)
        )
        key = private_input("PGMANAGER_RECEIPT_KEY_FILE")
        receipts = {sha: sign(key, values[sha]) for sha in order}
        persist_batch(destination, run, incident_sha, manifest_sha, receipts)
        for sha in order:
            guard()
            require_waiting(api, root, approvals[sha])
            expiry = values[sha].get("expires_at")
            if expiry and datetime.fromisoformat(expiry) <= datetime.now(timezone.utc):
                raise Blocked("Pedido expirou antes da publicação do relatório")
            report(api, policy, approvals[sha], values[sha], receipts[sha], receipt_first=True)
    return {"operation": "REPORT_ONLY", "verified": len(receipts), "run": run}
