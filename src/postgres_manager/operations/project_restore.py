"""Ensaio isolado de um arquivo de projeto a partir da cópia independente."""

import hashlib
import json
import os
import shutil
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path

from ..adapters.docker import docker, query, run
from ..administration.contracts import digest
from ..administration.postgres import mutate
from ..settings import STATE
from .backup import file_snapshot, gpg_args, offsite_directory, sha256
from .project_backup import ARCHIVE, CHECKSUM, DATABASE, IMAGE, unpack_project_archive
from .recovery import (
    dump_schema,
    prepare_restore_container,
    restore_database,
    restore_verified_database,
    start_restore_container,
)
from .state import operation_lock

ROLE_BASELINE = "postgres-ops.project-role-baseline.v1"


class RoleStatements:
    """Usa a mesma renderização DCL do provisionamento protegido."""

    def __init__(self):
        self.statements = []

    def execute(self, command):
        self.statements.append(command.as_string())

    def sql(self):
        return "".join(f"{statement};\n" for statement in self.statements).encode()


def load_role_baseline(path, scope):
    observed = file_snapshot(path)
    if not 0 < observed["bytes"] <= 1024 * 1024:
        raise ValueError("Baseline de roles fora do tamanho admitido")
    data = path.read_bytes()
    if (
        file_snapshot(path) != observed
        or hashlib.sha256(data).hexdigest() != scope["role_baseline_sha256"]
    ):
        raise ValueError("Baseline de roles difere do SHA-256 aprovado")
    baseline = json.loads(data)
    if (
        not isinstance(baseline, dict)
        or baseline.keys() != {"contract", "project", "instance", "roles", "memberships"}
        or baseline["contract"] != ROLE_BASELINE
        or baseline["project"] != scope["project"]
        or baseline["instance"] != scope["instance"]
        or not isinstance(baseline["roles"], list)
        or not isinstance(baseline["memberships"], list)
    ):
        raise ValueError("Baseline não pertence ao projeto e instância aprovados")
    roles = {}
    for role in baseline["roles"]:
        if (
            not isinstance(role, dict)
            or role.keys() != {"name", "login", "connection_limit"}
            or not isinstance(role["name"], str)
            or not DATABASE.fullmatch(role["name"])
            or role["name"] in roles
            or role["name"] == "postgres"
            or role["name"].startswith("pg_")
            or type(role["login"]) is not bool
            or type(role["connection_limit"]) is not int
            or not -1 <= role["connection_limit"] <= 500
        ):
            raise ValueError("Role insegura ou duplicada na baseline de recuperação")
        roles[role["name"]] = role
    if not {db["owner"] for db in scope["databases"]} <= roles.keys():
        raise ValueError("Baseline não cobre os owners das bases em âmbito")
    memberships = {}
    for membership in baseline["memberships"]:
        if (
            not isinstance(membership, dict)
            or membership.keys() != {"group", "member"}
            or not all(isinstance(name, str) and name in roles for name in membership.values())
            or membership["group"] == membership["member"]
        ):
            raise ValueError("Membership fora das roles da baseline")
        pair = membership["group"], membership["member"]
        if pair in memberships:
            raise ValueError("Membership repetida na baseline de recuperação")
        memberships[pair] = membership
    return roles, memberships


def role_baseline_sql(roles, memberships):
    script = RoleStatements()
    for name in sorted(roles):
        mutate(script, {"kind": "role", "spec": roles[name]}, False)
    for pair in sorted(memberships):
        mutate(script, {"kind": "membership", "spec": memberships[pair]}, False)
    return script.sql()


def verify_scoped_roles(target, roles, memberships):
    actual_roles = query(
        """
        SELECT rolname AS name, rolcanlogin AS login, rolconnlimit AS connection_limit,
               rolinherit AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
                   AND rolpassword IS NULL AND rolvaliduntil IS NULL AS managed
        FROM pg_authid
        WHERE rolname <> 'postgres' AND left(rolname, 3) <> 'pg_'
        ORDER BY rolname COLLATE "C"
        """,
        db="restore_admin",
        container=target,
    )
    expected_roles = [roles[name] | {"managed": True} for name in sorted(roles)]
    if actual_roles != expected_roles:
        raise ValueError("Roles restauradas diferem da baseline ou têm privilégios adicionais")
    actual_memberships = query(
        """
        SELECT g.rolname AS "group", r.rolname AS "member",
               NOT m.admin_option AND m.inherit_option AND NOT m.set_option
                   AND pg_get_userbyid(m.grantor) = 'postgres' AS managed
        FROM pg_auth_members m
        JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles r ON r.oid=m.member
        WHERE (g.rolname <> 'postgres' AND left(g.rolname, 3) <> 'pg_')
           OR (r.rolname <> 'postgres' AND left(r.rolname, 3) <> 'pg_')
        ORDER BY g.rolname COLLATE "C", r.rolname COLLATE "C"
        """,
        db="restore_admin",
        container=target,
    )
    expected_memberships = [memberships[pair] | {"managed": True} for pair in sorted(memberships)]
    if actual_memberships != expected_memberships:
        raise ValueError("Memberships restauradas diferem da baseline aprovada")


@contextmanager
def restore_target(image, role_sql):
    target = "pgops-restore-" + uuid.uuid4().hex[:12]
    start_restore_container(target, "postgres", image)
    try:
        prepare_restore_container(target, "postgres", role_sql)
        yield target
    finally:
        docker("rm", "-f", target)


def stage_independent_archive(name, expected_sha256, target):
    with offsite_directory() as (directory, fd):
        source = directory / name
        before = file_snapshot(source)
        if (
            before["device"] != os.fstat(fd).st_dev
            or before["device"] == target.parent.stat().st_dev
        ):
            raise ValueError("O arquivo não está no dispositivo independente aprovado")
        with source.open("rb") as remote, target.open("xb") as local:
            shutil.copyfileobj(remote, local)
        if file_snapshot(source) != before or sha256(target) != expected_sha256:
            raise ValueError("A cópia independente mudou ou difere do SHA-256 aprovado")


def restore_project_archive(name, *, expected_sha256, scope, role_baseline):
    """Valida e restaura apenas os dumps e as roles autorizadas, sem ligar aplicações."""
    image = scope["restore_image"]
    if (
        not isinstance(name, str)
        or not ARCHIVE.fullmatch(name)
        or not isinstance(expected_sha256, str)
        or not CHECKSUM.fullmatch(expected_sha256)
        or not isinstance(image, str)
        or not IMAGE.fullmatch(image)
    ):
        raise ValueError("O restauro exige arquivo, SHA-256 e imagem fixados")
    roles, memberships = load_role_baseline(Path(role_baseline), scope)
    role_sql = role_baseline_sql(roles, memberships)
    with (
        operation_lock(),
        tempfile.TemporaryDirectory(prefix="project-restore-", dir=STATE) as work,
    ):
        area = Path(work)
        ciphertext = area / name
        stage_independent_archive(name, expected_sha256, ciphertext)
        plaintext = area / "project.tar"
        run(gpg_args() + ["--output", str(plaintext), "--decrypt", str(ciphertext)], timeout=1800)
        dumps = area / "dumps"
        dumps.mkdir(mode=0o700)
        manifest = unpack_project_archive(plaintext, dumps, expected_scope=scope)

        def replay_schema(database, contents, restriction):
            with restore_target(image, role_sql) as reference:
                restore_database(reference, "postgres", contents, schema_only=True)
                return dump_schema(reference, "postgres", database, restriction)

        with restore_target(image, role_sql) as target:
            version = query(
                "SELECT current_setting('server_version_num')::integer / 10000 AS major",
                db="restore_admin",
                container=target,
            )
            if version != [{"major": scope["source"]["major"]}]:
                raise ValueError("Major do restauro difere da origem aprovada")
            proofs = [
                restore_verified_database(
                    target,
                    "postgres",
                    row["name"],
                    (dumps / row["file"]).read_bytes(),
                    replay_schema=replay_schema,
                )
                for row in manifest["scope"]["databases"]
            ]
            verify_scoped_roles(target, roles, memberships)
            actual = query(
                """
                SELECT datname AS name, pg_get_userbyid(datdba) AS owner
                FROM pg_database WHERE NOT datistemplate AND datname <> 'restore_admin'
                """,
                db="restore_admin",
                container=target,
            )
            if {row["name"]: row["owner"] for row in actual} != {
                row["name"]: row["owner"] for row in scope["databases"]
            }:
                raise ValueError("Bases ou owners restaurados diferem do âmbito aprovado")
    return {
        "status": "PASS",
        "archive_sha256": expected_sha256,
        "project": scope["project"],
        "source": scope["source"],
        "restore_image": image,
        "window_sha256": scope["window_sha256"],
        "scope_sha256": digest(scope),
        "role_baseline_sha256": scope["role_baseline_sha256"],
        "role_security_comparison": "PASS",
        "independent_copy_verified": True,
        "databases": proofs,
    }
