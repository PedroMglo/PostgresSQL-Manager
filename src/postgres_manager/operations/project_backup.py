"""Contrato de arquivo lógico de um projeto PostgreSQL, separado do backup global."""

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
from pathlib import Path

from scripts.pgmanager.contracts import digest

from ..adapters.docker import query, run
from ..infrastructure.container import inspect
from ..settings import STATE
from .backup import (
    copy_independent_archive,
    dump_database,
    file_snapshot,
    gpg_args,
    offsite_directory,
    sha256,
    source_identity,
)
from .state import atomic_json, operation_lock, private_dir

CONTRACT = "postgres-ops.project-backup.v1"
CHECKSUM = re.compile(r"[0-9a-f]{64}")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
ARCHIVE = re.compile(r"pgproject-\d{8}T\d{12}Z\.gpg")
MANIFEST = "manifest.json"
MANIFEST_LIMIT = 1024 * 1024
DUMP = re.compile(r"db-\d{3}\.dump")
DATABASE = re.compile(r"[a-z][a-z0-9_]{0,62}")


def project_scope(
    catalog,
    *,
    project,
    instance,
    database_ids,
    live,
    source,
    window_sha256,
    role_baseline_sha256,
    restore_image,
):
    """Vincula o catálogo e a leitura física obtida na janela de quiescência."""
    host = catalog.get("instances", instance)
    if source != {"system_identifier": host["system_identifier"], "major": host["major"]}:
        raise ValueError("Origem física difere da instância do catálogo")
    environment = catalog.get("projects", project)["environment"]
    if environment != host["environment"]:
        raise ValueError("Projeto e instância pertencem a ambientes diferentes")
    if (
        not all(
            isinstance(value, str) and CHECKSUM.fullmatch(value)
            for value in (window_sha256, role_baseline_sha256)
        )
        or not isinstance(restore_image, str)
        or not IMAGE.fullmatch(restore_image)
    ):
        raise ValueError("Janela, baseline de roles ou imagem sem digest aprovado")
    bindings = {
        row["id"]: row
        for row in catalog.items["databases"].values()
        if row["project"] == project and row["instance"] == instance
    }
    ids = set(database_ids)
    if not 1 <= len(ids) <= 1000 or len(database_ids) != len(ids) or ids != bindings.keys():
        raise ValueError("O pedido deve enumerar exatamente as bases do projeto na instância")
    observed = {row["name"]: row for row in live}
    if len(observed) != len(live) or observed.keys() != {
        item["name"] for item in bindings.values()
    }:
        raise ValueError("A leitura física não cobre exatamente as bases aprovadas")
    databases = []
    seen_oids = set()
    for index, name in enumerate(sorted(ids)):
        binding = bindings[name]
        role = catalog.related("roles", binding["owner"], binding)
        row = observed[binding["name"]]
        oid = row["oid"]
        if (
            binding["classification"] != "manager"
            or type(oid) is not int
            or not 1 <= oid <= 4294967295
            or oid in seen_oids
            or row["owner"] != role["name"]
            or row["allow_connections"] is not True
            or row["is_template"] is not False
        ):
            raise ValueError("OID, owner ou estado da base diverge do âmbito aprovado")
        seen_oids.add(oid)
        databases.append(
            {
                "id": name,
                "name": binding["name"],
                "oid": oid,
                "owner": role["name"],
                "file": f"db-{index:03}.dump",
            }
        )
    return {
        "project": project,
        "instance": instance,
        "environment": environment,
        "source": source,
        "catalog_sha256": digest(catalog.value),
        "window_sha256": window_sha256,
        "role_baseline_sha256": role_baseline_sha256,
        "restore_image": restore_image,
        "databases": databases,
    }


def dump_names(scope):
    names = [entry["file"] for entry in scope["databases"]]
    if (
        not names
        or len(set(names)) != len(names)
        or not all(DUMP.fullmatch(name) for name in names)
    ):
        raise ValueError("O âmbito exige uma lista única de nomes de dumps")
    return set(names)


def archive_manifest(scope, directory):
    """Descreve exclusivamente os dumps já capturados para o âmbito conferido."""
    files = {}
    for file in sorted(dump_names(scope)):
        path = directory / file
        before = file_snapshot(path)
        checksum = sha256(path)
        if not before["bytes"] or file_snapshot(path) != before:
            raise ValueError("Dump vazio ou alterado durante a verificação")
        files[file] = {"sha256": checksum, "bytes": before["bytes"]}
    return {"contract": CONTRACT, "scope": scope, "files": files}


def database_literals(names):
    if not names or not all(isinstance(name, str) and DATABASE.fullmatch(name) for name in names):
        raise ValueError("A leitura requer nomes de bases já validados pelo catálogo")
    return ", ".join(f"'{name}'" for name in names)


def live_project_databases(names):
    """Observa apenas as bases já resolvidas a partir do catálogo do projeto."""
    values = database_literals(names)
    return query(f"""
        SELECT d.datname AS name, d.oid::bigint AS oid, r.rolname AS owner,
               d.datallowconn AS allow_connections, d.datistemplate AS is_template,
               pg_database_size(d.oid) AS bytes
        FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
        WHERE d.datname IN ({values})
        ORDER BY d.datname
        """)


def verify_capture_scope(scope, check_window):
    if check_window() != scope["window_sha256"]:
        raise ValueError("A janela de captura aprovada mudou ou deixou de estar em quiescência")
    if source_identity() != scope["source"] or inspect()["image_id"] != scope["restore_image"]:
        raise ValueError("Origem física ou imagem difere do âmbito aprovado")
    expected = {
        row["name"]: {"oid": row["oid"], "owner": row["owner"]} for row in scope["databases"]
    }
    live = live_project_databases(list(expected))
    actual = {
        row["name"]: {"oid": row["oid"], "owner": row["owner"]}
        for row in live
        if row["allow_connections"] and not row["is_template"]
    }
    if actual != expected or len(live) != len(expected):
        raise ValueError("OID, owner ou disponibilidade mudou durante a captura")
    values = database_literals(expected)
    activity = query(f"""
        SELECT
            (SELECT count(*) FROM pg_stat_activity
             WHERE datname IN ({values}) AND pid <> pg_backend_pid()
                   AND backend_type <> 'autovacuum worker') AS sessions,
            (SELECT count(*) FROM pg_prepared_xacts
             WHERE database IN ({values})) AS prepared,
            (SELECT count(*) FROM pg_subscription s JOIN pg_database d ON d.oid=s.subdbid
             WHERE d.datname IN ({values}) AND s.subenabled) AS subscriptions
        """)
    if activity != [{"sessions": 0, "prepared": 0, "subscriptions": 0}]:
        raise ValueError(
            "Há sessões, transações preparadas ou replicação ativa nas bases em âmbito"
        )
    return sum(row["bytes"] for row in live)


def capture_project_archive(scope, *, check_window):
    """Captura os dumps exatos sob a guarda do coordenador de manutenção."""
    dump_names(scope)
    target = STATE / "project-backups"
    with operation_lock():
        bytes_required = verify_capture_scope(scope, check_window) * 3 + 256 * 1024**2
        private_dir(target)
        if shutil.disk_usage(target).free < bytes_required:
            raise RuntimeError("Espaço insuficiente para captura e verificação")
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        with tempfile.TemporaryDirectory(dir=target, prefix=".capture-") as work:
            area = Path(work)
            for database in scope["databases"]:
                dump_database(database["name"], area / database["file"])
                verify_capture_scope(scope, check_window)
            manifest = archive_manifest(scope, area)
            atomic_json(area / MANIFEST, manifest)
            plaintext = area / "project.tar"
            with tarfile.open(plaintext, "w") as archive:
                for name in [MANIFEST, *manifest["files"]]:
                    archive.add(area / name, arcname=name, recursive=False)
            encrypted = area / f"pgproject-{stamp}.gpg"
            gpg = gpg_args()
            run(
                gpg
                + [
                    "--cipher-algo",
                    "AES256",
                    "--output",
                    str(encrypted),
                    "--symmetric",
                    str(plaintext),
                ],
                timeout=1800,
            )
            run(gpg + ["--output", os.devnull, "--decrypt", str(encrypted)], timeout=1800)
            verify_capture_scope(scope, check_window)
            with encrypted.open("rb") as stream:
                os.fsync(stream.fileno())
            checksum = sha256(encrypted)
            final = target / encrypted.name
            os.link(encrypted, final)
            directory_fd = os.open(target, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    return {
        "status": "PASS",
        "archive": final.name,
        "sha256": checksum,
        "project": scope["project"],
        "databases": len(scope["databases"]),
        "scope_sha256": digest(scope),
        "source": scope["source"],
        "window_sha256": scope["window_sha256"],
        "role_baseline_sha256": scope["role_baseline_sha256"],
    }


def unpack_project_archive(archive, directory, *, expected_scope):
    """Verifica o tar decifrado e disponibiliza os dumps num diretório privado novo."""
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or any(directory.iterdir()):
        raise ValueError("O destino de verificação deve ser um diretório privado vazio")
    expected_names = dump_names(expected_scope)
    with tarfile.open(archive, "r:") as bundle:
        members = {}
        for member in bundle:
            if (
                not member.isfile()
                or member.name in members
                or member.name not in expected_names | {MANIFEST}
                or member.size <= 0
            ):
                raise ValueError("Entrada inesperada ou duplicada no arquivo do projeto")
            members[member.name] = member
        if members.keys() != expected_names | {MANIFEST} or members[MANIFEST].size > MANIFEST_LIMIT:
            raise ValueError("Inventário incompleto ou manifesto fora do limite")
        with bundle.extractfile(members[MANIFEST]) as payload:
            manifest = json.load(payload)
        if (
            not isinstance(manifest, dict)
            or manifest.keys() != {"contract", "scope", "files"}
            or manifest["contract"] != CONTRACT
            or manifest["scope"] != expected_scope
            or not isinstance(manifest["files"], dict)
            or manifest["files"].keys() != expected_names
        ):
            raise ValueError("Manifesto não corresponde ao âmbito de recuperação aprovado")
        for name, metadata in manifest["files"].items():
            if (
                not isinstance(metadata, dict)
                or metadata.keys() != {"sha256", "bytes"}
                or not isinstance(metadata["sha256"], str)
                or not CHECKSUM.fullmatch(metadata["sha256"])
                or type(metadata["bytes"]) is not int
                or metadata["bytes"] != members[name].size
            ):
                raise ValueError("Metadados de dump inválidos")
            with bundle.extractfile(members[name]) as payload:
                if hashlib.file_digest(payload, "sha256").hexdigest() != metadata["sha256"]:
                    raise ValueError("SHA-256 do dump difere do manifesto aprovado")
        bundle.extractall(
            directory, members=(members[name] for name in sorted(expected_names)), filter="data"
        )
    for name, metadata in manifest["files"].items():
        if sha256(directory / name) != metadata["sha256"]:
            raise ValueError("SHA-256 do dump difere do manifesto aprovado")
    return manifest


def copy_project_archive(path, *, expected_sha256, verify_only=False):
    """Copia ou verifica um arquivo aprovado sem aplicar retenção a outros backups."""
    source = Path(path)
    if (
        not ARCHIVE.fullmatch(source.name)
        or not isinstance(expected_sha256, str)
        or not CHECKSUM.fullmatch(expected_sha256)
    ):
        raise ValueError("O arquivo do projeto exige nome e SHA-256 aprovados")
    with offsite_directory(create=not verify_only) as (directory, fd):
        return copy_independent_archive(
            source, directory, fd, expected_sha256=expected_sha256, verify_only=verify_only
        )
