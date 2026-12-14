"""Ensaio do executor de releases usando Git e PostgreSQL descartáveis."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import psycopg
from scripts.pgmanager.contracts import Invalid, digest, read, request
from scripts.pgmanager.postgres import Blocked

from postgres_manager.adapters.postgres import connection, identity
from postgres_manager.adapters.sqitch import run, snapshot
from postgres_manager.deployments.release import deploy_release

ROOT = Path(__file__).resolve().parents[1]
AUTHORITY = "example/private-authority"
CONSUMER = "example/consumer"
ADMIN_REVISION = "1" * 40


class FixtureGitHub:
    def __init__(self, source):
        self.source = source

    def get(self, endpoint):
        return {
            f"repos/{AUTHORITY}": {"visibility": "private"},
            f"repos/{AUTHORITY}/branches/main": {
                "protected": True,
                "commit": {"sha": ADMIN_REVISION},
            },
            f"repos/{CONSUMER}/compare/{self.source}...{self.source}": {
                "merge_base_commit": {"sha": self.source}
            },
        }[endpoint]


def source_checkout(directory):
    shutil.copytree(ROOT / "tests/fixtures/sqitch", directory / "database")
    git = [
        "git",
        "-C",
        str(directory),
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
    ]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "Synthetic release"], check=True)
    return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()


def catalog_at(directory):
    catalog = read(ROOT / "templates/catalog.example.json")
    for instance in catalog["instances"]:
        with connection(f"{instance['environment']}-release") as db:
            instance["system_identifier"] = identity(db)["system_identifier"]
    for collection in ("roles", "schemas", "bindings"):
        item = next(
            item
            for item in catalog[collection]
            if item["id"] in {"dev-deploy", "dev-migrations", "dev-release"}
        )
        prd = {
            field: value.replace("dev", "prd") if isinstance(value, str) else value
            for field, value in item.items()
        }
        catalog[collection].append(prd)
    file = directory / "catalog.json"
    file.write_text(json.dumps(catalog))
    file.chmod(0o600)
    return file, digest(catalog)


def authorize(item, source):
    request(item)
    sha = digest(item)
    grant = {
        "request": item,
        "request_sha256": sha,
        "merge_commit": ADMIN_REVISION,
        "pr": 1,
        "issue": 1,
        "source": {"repository": CONSUMER, "commit": source},
    }
    api = FixtureGitHub(source)
    with patch("postgres_manager.deployments.release.report") as report:
        deploy_release(
            api, {"repository": AUTHORITY}, ADMIN_REVISION, sha, lambda *_: ({sha: grant}, {}, {})
        )
        assert report.call_count == 1
    receipt = report.call_args.args[-1]
    return Path(os.environ["PGMANAGER_RELEASE_STATE"]) / f"{sha}.{digest(receipt)}.json"


def is_deployed(environment):
    with connection(f"{environment}-release") as db:
        return db.execute("SELECT to_regclass('fixture.items') IS NOT NULL AS ready").fetchone()[
            "ready"
        ]


def main(directory):
    os.umask(0o077)
    source_root = directory / "sources"
    source = source_checkout(source_root / CONSUMER)
    catalog_file, catalog_hash = catalog_at(directory)
    key, public_key = directory / "fixture.key", directory / "fixture.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(key)], check=True)
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public_key)], check=True
    )

    receipt_dir = directory / "receipts"
    os.environ.update(
        {
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": ADMIN_REVISION,
            "GITHUB_REPOSITORY": AUTHORITY,
            "GITHUB_RUN_ID": "1",
            "PGMANAGER_ENABLED": "true",
            "PGMANAGER_CATALOG_FILE": str(catalog_file),
            "PGMANAGER_SOURCE_ROOT": str(source_root),
            "PGMANAGER_RELEASE_STATE": str(receipt_dir),
            "PGMANAGER_RECEIPT_KEY_FILE": str(key),
            "PGMANAGER_DEV_RECEIPT_PUBLIC_KEY_FILE": str(public_key),
        }
    )
    dev = read(ROOT / "examples/valid/sql-release.json")
    dev["spec"].update(revision=source, catalog_sha256=catalog_hash)
    dev_file = authorize(dev, source)
    assert is_deployed("dev") and not is_deployed("prd")
    original = read(dev_file)
    authorize(dev, source)
    assert read(dev_file) == original
    os.environ["PGMANAGER_DEV_RECEIPT_FILE"] = str(dev_file)
    prd = dev | {
        "id": "fixture_prod",
        "spec": dev["spec"]
        | {
            "instance": "test-prd",
            "environment": "prd",
            "binding": "prd-release",
            "dev_binding": "dev-release",
            "dev_receipt_sha256": digest(read(dev_file)),
        },
    }
    for wrong_spec in ({"dev_binding": "prd-release"}, {"dev_receipt_sha256": "0" * 64}):
        try:
            authorize(prd | {"spec": prd["spec"] | wrong_spec}, source)
        except (Blocked, Invalid):
            assert not is_deployed("prd")
        else:
            raise AssertionError("An incorrect promotion proof was accepted")
    with psycopg.connect(
        host=str(directory / "prd"), user="postgres", dbname="example__app", autocommit=True
    ) as admin:
        admin.execute("GRANT USAGE ON SCHEMA other TO example__deploy")
        admin.execute("GRANT UPDATE (id) ON other.items TO example__deploy")
        try:
            authorize(prd, source)
        except Blocked:
            assert not is_deployed("prd")
        else:
            raise AssertionError("A deployment role with foreign write access was accepted")
        admin.execute("REVOKE UPDATE (id) ON other.items FROM example__deploy")
        admin.execute("REVOKE USAGE ON SCHEMA other FROM example__deploy")
    authorize(prd, source)
    assert is_deployed("prd")
    broken = dev | {"id": "fixture_broken", "spec": dev["spec"] | {"tag": "@broken"}}
    try:
        authorize(broken, source)
    except RuntimeError as error:
        assert "Sqitch deploy" in str(error), error
    else:
        raise AssertionError("Broken migration unexpectedly passed")
    assert not list(receipt_dir.glob(f"{digest(broken)}.*.json"))
    with connection("dev-release") as db:
        assert db.execute("SELECT to_regclass('fixture.partial') IS NULL AS clean").fetchone()[
            "clean"
        ]

    bundle = directory / "native"
    bundle.mkdir()
    snapshot(source_root / CONSUMER, source, "database", bundle)
    with (bundle / "verify" / "objects.sql").open("a") as script:
        script.write("\\echo fixture\n")
    try:
        run(
            bundle,
            "verify",
            Path(os.environ["PGSERVICEFILE"]),
            "dev-release",
            "example__app",
            "fixture_registry",
            "@v1",
        )
    except RuntimeError:
        pass
    else:
        raise AssertionError("psql restricted mode was not applied")
    print(
        "PASS: verified DEV and PRD release, incorrect promotion rejected, retry, rollback and psql restriction"
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
