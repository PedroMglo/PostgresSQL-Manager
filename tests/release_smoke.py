"""Ensaio do executor de releases usando Git e PostgreSQL descartáveis."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import psycopg
from scripts.pgmanager.contracts import Invalid, digest, plan, read, request
from scripts.pgmanager.github import PUBLIC_MANAGER
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.receipts import sign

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
        self.consumer_reader = SimpleNamespace(get=self.read_consumer)

    def get(self, endpoint):
        return {
            f"repos/{AUTHORITY}": {"visibility": "private"},
            f"repos/{AUTHORITY}/branches/main": {
                "protected": True,
                "commit": {"sha": ADMIN_REVISION},
            },
        }[endpoint]

    def read_consumer(self, endpoint):
        return {
            f"repos/{CONSUMER}": {"visibility": "private"},
            f"repos/{CONSUMER}/compare/{self.source}...{self.source}": {
                "merge_base_commit": {"sha": self.source}
            },
        }[endpoint]


def source_checkout(directory):
    shutil.copytree(ROOT / "tests/fixtures/sqitch", directory / "database")
    expanded = directory / "domain"
    for stage in ("deploy", "revert", "verify"):
        (expanded / stage).mkdir(parents=True, exist_ok=True)
    (expanded / "sqitch.plan").write_text(
        "%syntax-version=1.0.0\n%project=synthetic_domain\n\n"
        "domain 2026-01-01T10:00:00Z Fixture <fixture@example.invalid>\n"
        "@v1 2026-01-01T10:01:00Z Fixture <fixture@example.invalid>\n"
    )
    (expanded / "deploy/domain.sql").write_text(
        "BEGIN; CREATE TABLE fixture_refs.references_v1 (id bigint PRIMARY KEY); "
        "CREATE TABLE fixture.domain_rows (id bigint REFERENCES fixture_refs.references_v1 (id)); "
        "CREATE VIEW fixture_publication.domain_v1 AS SELECT id FROM fixture.domain_rows; COMMIT;\n"
    )
    (expanded / "verify/domain.sql").write_text(
        "BEGIN; SELECT id FROM fixture_refs.references_v1 WHERE false; "
        "SELECT id FROM fixture_publication.domain_v1 WHERE false; ROLLBACK;\n"
    )
    (expanded / "revert/domain.sql").write_text(
        "BEGIN; DROP VIEW fixture_publication.domain_v1; DROP TABLE fixture.domain_rows; "
        "DROP TABLE fixture_refs.references_v1; COMMIT;\n"
    )
    git = [
        "git",
        "-C",
        str(directory),
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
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


def check_additional_schemas(directory, catalog_file, key, source, dev, prd):
    # The catalog and the physical owners are separate preconditions.
    raw_catalog = read(catalog_file)
    for binding in raw_catalog["bindings"]:
        env = binding["id"].split("-", 1)[0]
        primary = next(
            schema for schema in raw_catalog["schemas"] if schema["id"] == binding["schema"]
        )
        for suffix, name in (
            ("refs", "fixture_refs"),
            ("publication", "fixture_publication"),
            ("registry", "fixture_registry"),
        ):
            raw_catalog["schemas"].append(primary | {"id": f"{env}-{suffix}", "name": name})
        binding.update(
            registry=f"{env}-registry", additional_schemas=[f"{env}-refs", f"{env}-publication"]
        )
        with psycopg.connect(
            host=str(directory / env), user="postgres", dbname="example__app", autocommit=True
        ) as admin:
            admin.execute("CREATE SCHEMA fixture_refs AUTHORIZATION example__deploy")
            admin.execute("CREATE SCHEMA fixture_publication AUTHORIZATION example__deploy")
    catalog_file.write_text(json.dumps(raw_catalog))
    spec = {
        "catalog_sha256": digest(raw_catalog),
        "additional_schemas": ["fixture_refs", "fixture_publication"],
    }
    extended = dev | {"id": "fixture_domain", "spec": dev["spec"] | spec | {"plan_dir": "domain"}}
    assert len(plan({digest(dev): dev, digest(extended): extended})) == 2, (
        "Same tag in independent Sqitch plans"
    )
    receipt_dir = Path(os.environ["PGMANAGER_RELEASE_STATE"])

    for wrong_spec in (
        {"additional_schemas": ["fixture_refs"]},
        {"additional_schemas": ["fixture_refs", "other"]},
        {"registry": "other"},
    ):
        invalid = extended | {"spec": extended["spec"] | wrong_spec}
        try:
            authorize(invalid, source)
        except Blocked:
            assert not list(receipt_dir.glob(f"{digest(invalid)}.*.json"))
        else:
            raise AssertionError(
                "Deployment accepted a different schema or registry from the catalog"
            )

    receipt_file = authorize(extended, source)
    assert read(receipt_file)["payload"]["resource"]["additional_schemas"] == sorted(
        spec["additional_schemas"]
    )
    with connection("dev-release") as db:
        assert db.execute(
            "SELECT to_regclass('fixture_publication.domain_v1') IS NOT NULL AS ready"
        ).fetchone()["ready"]
    promoted = prd | {
        "id": "fixture_domain_prod",
        "spec": prd["spec"] | spec | {"plan_dir": "domain"},
    }
    # A signed receipt with the correct source, plan and tag still has to record the full write scope.
    narrowed = read(receipt_file)["payload"]
    narrowed["resource"].pop("additional_schemas")
    old_scope_receipt = sign(key, narrowed)
    wrong_receipt = directory / "narrowed-receipt.json"
    wrong_receipt.write_text(json.dumps(old_scope_receipt))
    os.environ["PGMANAGER_DEV_RECEIPT_FILE"] = str(wrong_receipt)
    try:
        authorize(
            promoted
            | {"spec": promoted["spec"] | {"dev_receipt_sha256": digest(old_scope_receipt)}},
            source,
        )
    except Blocked:
        pass
    else:
        raise AssertionError("Production accepted a receipt with a narrower scope")

    os.environ["PGMANAGER_DEV_RECEIPT_FILE"] = str(receipt_file)
    promoted["spec"]["dev_receipt_sha256"] = digest(read(receipt_file))
    with psycopg.connect(
        host=str(directory / "prd"), user="postgres", dbname="example__app", autocommit=True
    ) as admin:
        admin.execute("ALTER SCHEMA fixture_publication OWNER TO postgres")
        try:
            authorize(promoted, source)
        except Blocked:
            pass
        else:
            raise AssertionError("Production accepted a schema with an unexpected physical owner")
        admin.execute("ALTER SCHEMA fixture_publication OWNER TO example__deploy")
        admin.execute("GRANT USAGE ON SCHEMA other TO example__deploy")
        admin.execute("GRANT REFERENCES (id) ON other.items TO example__deploy")
        try:
            authorize(promoted, source)
        except Blocked:
            pass
        else:
            raise AssertionError("Production accepted an out-of-scope foreign key grant")
        admin.execute("REVOKE REFERENCES (id) ON other.items FROM example__deploy")
        admin.execute("REVOKE USAGE ON SCHEMA other FROM example__deploy")
    with connection("prd-release") as db:
        assert not db.execute(
            "SELECT to_regclass('fixture_publication.domain_v1') IS NOT NULL AS ready"
        ).fetchone()["ready"]
    authorize(promoted, source)
    with connection("prd-release") as db:
        assert db.execute(
            "SELECT to_regclass('fixture_publication.domain_v1') IS NOT NULL AS ready"
        ).fetchone()["ready"]
    print(
        "SQITCH-SCOPE-01 PASS scoped DEV and PRD release, exact receipt and out-of-scope ACL rejection"
    )


def check_managed_audit(catalog_file, key, directory, source, dev, prd):
    value = read(catalog_file)
    for env in ("dev", "prd"):
        binding = next(item for item in value["bindings"] if item["id"] == f"{env}-release")
        role = next(item for item in value["roles"] if item["id"] == binding["role"])
        schema = next(item for item in value["schemas"] if item["id"] == binding["schema"])
        audit_role = f"{env}-audit-deploy"
        value["roles"].append(role | {"id": audit_role, "name": "example__audit"})
        for suffix, name in (("audit", "audit"), ("audit-registry", "audit_registry")):
            value["schemas"].append(
                schema | {"id": f"{env}-{suffix}", "name": name, "owner": audit_role}
            )
        baseline = {
            field: binding[field] for field in ("project", "instance", "database", "manager")
        }
        value["bindings"].append(
            baseline
            | {
                "id": f"{env}-audit",
                "schema": f"{env}-audit",
                "role": audit_role,
                "registry": f"{env}-audit-registry",
                "managed_plan": "domain-audit",
            }
        )
    catalog_file.write_text(json.dumps(value))
    revision = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
    spec = {
        "catalog_sha256": digest(value),
        "plan_dir": "deployments/domain-audit",
        "registry": "audit_registry",
        "revision": revision,
        "schema": "audit",
        "tag": "@v1",
    }
    audit_dev = dev | {"id": "fixture_audit", "spec": dev["spec"] | spec | {"binding": "dev-audit"}}
    for invalid in ({"plan_dir": "database"}, {"revision": source}):
        try:
            authorize(audit_dev | {"spec": audit_dev["spec"] | invalid}, source)
        except Invalid:
            pass
        else:
            raise AssertionError("Audit admitted a foreign artifact")
    other_git = Path(os.environ["PGMANAGER_SOURCE_ROOT"]) / CONSUMER / ".git"
    with patch.dict(os.environ, {"GIT_DIR": str(other_git)}):
        audit_receipt = authorize(audit_dev, source)
    artifact = read(audit_receipt)["payload"]["resource"]
    assert artifact["source_repository"] == CONSUMER
    assert (
        artifact["source_commit"] == revision and artifact["artifact_repository"] == PUBLIC_MANAGER
    )
    with connection("dev-audit") as db:
        assert db.execute(
            "SELECT to_regclass('audit.product_publication') IS NOT NULL AS ready"
        ).fetchone()["ready"]
    audit_prd = prd | {
        "id": "fixture_audit_prd",
        "spec": prd["spec"]
        | spec
        | {
            "binding": "prd-audit",
            "dev_binding": "dev-audit",
            "dev_receipt_sha256": digest(read(audit_receipt)),
        },
    }
    amended = read(audit_receipt)["payload"]
    amended["resource"].pop("artifact_repository")
    incomplete_receipt = sign(key, amended)
    incomplete = directory / "audit-without-artifact.json"
    incomplete.write_text(json.dumps(incomplete_receipt))
    os.environ["PGMANAGER_DEV_RECEIPT_FILE"] = str(incomplete)
    try:
        authorize(
            audit_prd
            | {"spec": audit_prd["spec"] | {"dev_receipt_sha256": digest(incomplete_receipt)}},
            source,
        )
    except Blocked:
        pass
    else:
        raise AssertionError("Audit promotion admitted a receipt lacking artifact provenance")
    with connection("prd-audit") as db:
        assert not db.execute(
            "SELECT to_regclass('audit.product_publication') IS NOT NULL AS ready"
        ).fetchone()["ready"]
    os.environ["PGMANAGER_DEV_RECEIPT_FILE"] = str(audit_receipt)
    authorize(audit_prd, source)
    with connection("prd-audit") as db:
        assert db.execute(
            "SELECT to_regclass('audit.product_publication') IS NOT NULL AS ready"
        ).fetchone()["ready"]
    print(
        "SQITCH-AUDIT-ORIGIN-01 PASS protected native release with consumer approval, Manager SQL and matching DEV provenance"
    )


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
    check_additional_schemas(directory, catalog_file, key, source, dev, prd)
    check_managed_audit(catalog_file, key, directory, source, dev, prd)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
