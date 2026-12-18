import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scripts.pgmanager.contracts import Invalid, request  # noqa: E402

from postgres_manager.catalog import KINDS, Catalog  # noqa: E402
from postgres_manager.catalog.provisioning import build_spec  # noqa: E402
from postgres_manager.catalog.reconcile import plan  # noqa: E402


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.example = json.loads((ROOT / "templates/catalog.example.json").read_text())

    def test_personal_mesh_catalog_has_eight_databases_per_instance(self):
        value = json.loads((ROOT / "templates/mesh.catalog.example.json").read_text())
        Catalog(value)
        self.assertEqual(len(value["databases"]), 16)
        for instance in ("mesh-dev", "mesh-prd"):
            databases = [row for row in value["databases"] if row["instance"] == instance]
            self.assertEqual(len(databases), 8)
            self.assertEqual(sum(row["name"] == "fixture_federation" for row in databases), 1)
        value["databases"][0]["owner"] = "prd-telemetry-owner"
        with self.assertRaises(ValueError):
            Catalog(value)

    def test_strict_contract_references(self):
        Catalog(self.example)
        for collection, field, invalid in (
            ("instances", "password", "synthetic"),
            ("schemas", "database", "prd-app"),
            ("bindings", "manager", "dbt"),
            ("roles", "name", "postgres"),
        ):
            with self.subTest(collection=collection, field=field):
                value = copy.deepcopy(self.example)
                value[collection][0][field] = invalid
                with self.assertRaises(ValueError):
                    Catalog(value)

    def test_dlt_load_metadata_is_an_explicit_read_only_grant(self):
        value = copy.deepcopy(self.example)
        raw = next(schema for schema in value["schemas"] if schema["id"] == "dev-raw")
        raw.update(classification="manager", purpose="consumer")
        grant = {
            "id": "dev-load-history",
            "project": "example-dev",
            "instance": "test-dev",
            "database": "dev-app",
            "schema": "dev-raw",
            "table": "_dlt_loads",
            "role": "dev-deploy",
            "classification": "manager",
            "privilege": "SELECT",
        }
        value["grants"] = [grant]
        spec, _ = build_spec(Catalog(value), "grant", grant)
        item = {
            "version": 1,
            "kind": "access",
            "id": "dev_load_history",
            "project": "example",
            "operation": "grant",
            "depends_on": [],
            "spec": spec,
        }
        self.assertEqual(request(item)["spec"]["name"], "_dlt_loads")
        self.assertEqual(
            request(item | {"spec": spec | {"name": "ordinary_table", "privilege": "UPDATE"}})[
                "spec"
            ]["privilege"],
            "UPDATE",
        )

        for changes in ({"privilege": "UPDATE"}, {"name": "_dlt_pipeline_state"}):
            with self.subTest(changes=changes), self.assertRaises(Invalid):
                request(item | {"spec": spec | changes})
        for changes in (
            {"privilege": "INSERT"},
            {"table": "_dlt_pipeline_state"},
            {"column": "load_id"},
            {"column": "load_id", "privilege": "UPDATE"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                Catalog(value | {"grants": [grant | changes]})

        raw["object_manager"] = "dbt"
        with self.assertRaisesRegex(ValueError, "schema gerido por dlt"):
            Catalog(value)

    def test_sqitch_additional_schemas_are_exclusive_and_owned(self):
        value = copy.deepcopy(self.example)
        binding = value["bindings"][0]
        binding.update(registry="dev-registry", additional_schemas=["dev-publication"])
        primary = value["schemas"][0]
        value["schemas"] += [
            primary | {"id": "dev-registry", "name": "fixture_registry"},
            primary | {"id": "dev-publication", "name": "fixture_publication"},
        ]
        self.assertEqual(
            Catalog(value).binding_schema_names(binding), ["fixture", "fixture_publication"]
        )
        for fields in (
            {"additional_schemas": [binding["schema"]]},
            {"additional_schemas": [binding["registry"]]},
            {"additional_schemas": ["dev-raw"]},
            {"registry": "dev-publication"},
        ):
            with self.subTest(fields=fields):
                with self.assertRaises(ValueError):
                    Catalog(value | {"bindings": [binding | fields]})
        without_registry = {
            field: content for field, content in binding.items() if field != "registry"
        }
        with self.assertRaises(ValueError):
            Catalog(value | {"bindings": [without_registry]})
        wrong_owner = value["schemas"][:-1] + [value["schemas"][-1] | {"owner": "dev-owner"}]
        with self.assertRaises(ValueError):
            Catalog(value | {"schemas": wrong_owner})

    def test_observation_is_separate_from_applied_state(self):
        observed = {kind: {} for kind in KINDS}
        observed["database"] = {
            "dev-app": {"owner": "example__owner", "datallowconn": True, "datistemplate": False}
        }
        catalog = Catalog(self.example)
        pending = plan(catalog, "test-dev", observed, {})["resources"][0]
        self.assertEqual(pending["status"], "adoption_required")
        applied = {"test-dev/database/dev-app": pending}
        verified = plan(catalog, "test-dev", observed, applied)["resources"][0]
        self.assertEqual(verified["status"], "in_sync")
        observed["database"]["dev-app"]["owner"] = "unexpected"
        drift = plan(catalog, "test-dev", observed, applied)["resources"][0]
        self.assertEqual(drift["status"], "drift")

    def test_new_and_existing_cli_entry_points(self):
        env = dict(os.environ)
        for entry, argv in (
            ("postgresctl", ["--help"]),
            ("scripts/postgresctl.py", ["--help"]),
            ("postgresctl", ["control", "validate-catalog", "templates/catalog.example.json"]),
            ("postgresctl", ["admin", "validate"]),
        ):
            with self.subTest(entry=entry, argv=argv):
                subprocess.run(
                    [sys.executable, entry, *argv],
                    cwd=ROOT,
                    env=env,
                    check=True,
                    capture_output=True,
                )
