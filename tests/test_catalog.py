import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from postgres_manager.catalog import KINDS, Catalog  # noqa: E402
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
