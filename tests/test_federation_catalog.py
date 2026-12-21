import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scripts.pgmanager.contracts import Invalid, digest, request  # noqa: E402
from scripts.pgmanager.postgres import Blocked  # noqa: E402

from postgres_manager.catalog import Catalog  # noqa: E402
from postgres_manager.catalog.federation import federation_plan  # noqa: E402
from postgres_manager.catalog.federation_observation import (  # noqa: E402
    FOREIGN_RELATIONS,
    PERSISTED_RELATIONS,
    SERVERS,
    compare_structure,
    verify_source_effects,
)
from postgres_manager.catalog.federation_probe import probe_federation  # noqa: E402
from postgres_manager.catalog.federation_state import make_source_effect  # noqa: E402
from postgres_manager.operations.federation import (  # noqa: E402
    execute_federation,
    renew_publication,
    source_material,
)


class FederationCatalogTests(unittest.TestCase):
    def setUp(self):
        self.value = json.loads((ROOT / "templates/mesh.catalog.example.json").read_text())
        interface = self.value["federation_interfaces"][0]
        self.value["federation_interfaces"].append(
            interface
            | {
                "id": "dev-telemetry-observations-v2",
                "origin_relation": "observations_v2",
                "relation": "observations_v2",
                "interface_version": 2,
                "contract_sha256": "2" * 64,
                "expires_at": "2032-03-08T00:00:00Z",
            }
        )

    def test_source_effect_is_required_and_must_match_local_metadata(self):
        expected = federation_plan(Catalog(self.value), "mesh-dev")
        source = expected["sources"][0]["id"]
        row = {
            "source": source,
            "oid": 42,
            "retired": False,
            "sha": f"federation-source:{source}:{'a' * 64}:withdrawn:{'b' * 64}",
        }
        effect = {key: value for key, value in row.items() if key != "source"}
        cases = [
            ([row], effect, {source: "withdrawn"}, None),
            ([], effect, {}, "SOURCE_EFFECT_MISSING"),
            ([row, row], effect, {}, "SOURCE_EFFECT_DUPLICATE"),
            ([row | {"sha": "malformed"}], effect, {}, "SOURCE_EFFECT_MISMATCH"),
            ([row], effect | {"oid": 43}, {}, "SOURCE_EFFECT_MISMATCH"),
        ]
        module = "postgres_manager.catalog.federation_observation"
        for rows, current, expected_states, check in cases:
            with (
                self.subTest(check=check, rows=rows),
                patch(f"{module}.read_source_effects", return_value=rows),
                patch(f"{module}.make_source_effect", return_value=current) as compute,
            ):
                states, drift = verify_source_effects(Mock(), expected)
                self.assertEqual(states, expected_states)
                self.assertEqual(drift, [{"resource": source, "check": check}] if check else [])
                if check in {"SOURCE_EFFECT_MISSING", "SOURCE_EFFECT_DUPLICATE"} or (
                    rows and rows[0]["sha"] == "malformed"
                ):
                    compute.assert_not_called()
                else:
                    self.assertTrue(compute.call_args.kwargs["withdrawn"])

    def test_plan_reuses_one_server_for_two_versions_and_marks_expiry(self):
        result = federation_plan(
            Catalog(self.value), "mesh-dev", now=datetime(2031, 6, 1, tzinfo=timezone.utc)
        )
        self.assertEqual(result["status"], "PLAN_ONLY")
        self.assertEqual(result["environment"], "dev")
        self.assertEqual(len(result["sources"]), 1)
        self.assertEqual(result["sources"][0]["credential_ref"], "dev-telemetry-credential")
        self.assertEqual(
            result["sources"][0]["options"],
            {"sslmode": "verify-full", "updatable": False, "truncatable": False},
        )
        self.assertEqual(
            [item["status"] for item in result["interfaces"]], ["EXPIRED", "CANDIDATE"]
        )

    def test_expiring_view_uses_an_isolated_publication_role(self):
        interface = self.value["federation_interfaces"][0]
        private_schema = next(
            item for item in self.value["schemas"] if item["id"] == interface["schema"]
        )
        public_schema = private_schema | {"id": "dev-federation-api", "name": "fixture_api"}
        reader = {
            "id": "fixture-view-reader",
            "name": "fixture_view_reader",
            "instance": "mesh-dev",
            "project": "dev-federation",
            "login": True,
            "classification": "manager",
        }
        access = {
            "id": "fixture-view-connect",
            "project": reader["project"],
            "instance": reader["instance"],
            "database": public_schema["database"],
            "role": reader["id"],
            "classification": "manager",
            "privilege": "CONNECT",
        }
        usage = access | {
            "id": "fixture-view-usage",
            "schema": public_schema["id"],
            "privilege": "USAGE",
        }
        self.value["schemas"].append(public_schema)
        self.value["roles"].append(reader)
        self.value["grants"].extend([access, usage])
        interface["publication"] = {
            "schema": public_schema["id"],
            "relation": "events_v1",
            "readers": [reader["id"]],
        }
        plan = federation_plan(Catalog(self.value), "mesh-dev")
        self.assertEqual(plan["interfaces"][0]["publication"]["reader_names"], [reader["name"]])
        self.value["grants"].append(
            usage | {"id": "fixture-view-bypass", "schema": private_schema["id"]}
        )
        with self.assertRaisesRegex(ValueError, "acesso exclusivo"):
            Catalog(self.value)

    def test_refuses_cross_environment_sources_and_shared_references(self):
        sources = self.value["federation_sources"]
        source = sources[0]
        cases = (
            {"origin_database": "prd-telemetry", "origin_reader": "prd-telemetry-reader"},
            {"endpoint_ref": sources[1]["endpoint_ref"]},
            {"credential_ref": sources[1]["credential_ref"]},
            {"database": "dev-core", "mapping_role": "dev-core-owner"},
            {"origin_reader": "dev-telemetry-owner"},
            {"password": "synthetic-value"},
        )
        for change in cases:
            with self.subTest(change=change), self.assertRaises(ValueError):
                Catalog(self.value | {"federation_sources": [source | change, sources[1]]})

    def test_refuses_internal_relations_write_grants_and_duplicate_columns(self):
        source_schema = self.value["schemas"][0]
        source_schema["name"] = "raw"
        with self.assertRaisesRegex(ValueError, "publicado"):
            Catalog(self.value)
        source_schema["name"] = "dp_iot_observations"
        usage = self.value["grants"][1]
        usage["privilege"] = "CREATE"
        with self.assertRaisesRegex(ValueError, "USAGE só"):
            Catalog(self.value)
        usage["privilege"] = "USAGE"
        interface = self.value["federation_interfaces"][0]
        interface["columns"] += [interface["columns"][0] | {"nullable": True}]
        with self.assertRaisesRegex(ValueError, "Colunas duplicadas"):
            Catalog(self.value)

    def test_control_plan_uses_the_existing_offline_catalog_entry_point(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "catalog.json"
            fixture.write_text(json.dumps(self.value))
            result = subprocess.run(
                [
                    sys.executable,
                    ROOT / "postgresctl",
                    "control",
                    "federation-plan",
                    fixture,
                    "mesh-prd",
                ],
                check=True,
                capture_output=True,
            )
        report = json.loads(result.stdout)
        self.assertEqual(report["environment"], "prd")
        self.assertEqual(report["sources"][0]["id"], "prd-telemetry")
        self.assertTrue(all(item["source"] == "prd-telemetry" for item in report["interfaces"]))

    def test_scope_digest_is_specific_to_the_selected_environment(self):
        before = federation_plan(Catalog(self.value), "mesh-dev")
        self.value["federation_interfaces"][1]["contract_sha256"] = "4" * 64
        other_environment_changed = federation_plan(Catalog(self.value), "mesh-dev")
        self.assertNotEqual(before["catalog_sha256"], other_environment_changed["catalog_sha256"])
        self.assertEqual(before["scope_sha256"], other_environment_changed["scope_sha256"])
        self.value["federation_interfaces"][0]["contract_sha256"] = "5" * 64
        same_environment_changed = federation_plan(Catalog(self.value), "mesh-dev")
        self.assertNotEqual(before["scope_sha256"], same_environment_changed["scope_sha256"])

    def test_observation_flags_an_expired_relation_and_public_mapping(self):
        expected = federation_plan(
            Catalog(self.value), "mesh-dev", now=datetime(2031, 6, 1, tzinfo=timezone.utc)
        )
        source = expected["sources"][0]
        expired, active = expected["interfaces"]
        server = {
            "name": source["server"],
            "wrapper": "postgres_fdw",
            "origin_database": source["origin_database_name"],
            "options": {"sslmode": "verify-full", "updatable": "false", "truncatable": "false"},
            "scoped_options": True,
            "scoped_usage": True,
            "mappings": [[source["mapping_role_name"], source["origin_reader_name"], True]],
        }
        relation = {
            "schema": active["schema_name"],
            "name": active["relation"],
            "server": source["server"],
            "owner": source["mapping_role_name"],
            "columns": [["id", "bigint"]],
            "options": {
                "schema_name": active["origin_schema_name"],
                "table_name": active["origin_relation"],
            },
            "scoped_relation": True,
        }
        replies = {
            SERVERS: [server],
            FOREIGN_RELATIONS: [relation],
            PERSISTED_RELATIONS: Mock(),
        }
        replies[PERSISTED_RELATIONS].fetchone.return_value = {"count": 0}
        database = Mock()
        database.execute.side_effect = replies.__getitem__
        self.assertEqual(compare_structure(database, expected), [])
        server["mappings"][0][2] = False
        self.assertEqual(
            compare_structure(database, expected),
            [{"resource": source["id"], "check": "SERVER_OR_MAPPING_MISMATCH"}],
        )
        server["mappings"][0][2] = True
        server["mappings"].append(["public", source["origin_reader_name"], False])
        replies[FOREIGN_RELATIONS].append(relation | {"name": expired["relation"]})
        self.assertEqual(
            compare_structure(database, expected),
            [
                {"resource": source["id"], "check": "SERVER_OR_MAPPING_MISMATCH"},
                {"check": "UNDECLARED_OR_EXPIRED_RELATIONS", "count": 1},
            ],
        )

    def test_source_probe_depends_on_tls_role_and_an_exact_acl(self):
        catalogue = Catalog(self.value)
        expected = federation_plan(catalogue, "mesh-dev")
        source = expected["sources"][0]
        database = MagicMock()
        database.pgconn.ssl_in_use = True
        database.execute.return_value.fetchone.return_value = {"scoped": True}
        actual = {
            (item["origin_schema_name"], item["origin_relation"]): {"id": "bigint"}
            for item in expected["interfaces"]
        }
        module = "postgres_manager.catalog.federation_probe"
        with (
            patch(f"{module}.private_input"),
            patch(f"{module}.connection") as connect,
            patch(f"{module}.secure_transport", return_value=True) as tls,
            patch(
                f"{module}.confirm_instance", return_value={"role": source["origin_reader_name"]}
            ),
            patch(f"{module}.source_interfaces", return_value=actual) as remote,
        ):
            connect.return_value.__enter__.return_value = database
            self.assertEqual(probe_federation(catalogue, "mesh-dev")["status"], "PASS")
            connect.assert_called_with(source["endpoint_ref"], source["origin_database_name"])
            remote.return_value = actual | {("raw", "private_rows"): {"id": "bigint"}}
            self.assertEqual(probe_federation(catalogue, "mesh-dev")["status"], "BLOCKED")
            remote.reset_mock()
            tls.return_value = False
            self.assertEqual(probe_federation(catalogue, "mesh-dev")["status"], "BLOCKED")
            remote.assert_not_called()

    def test_writer_keeps_the_existing_opt_in_and_private_material_boundary(self):
        api = Mock()
        with (
            patch.dict(os.environ, {"PGMANAGER_FEDERATION_ENABLED": "false"}),
            self.assertRaisesRegex(Blocked, "opt-in"),
        ):
            execute_federation(api, {}, "fixture", "fixture", Mock(), action="bootstrap-federation")
        api.assert_not_called()

        expected = federation_plan(Catalog(self.value), "mesh-dev")
        source = expected["sources"][0]
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            public_ca = directory / "public-ca.pem"
            public_ca.write_bytes(b"fixture CA")
            material = {
                source["id"]: {
                    "host": "fixture.invalid",
                    "port": 5432,
                    "ca_ref": source["ca_ref"],
                    "ca_file": str(public_ca),
                    "ca_sha256": sha256(public_ca.read_bytes()).hexdigest(),
                }
            }
            credential = directory / (source["credential_ref"] + ".password")
            credential.write_text("fixture-placeholder\n")
            credential.chmod(0o644)
            with self.assertRaisesRegex(Blocked, "proteção privada"):
                source_material(expected, material, directory)
            credential.chmod(0o600)
            self.assertEqual(
                source_material(expected, material, directory),
                {source["id"]: "fixture-placeholder"},
            )

    def test_preflight_cannot_enter_the_writer_or_emit_a_signed_receipt(self):
        module = "postgres_manager.operations.federation"
        catalogue = Catalog(self.value)
        instance = catalogue.get("instances", "mesh-dev")
        expected = federation_plan(catalogue, instance["id"])
        policy = {"environment": "dev", "instance": instance["id"], "repository": "example/dev"}
        material = {"fixture": "private"}
        grant = {
            "source": {"repository": policy["repository"]},
            "request": {
                "spec": {
                    "action": "bootstrap-federation",
                    "scope_sha256": expected["scope_sha256"],
                    "material_sha256": digest(material),
                }
            },
        }
        check = {"status": "PREFLIGHT_PASS_READ_ONLY", "scope_sha256": expected["scope_sha256"]}
        directory = Path("/fixture/material")
        guard = Mock()
        api = Mock()
        verifier = Mock()
        output = StringIO()
        input_path = Path("/fixture/approved.json")
        with (
            patch.dict(
                os.environ,
                {
                    "PGMANAGER_FEDERATION_ENABLED": "true",
                    "PGMANAGER_FEDERATION_CREDENTIAL_ROOT": str(directory),
                },
            ),
            patch(
                f"{module}.instance_job", return_value=(grant, guard, catalogue, instance)
            ) as approved,
            patch(f"{module}.private_input", return_value=input_path) as private_input,
            patch(f"{module}.read", return_value=material),
            patch(f"{module}.approved_directory", return_value=directory),
            patch(f"{module}.preflight_federation", return_value=check) as preflight,
            patch(f"{module}.preflight_key") as key,
            patch(f"{module}.bootstrap_federation") as bootstrap,
            patch(f"{module}.report") as report,
            redirect_stdout(output),
        ):
            self.assertEqual(
                execute_federation(
                    api,
                    policy,
                    "a" * 40,
                    "b" * 64,
                    verifier,
                    action="bootstrap-federation",
                    preflight_only=True,
                ),
                0,
            )
            approved.assert_called_once_with(
                api, policy, "a" * 40, "b" * 64, "federation-operation", verifier
            )
            private_input.assert_called_once_with("PGMANAGER_FEDERATION_MATERIAL_FILE")
            preflight.assert_called_once_with(
                catalogue, instance, expected, material, directory, guard
            )
            key.assert_not_called()
            bootstrap.assert_not_called()
            report.assert_not_called()
        self.assertEqual(
            json.loads(output.getvalue()),
            check
            | {
                "authority_revision": "a" * 40,
                "request_sha256": "b" * 64,
                "material_sha256": digest(material),
            },
        )
        api.assert_not_called()

    def test_source_lifecycle_binds_the_predecessor_and_withdrawal_needs_no_material(self):
        example = json.loads((ROOT / "examples/valid/federation-operation.json").read_text())
        spec = example["spec"] | {"source": "dev-telemetry", "previous_sha256": "d" * 64}
        for action in ("rotate-federation-source", "restore-federation-source"):
            operation = example | {"spec": spec | {"action": action}}
            self.assertEqual(request(operation), operation)
            incomplete = {
                key: value for key, value in operation["spec"].items() if key != "previous_sha256"
            }
            with self.assertRaises(Invalid):
                request(example | {"spec": incomplete})
        withdrawal = spec | {"action": "withdraw-federation-source"}
        with self.assertRaises(Invalid):
            request(example | {"spec": withdrawal})
        withdrawal.pop("material_sha256")
        self.assertEqual(request(example | {"spec": withdrawal})["spec"], withdrawal)

    def test_renewal_binds_the_exact_previous_scope_and_only_advances_one_expiry(self):
        example = json.loads((ROOT / "examples/valid/federation-operation.json").read_text())
        expected = federation_plan(Catalog(self.value), "mesh-dev")
        source = expected["sources"][0]
        first, second = expected["interfaces"]
        first["publication"] = {"schema_name": "dp_lease", "relation": "reading_v1"}
        spec = example["spec"] | {
            "action": "renew-federation-interface",
            "source": source["id"],
            "previous_sha256": "d" * 64,
            "interface": first["id"],
            "previous_expires_at": "2026-01-01T00:00:00Z",
        }
        self.assertEqual(request(example | {"spec": spec})["spec"], spec)
        for field in ("previous_sha256", "previous_expires_at", "interface"):
            with self.subTest(field=field), self.assertRaises(Invalid):
                request(example | {"spec": {k: v for k, v in spec.items() if k != field}})
        with self.assertRaises(Invalid):
            request(example | {"spec": spec | {"action": "rotate-federation-source"}})

        renewed, previous = renew_publication(expected, expected["interfaces"], spec)
        self.assertIs(renewed, first)
        self.assertEqual(
            previous["interfaces"], [first | {"expires_at": spec["previous_expires_at"]}, second]
        )
        with self.assertRaisesRegex(Blocked, "posterior"):
            renew_publication(
                expected,
                expected["interfaces"],
                spec | {"previous_expires_at": first["expires_at"]},
            )
        with self.assertRaisesRegex(Blocked, "publicação"):
            renew_publication(expected, expected["interfaces"], spec | {"interface": second["id"]})

        db = Mock()
        db.execute.return_value.fetchall.side_effect = lambda: [{"kind": "server", "oid": 42}]
        db.execute.return_value.fetchone.return_value = {"oid": 43}
        former, other = previous["interfaces"]
        baseline = make_source_effect(db, source, spec["previous_sha256"], [former, other])
        self.assertEqual(
            baseline,
            make_source_effect(
                db, source, spec["previous_sha256"], [former | {"status": "EXPIRED"}, other]
            ),
        )
        self.assertNotEqual(
            baseline,
            make_source_effect(
                db, source, spec["previous_sha256"], [former | {"contract_sha256": "8" * 64}, other]
            ),
        )
