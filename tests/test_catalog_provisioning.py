from copy import deepcopy
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from scripts.pgmanager.contracts import Invalid, digest, plan, read, request, validate
from scripts.pgmanager.git_state import validate_decision, verify_decision_graph

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import (
    authorize_provisioning,
    catalog_scope,
    provisioning_requests,
)
from scripts.pgmanager import github


class CatalogProvisioningTests(TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.catalog = Catalog(read(root / "templates/domains.catalog.example.json"))
        self.items = provisioning_requests(self.catalog, "model-dev", "home-dev")
        self.policy = {
            "version": 1,
            "repository": "example/manager",
            "instance": "home-dev",
            "environment": "dev",
            "administrators": ["owner"],
            "projects": {
                "homemodel": {
                    "repository": "example/home-model",
                    "branch": "air-dev",
                    "catalog_scope": catalog_scope(self.catalog, "model-dev", "home-dev"),
                }
            },
        }
        self.approvals = {
            sha: {"request": item, "source": {"repository": "example/home-model"}}
            for sha, item in self.items.items()
        }

    def test_exact_names_only_with_the_project_scope(self):
        validate(self.policy, "policy")
        database = next(item for item in self.items.values() if item["kind"] == "database")
        self.assertIn(
            database["spec"]["name"], {"fixture_home_platform", "fixture_home_restricted"}
        )
        with self.assertRaisesRegex(Invalid, "prefixo"):
            request(database)
        self.assertEqual(request(database, policy=self.policy), database)
        self.assertEqual(list(self.items), plan(self.items, policy=self.policy))

        for field in ("name", "owner"):
            invalid = deepcopy(database)
            invalid["spec"][field] = "homemodel__unlisted"
            with self.subTest(field=field), self.assertRaisesRegex(Invalid, "fora do âmbito"):
                request(invalid, policy=self.policy)

    def test_topology_and_contract_change_are_rejected_before_provisioning(self):
        self.assertEqual(
            authorize_provisioning(self.catalog, self.policy, self.approvals, "2001"), "postgres"
        )
        with self.assertRaisesRegex(ValueError, "identidade física"):
            authorize_provisioning(self.catalog, self.policy, self.approvals, "2002")
        other = self.policy | {"instance": "home-prd", "environment": "prd"}
        with self.assertRaisesRegex(ValueError, "nomes físicos"):
            authorize_provisioning(self.catalog, other, self.approvals, "2002")
        prod = provisioning_requests(self.catalog, "model-prd", "home-prd")
        self.assertFalse(prod.keys() & self.items.keys())
        target = next(item for item in self.items.values() if item["kind"] == "database")
        edited = deepcopy(target)
        edited["spec"]["connection_limit"] += 1
        for approval in (
            {digest(edited): self.approvals[digest(target)] | {"request": edited}},
            {digest(target): self.approvals[digest(target)] | {"adoption_sha256": "0" * 64}},
            {
                digest(target): self.approvals[digest(target)]
                | {"source": {"repository": "example/foreign"}}
            },
        ):
            with self.subTest(approval=approval), self.assertRaisesRegex(ValueError, "diverge"):
                authorize_provisioning(self.catalog, self.policy, approval, "2001")

    def test_exact_table_writes_preserve_append_only_audit(self):
        for privilege in ("UPDATE", "DELETE"):
            with self.subTest(privilege=privilege):
                value = deepcopy(self.catalog.value)
                schema = self.catalog.get("schemas", "dev-structured")
                role = self.catalog.get("roles", schema["owner"])
                grant = {
                    "id": "test-projection-update",
                    "classification": "manager",
                    "project": schema["project"],
                    "instance": schema["instance"],
                    "database": schema["database"],
                    "schema": schema["id"],
                    "role": role["id"],
                    "table": "cached_observations",
                    "privilege": privilege,
                }
                value["grants"].append(grant)
                candidate = Catalog(value)
                items = provisioning_requests(candidate, schema["project"], schema["instance"])
                granted = next(
                    item for item in items.values() if item["id"] == "test_projection_update"
                )
                self.assertEqual(granted["spec"]["target"], "table")
                self.assertEqual(granted["spec"]["name"], "cached_observations")
                self.assertEqual(granted["spec"]["privilege"], privilege)
                self.assertEqual(request(granted, policy=self.policy), granted)

                incompatible = [{"view": "current_observations"}, {}]
                if privilege == "DELETE":
                    incompatible.append({"table": "cached_observations", "column": "id"})
                for target in incompatible:
                    trial = deepcopy(value)
                    trial["grants"][-1] = {
                        key: item for key, item in grant.items() if key != "table"
                    } | target
                    with (
                        self.subTest(target=target),
                        self.assertRaisesRegex(ValueError, "Privilégio não permitido"),
                    ):
                        Catalog(trial)

                audit = deepcopy(value)
                audit["schemas"].append(schema | {"id": "test-audit", "name": "audit"})
                audit["grants"][-1] = grant | {
                    "schema": "test-audit",
                    "table": "product_publication",
                }
                with self.assertRaisesRegex(ValueError, "Privilégio não permitido"):
                    Catalog(audit)

    def test_exact_column_update_is_compiled_except_in_audit(self):
        value = deepcopy(self.catalog.value)
        schema = self.catalog.get("schemas", "dev-structured")
        grant = {
            "id": "test-column-update",
            "classification": "manager",
            "project": schema["project"],
            "instance": schema["instance"],
            "database": schema["database"],
            "schema": schema["id"],
            "role": schema["owner"],
            "table": "observed_windows",
            "column": "active",
            "privilege": "UPDATE",
        }
        value["grants"].append(grant)
        items = provisioning_requests(Catalog(value), schema["project"], schema["instance"])
        update = next(item for item in items.values() if item["id"] == "test_column_update")
        self.assertEqual(update["spec"]["target"], "column")
        self.assertEqual(update["spec"]["column"], "active")
        self.assertEqual(update["spec"]["privilege"], "UPDATE")
        self.assertEqual(request(update, policy=self.policy), update)

        value["schemas"].append(schema | {"id": "test-audit", "name": "audit"})
        value["grants"][-1] = grant | {"schema": "test-audit"}
        with self.assertRaisesRegex(ValueError, "Privilégio não permitido"):
            Catalog(value)
        with self.assertRaises(ValueError):
            request(update | {"spec": update["spec"] | {"schema": "audit"}})

    def test_shared_executor_is_only_for_administrative_schemas_in_one_instance(self):
        value = deepcopy(self.catalog.value)
        value["projects"].append(
            {"id": "cluster-dev", "environment": "dev", "repository": "example/manager"}
        )
        executor = next(role for role in value["roles"] if role["id"] == "dev-executor")
        executor["project"] = "cluster-dev"
        catalog = Catalog(value)
        self.assertEqual(provisioning_requests(catalog, "model-dev", "home-dev"), self.items)
        self.assertEqual(
            authorize_provisioning(catalog, self.policy, self.approvals, "2001"), "postgres"
        )

        wrong_instance = deepcopy(value)
        next(schema for schema in wrong_instance["schemas"] if schema["id"] == "dev-extensions")[
            "owner"
        ] = "prd-executor"
        with self.assertRaisesRegex(ValueError, "instâncias ou projetos"):
            Catalog(wrong_instance)

        consumer = deepcopy(value)
        next(schema for schema in consumer["schemas"] if schema["id"] == "dev-models")["owner"] = (
            "dev-executor"
        )
        with self.assertRaisesRegex(ValueError, "instâncias ou projetos"):
            Catalog(consumer)

    def test_request_paths_are_unique_across_resource_kinds(self):
        database = next(item for item in self.items.values() if item["kind"] == "database")
        role = next(item for item in self.items.values() if item["kind"] == "role")
        collision = database | {"id": role["id"]}
        with self.assertRaisesRegex(Invalid, "Identidade de pedido repetida"):
            plan({digest(role): role, digest(collision): collision}, policy=self.policy)

    def test_scoped_catalog_can_omit_projects_outside_the_batch(self):
        policy = deepcopy(self.policy)
        policy["projects"]["secondproject"] = {
            "repository": "example/second-project",
            "branch": "air-dev",
            "catalog_scope": {
                "project": "secondproject",
                "databases": ["separate_database"],
                "roles": ["separate_owner"],
            },
        }
        validate(policy, "policy")
        self.assertEqual(
            authorize_provisioning(self.catalog, policy, self.approvals, "2001"), "postgres"
        )

        role = next(item for item in self.items.values() if item["kind"] == "role")
        extra = role | {
            "project": "secondproject",
            "spec": {"name": "separate_owner", "login": False},
        }
        request(extra, policy=policy)
        approvals = self.approvals | {
            digest(extra): {"request": extra, "source": {"repository": "example/second-project"}},
        }
        with self.assertRaisesRegex(ValueError, "nomes físicos"):
            authorize_provisioning(self.catalog, policy, approvals, "2001")

    def test_new_database_missing_connection_limit_identifies_required_configuration(self):
        value = deepcopy(self.catalog.value)
        next(database for database in value["databases"] if database["instance"] == "home-dev").pop(
            "connection_limit"
        )
        with self.assertRaisesRegex(ValueError, "connection_limit no catálogo de provisionamento"):
            provisioning_requests(Catalog(value), "model-dev", "home-dev")

    def test_native_discovery_and_decisions_share_scope(self):
        role = next(item for item in self.items.values() if item["kind"] == "role")
        source = {
            "repository": "example/home-model",
            "commit": "1" * 40,
            "path": f"requests/homemodel/{role['id']}.json",
        }
        record = {
            "version": 1,
            "action": "approve",
            "issue": 10,
            "source": source,
            "request": role,
            "request_sha256": digest(role),
        }
        self.assertEqual(validate_decision(record, self.policy), record)
        verify_decision_graph({"role": record}, policy=self.policy)
        with self.assertRaisesRegex(Invalid, "prefixo"):
            verify_decision_graph({"role": record})
        with patch.object(github, "remote_json", return_value=role):
            self.assertEqual(github.remote_request(Mock(), source, policy=self.policy), role)
        api = Mock()
        api.get.return_value = {"visibility": "public"}
        with self.assertRaisesRegex(Invalid, "autoridade privada"):
            github.discover(api, self.policy)
        api.get.assert_called_once_with("repos/example/manager")
