"""Pure contract tests: no database, source data or operational policy."""

from copy import deepcopy
from unittest import TestCase

from scripts.pgmanager.contracts import (
    Invalid,
    digest,
    plan,
    reference_system_identifier_sha256,
    request,
)

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import catalog_scope, provisioning_requests


def reference_catalog():
    owner = {
        "id": "source-owner",
        "project": "readers-dev",
        "instance": "source-dev",
        "name": "postgres",
        "login": True,
        "classification": "external",
    }
    common = {"project": "readers-dev", "instance": "source-dev"}
    identity = {
        "system_identifier_sha256": reference_system_identifier_sha256("1234"),
        "owner": "postgres",
        "owner_oid": 10,
    }
    views = [
        {
            "name": name,
            "oid": oid,
            "owner": "postgres",
            "owner_oid": 10,
            "definition_sha256": "a" * 64,
            "options": [],
            "columns": [{"name": "payload", "type": "text"}],
        }
        for name, oid in (("source_alpha", 501), ("source_beta", 502), ("source_gamma", 503))
    ]
    roles = [owner] + [
        common
        | {
            "id": role,
            "name": role.replace("-", "_"),
            "login": True,
            "connection_limit": 2,
            "classification": "manager",
        }
        for role in ("reader-alpha", "reader-beta")
    ]
    grants = []
    for role, names in (
        ("reader-alpha", ["source_alpha"]),
        ("reader-beta", ["source_beta", "source_gamma"]),
    ):
        base = common | {"classification": "manager", "database": "source-db", "role": role}
        grants += [
            base | {"id": role + "-connect", "privilege": "CONNECT"},
            base | {"id": role + "-usage", "schema": "source-schema", "privilege": "USAGE"},
        ]
        grants += [
            base
            | {
                "id": role + "-" + name.replace("_", "-"),
                "schema": "source-schema",
                "view": name,
                "privilege": "SELECT",
            }
            for name in names
        ]
    return {
        "contract": "postgres-manager.catalog.v1",
        "adoption_policy": "new-only",
        "instances": [
            {"id": "source-dev", "environment": "dev", "system_identifier": "1234", "major": 18}
        ],
        "projects": [
            {
                "id": "readers-dev",
                "environment": "dev",
                "repository": "example/readers",
                "request_project": "legacyread",
            }
        ],
        "roles": roles,
        "databases": [
            common
            | {
                "id": "source-db",
                "name": "source_data",
                "owner": "source-owner",
                "classification": "reference",
                "reference": identity | {"oid": 400},
                "expires_at": "2035-01-01T00:00:00Z",
            }
        ],
        "schemas": [
            common
            | {
                "id": "source-schema",
                "name": "source_views",
                "database": "source-db",
                "owner": "source-owner",
                "classification": "reference",
                "object_manager": "external",
                "purpose": "consumer",
                "reference": identity | {"oid": 500, "views": views},
                "expires_at": "2035-01-01T00:00:00Z",
            }
        ],
        "extensions": [],
        "memberships": [],
        "grants": grants,
        "bindings": [],
    }


class ReferenceContractTests(TestCase):
    def setUp(self):
        self.value = reference_catalog()
        self.catalog = Catalog(self.value)
        self.items = provisioning_requests(self.catalog, "readers-dev", "source-dev")
        self.policy = {
            "projects": {
                "legacyread": {
                    "catalog_scope": catalog_scope(self.catalog, "readers-dev", "source-dev")
                }
            }
        }

    def test_closed_read_surface_and_external_owner(self):
        self.assertEqual(len(self.items), 11)  # two references, two readers, seven grants
        self.assertEqual(plan(self.items, policy=self.policy), list(self.items))
        self.assertEqual(
            self.policy["projects"]["legacyread"]["catalog_scope"]["roles"],
            ["reader_alpha", "reader_beta"],
        )
        refs = [i for i in self.items.values() if i["operation"] == "reference"]
        self.assertEqual(len(refs), 2)
        self.assertEqual(next(i for i in refs if i["kind"] == "database")["depends_on"], [])
        self.assertFalse(
            any(
                i["kind"] == "role" and i["spec"]["name"] == "postgres" for i in self.items.values()
            )
        )

    def replace(self, original, changed):
        return {
            **{sha: item for sha, item in self.items.items() if sha != digest(original)},
            digest(changed): changed,
        }

    def test_compiler_places_all_references_before_login(self):
        ordered = list(self.items)
        references = {sha for sha, item in self.items.items() if item["operation"] == "reference"}
        for sha, item in self.items.items():
            if item["kind"] == "role" and item["spec"]["login"]:
                self.assertEqual(set(item["depends_on"]), references)
                self.assertTrue(
                    all(ordered.index(parent) < ordered.index(sha) for parent in references)
                )

    def test_single_login_approval_cannot_execute_without_reference_closure(self):
        sha, role = next((sha, item) for sha, item in self.items.items() if item["kind"] == "role")
        self.assertTrue(role["depends_on"])
        with self.assertRaises(Invalid):
            plan({sha: role}, policy=self.policy)
        modified = deepcopy(role)
        modified["depends_on"] = []
        with self.assertRaisesRegex(Invalid, "referências físicas"):
            plan(self.replace(role, modified), policy=self.policy)

    def test_login_requires_an_explicit_finite_positive_limit(self):
        for limit in (None, -1, 0):
            value = deepcopy(self.value)
            if limit is None:
                value["roles"][1].pop("connection_limit")
            else:
                value["roles"][1]["connection_limit"] = limit
            with self.subTest(limit=limit), self.assertRaisesRegex(Invalid, "finito"):
                provisioning_requests(Catalog(value), "readers-dev", "source-dev")

    def test_no_scope_and_naive_expiration_are_rejected(self):
        original = next(i for i in self.items.values() if i["operation"] == "reference")
        with self.assertRaises(Invalid):
            request(original)
        invalid = deepcopy(original)
        invalid["expires_at"] = "2035-01-01T00:00:00"
        with self.assertRaises(Invalid):
            request(invalid, policy=self.policy)

    def test_write_and_unlisted_view_are_rejected(self):
        original = next(
            i
            for i in self.items.values()
            if i["kind"] == "access" and i["spec"]["target"] == "view"
        )
        for update in ({"privilege": "INSERT"}, {"target": "table"}, {"name": "unlisted"}):
            changed = deepcopy(original)
            changed["spec"].update(update)
            with self.subTest(update=update), self.assertRaises(Invalid):
                plan(self.replace(original, changed), policy=self.policy)
        original = next(
            i
            for i in self.items.values()
            if i["kind"] == "access" and i["spec"]["target"] == "database"
        )
        changed = deepcopy(original)
        changed["spec"]["privilege"] = "TEMPORARY"
        with self.assertRaises(Invalid):
            plan(self.replace(original, changed), policy=self.policy)

    def test_schema_create_is_rejected_by_reference_graph(self):
        original = next(
            i
            for i in self.items.values()
            if i["kind"] == "access" and i["spec"]["target"] == "schema"
        )
        changed = deepcopy(original)
        changed["spec"]["privilege"] = "CREATE"
        with self.assertRaisesRegex(Invalid, "allowlist"):
            plan(self.replace(original, changed), policy=self.policy)

    def test_membership_cannot_expand_a_reader(self):
        group = {
            "version": 1,
            "kind": "role",
            "id": "reader_group",
            "project": "legacyread",
            "operation": "create",
            "depends_on": [],
            "spec": {"name": "reader_group", "login": False},
        }
        member = {
            "version": 1,
            "kind": "membership",
            "id": "reader_membership",
            "project": "legacyread",
            "operation": "grant",
            "depends_on": sorted(
                [
                    digest(group),
                    next(
                        sha
                        for sha, i in self.items.items()
                        if i["kind"] == "role" and i["spec"]["name"] == "reader_alpha"
                    ),
                ]
            ),
            "spec": {"group": "reader_group", "member": "reader_alpha"},
        }
        policy = deepcopy(self.policy)
        policy["projects"]["legacyread"]["catalog_scope"]["roles"].append("reader_group")
        with self.assertRaisesRegex(Invalid, "memberships"):
            plan(self.items | {digest(group): group, digest(member): member}, policy=policy)

    def test_duplicate_view_metadata_is_rejected(self):
        original = next(i for i in self.items.values() if i["kind"] == "schema")
        changed = deepcopy(original)
        changed["spec"]["reference"]["views"].append(
            deepcopy(changed["spec"]["reference"]["views"][0])
        )
        with self.assertRaisesRegex(Invalid, "repetidas"):
            request(changed, policy=self.policy)

    def test_view_options_are_required_unique_typed_and_canonical(self):
        original = next(i for i in self.items.values() if i["kind"] == "schema")
        for options in (
            None,
            ["security_barrier=true", "security_barrier=true"],
            [False],
            ["security_invoker=false", "security_barrier=true"],
            ["security_barrier=true\n"],
        ):
            changed = deepcopy(original)
            view = changed["spec"]["reference"]["views"][0]
            if options is None:
                view.pop("options")
            else:
                view["options"] = options
            with self.subTest(options=options), self.assertRaises(Invalid):
                request(changed, policy=self.policy)
        changed = deepcopy(original)
        changed["spec"]["reference"]["views"][0]["options"] = [
            "check_option=cascaded",
            "security_barrier=true",
            "security_invoker=false",
        ]
        self.assertEqual(request(changed, policy=self.policy), changed)

    def test_reference_identity_uses_raw_decimal_encoding_only(self):
        self.assertEqual(
            reference_system_identifier_sha256("1234"),
            "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4",
        )
        self.assertNotEqual(reference_system_identifier_sha256("1234"), digest("1234"))
        for value in (1234, None, "", "1.0", "１２３４", "1234\n"):
            with self.subTest(value_type=type(value).__name__), self.assertRaises(Invalid):
                reference_system_identifier_sha256(value)

    def test_owner_dependency_is_not_adoption(self):
        original = next(i for i in self.items.values() if i["kind"] == "database")
        role_sha = next(sha for sha, i in self.items.items() if i["kind"] == "role")
        changed = deepcopy(original)
        changed["depends_on"] = [role_sha]
        with self.assertRaises(Invalid):
            plan(self.replace(original, changed), policy=self.policy)

    def test_reference_cannot_forge_physical_identity_or_manage_parent(self):
        for edit in (
            lambda v: v["databases"][0]["reference"].update(system_identifier_sha256="0" * 64),
            lambda v: v["schemas"][0].update(object_manager="dbt"),
            lambda v: v["databases"][0].update(connection_limit=12),
            lambda v: v["roles"][1].update(classification="reference"),
        ):
            value = deepcopy(self.value)
            edit(value)
            with self.assertRaises(ValueError):
                Catalog(value)

    def test_legacy_create_contract_still_enforces_owner(self):
        item = {
            "version": 1,
            "kind": "database",
            "id": "db",
            "project": "legacyread",
            "operation": "create",
            "depends_on": [],
            "spec": {"name": "legacyread__db", "connection_limit": 2},
        }
        self.assertEqual(request(item), item)
        invalid = deepcopy(item)
        invalid["spec"]["reference"] = self.value["databases"][0]["reference"]
        with self.assertRaises(Invalid):
            request(invalid)
