"""Reference integration guards, using no server or operational credentials."""

from contextlib import contextmanager
from datetime import datetime, timezone
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch

from scripts.pgmanager.contracts import Invalid, digest, validate
from scripts.pgmanager.postgres import Blocked, Postgres, observe
from scripts.pgmanager.receipts import payload
from scripts.pgmanager.reconcile import reconcile, reconcile_and_report
from test_reference_contracts import reference_catalog

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import provisioning_requests
from postgres_manager.catalog.reconcile import journal_targets
from postgres_manager.catalog.reconcile import plan as catalog_plan


class ReferenceRuntimeTests(TestCase):
    def setUp(self):
        self.catalog = Catalog(reference_catalog())
        self.items = provisioning_requests(self.catalog, "readers-dev", "source-dev")
        self.dbref = next(v for v in self.items.values() if v["kind"] == "database")
        self.role = next(v for v in self.items.values() if v["kind"] == "role")

    def postgres(self):
        value = Postgres.__new__(Postgres)
        value.control = MagicMock()
        value.system_identifier = "1234"
        value.maintenance_db = "fixture_control"
        value._control_initialized = False
        return value

    def test_reference_only_constructor_does_not_initialize_control(self):
        with (
            patch("scripts.pgmanager.postgres.psycopg.connect"),
            patch(
                "scripts.pgmanager.postgres.one",
                side_effect=[("1234", 180007, "operator", True), (True,)],
            ),
            patch.object(Postgres, "initialize") as initialize,
        ):
            value = Postgres("fixture", "1234", initialize_control=False)
            self.assertFalse(value._control_initialized)
            initialize.assert_not_called()
            value.close()

    def test_reference_apply_and_expiry_never_enter_managed_effect_path(self):
        value = self.postgres()
        value.reference = Mock(return_value=(False, 400))
        value._ensure_control = Mock()
        value.database = Mock()
        value.transaction = Mock()
        self.assertEqual(value.apply(digest(self.dbref), self.dbref, self.items), (False, 400))
        self.assertEqual(
            value.apply(digest(self.dbref), self.dbref, self.items, retire=True), (False, None)
        )
        value._ensure_control.assert_not_called()
        value.database.assert_not_called()
        value.transaction.assert_not_called()
        self.assertEqual(value.reference.call_count, 1)

    def test_reference_uses_read_only_connection(self):
        value = self.postgres()
        db = MagicMock()
        context = MagicMock()
        context.__enter__.return_value = db
        value.connect = Mock(return_value=context)
        with patch("scripts.pgmanager.postgres.observe_reference", return_value=400):
            self.assertEqual(value.reference(self.dbref, Mock()), (False, 400))
        value.connect.assert_called_once_with("source_data", readonly=True)
        self.assertFalse(value._control_initialized)

    def test_bad_audience_blocks_before_role_or_control_initialization(self):
        value = self.postgres()
        value.preflight_references = Mock(side_effect=Blocked("excess PUBLIC"))
        value._ensure_control = Mock()
        value.transaction = Mock()
        with self.assertRaises(Blocked):
            value.apply(digest(self.role), self.role, self.items)
        value._ensure_control.assert_not_called()
        value.transaction.assert_not_called()

    def test_ledger_verification_cannot_create_metadata(self):
        db = MagicMock()
        with patch("scripts.pgmanager.postgres.one", side_effect=[(True,), (True,)]):
            Postgres.initialize(db, create=False)
        db.execute.assert_not_called()
        with patch("scripts.pgmanager.postgres.one", return_value=None):
            with self.assertRaises(Blocked):
                Postgres.initialize(db, create=False)
        db.execute.assert_not_called()

    def test_reference_receipt_is_not_an_adoption_or_created_effect(self):
        grant = {"request": self.dbref, "merge_commit": "a" * 40, "pr": 1, "issue": 2}
        state = {"pre": "PASS", "post": "PASS", "expires_at": self.dbref["expires_at"]}
        now = datetime.now(timezone.utc)
        proof = payload(
            digest(self.dbref),
            grant,
            state,
            {"instance": "source-dev", "environment": "dev"},
            "b" * 40,
            "42",
            now,
            system_identifier="1234",
        )
        validate(proof, "receipt")
        self.assertEqual(proof["resource"]["operation"], "reference")
        self.assertEqual(
            proof["resource"]["reference_sha256"], digest(self.dbref["spec"]["reference"])
        )
        self.assertEqual(proof["expires_at"], self.dbref["expires_at"])
        self.assertNotIn("adoption_commit", proof)

    def test_catalog_reference_is_not_a_managed_in_sync_effect(self):
        observed = {
            kind: {}
            for kind in (
                "role",
                "database",
                "schema",
                "extension",
                "membership",
                "grant",
                "default_privileges",
                "foreign_key",
            )
        }
        observed["database"]["source-db"] = {"oid": 400}
        observed["schema"]["source-schema"] = {"oid": 500}
        observed["references"] = {"database/source-db": True, "schema/source-schema": True}
        result = catalog_plan(self.catalog, "source-dev", observed, {})
        self.assertEqual({row["status"] for row in result["resources"]}, {"reference_verified"})
        targets = journal_targets(self.catalog, self.catalog.get("instances", "source-dev"))
        persisted = {sha for batch in targets.values() for sha in batch}
        self.assertFalse(
            any(
                digest(item) in persisted
                for item in self.items.values()
                if item["operation"] == "reference"
            )
        )

    def test_final_audience_drift_prevents_verified_receipts(self):
        postgres = Mock()
        postgres.apply.return_value = (False, 1)
        postgres.preflight_references.side_effect = Blocked("PUBLIC changed after PRE")
        approvals = {sha: {"request": item} for sha, item in self.items.items()}
        policy = {
            "projects": {
                "legacyread": {
                    "catalog_scope": {
                        "project": "readers-dev",
                        "databases": ["source_data"],
                        "roles": ["reader_alpha", "reader_beta"],
                    }
                }
            }
        }
        states = reconcile(postgres, approvals, {}, Mock(), policy=policy)
        self.assertTrue(states)
        self.assertTrue(all(state["status"] == "BLOCKED" for state in states.values()))
        postgres.preflight_references.assert_called_once()

    def test_expired_references_do_not_drop_or_recreate_reader_roles(self):
        postgres = Mock()
        postgres.apply.return_value = (False, None)
        approvals = {sha: {"request": item} for sha, item in self.items.items()}
        policy = {
            "projects": {
                "legacyread": {
                    "catalog_scope": {
                        "project": "readers-dev",
                        "databases": ["source_data"],
                        "roles": ["reader_alpha", "reader_beta"],
                    }
                }
            }
        }
        states = reconcile(
            postgres,
            approvals,
            {},
            Mock(),
            policy=policy,
            now=datetime(2036, 1, 1, tzinfo=timezone.utc),
        )
        role_shas = {sha for sha, item in self.items.items() if item["kind"] == "role"}
        self.assertTrue(all(states[sha]["post"] == "NO_EFFECT" for sha in role_shas))
        self.assertTrue(
            all(call.args[0] not in role_shas for call in postgres.apply.call_args_list)
        )
        self.assertTrue(all(call.kwargs["retire"] for call in postgres.apply.call_args_list))

    def test_partial_role_batch_is_rejected_before_connection_or_secret_read(self):
        policy = {
            "projects": {
                "legacyread": {
                    "catalog_scope": {
                        "project": "readers-dev",
                        "databases": ["source_data"],
                        "roles": ["reader_alpha", "reader_beta"],
                    }
                }
            }
        }
        with patch("scripts.pgmanager.reconcile.Postgres") as connect:
            with self.assertRaises(Invalid):
                reconcile_and_report(
                    Mock(),
                    policy,
                    {digest(self.role): {"request": self.role}},
                    {},
                    Mock(),
                    "a" * 40,
                )
        connect.assert_not_called()

    def test_create_reader_routes_reference_locks_to_source_through_control_commit(self):
        value = self.postgres()
        control = value.control
        source = MagicMock()
        events = []

        @contextmanager
        def transaction(label):
            events.append(label + " begin")
            try:
                yield
            except BaseException:
                events.append(label + " rollback")
                raise
            else:
                events.append(label + " commit")

        @contextmanager
        def connect(name, *, readonly=False):
            self.assertEqual(name, "source_data")
            self.assertTrue(readonly)
            events.append("source connection begin")
            try:
                yield source
            finally:
                events.append("source connection end")

        control.transaction.side_effect = lambda: transaction("control")
        source.transaction.side_effect = lambda: transaction("source RO")
        value.connect = Mock(side_effect=connect)
        value.preflight_references = Mock()
        value._ensure_control = Mock()

        def one(db, query, *params):
            self.assertIs(db, control)
            if query == "SELECT current_database()":
                return ("control_database",)
            if query.startswith("SELECT oid,retired"):
                return None
            raise AssertionError("Unexpected control query: " + query)

        def reference(db, parent, system_identifier, **kwargs):
            self.assertIs(db, source)
            self.assertTrue(kwargs["require_read_only"])
            events.append("reference observed")
            return parent["spec"]["reference"]["oid"]

        def lock(db, template, *parts):
            self.assertIs(db, source)
            self.assertIn("ACCESS SHARE", template)
            events.append("source view locked")

        audits = []

        def audience(db, connection, items, **kwargs):
            self.assertIs(db, control)
            self.assertFalse(kwargs["require_read_only"])
            with connection("source_data") as target:
                self.assertIs(target, source)
            audits.append(kwargs["pending_roles"])

        with (
            patch("scripts.pgmanager.postgres.one", side_effect=one),
            patch("scripts.pgmanager.postgres.observe_reference", side_effect=reference),
            patch("scripts.pgmanager.postgres.command", side_effect=lock),
            patch("scripts.pgmanager.postgres.check_reference_audience", side_effect=audience),
            patch("scripts.pgmanager.postgres.observe", side_effect=[(None, False), (700, True)]),
            patch("scripts.pgmanager.postgres.mutate") as mutate,
        ):
            self.assertEqual(value.apply(digest(self.role), self.role, self.items), (True, 700))
        self.assertEqual(value.connect.call_count, 1)
        mutate.assert_called_once_with(control, self.role, retire=False)
        self.assertEqual(audits, [frozenset(), {self.role["spec"]["name"]}])
        self.assertIn("source view locked", events)
        self.assertLess(events.index("control commit"), events.index("source RO commit"))
        self.assertLess(events.index("source RO commit"), events.index("source connection end"))

    def test_connect_retirement_ignores_only_held_reference_observer_pid(self):
        item = next(
            v
            for v in self.items.values()
            if v["kind"] == "access" and v["spec"]["privilege"] == "CONNECT"
        )
        for literal_reader_session, other_session, expected in (
            (False, False, True),  # only our held reference observer remains
            (True, False, False),  # a real reader must still block
            (False, True, False),  # another admin, even with same app name, must block
        ):
            captured = []

            def one(db, query, *params):
                captured.append((query, params))
                if "usename=%s" in query:
                    return (literal_reader_session,)
                self.assertIn("pid IS DISTINCT FROM %s::integer", query)
                self.assertNotIn("application_name", query)
                self.assertNotIn("rolsuper", query)
                self.assertEqual(params, ("source_data", 12345, item["spec"]["grantee"]))
                return (other_session,)

            with (
                self.subTest(real_reader=literal_reader_session, other=other_session),
                patch("scripts.pgmanager.postgres.access_state", return_value=(400, [], False)),
                patch("scripts.pgmanager.postgres.one", side_effect=one),
            ):
                self.assertEqual(
                    observe(Mock(), item, self.items, retired=True, reference_observer_pid=12345),
                    (400, expected),
                )
            self.assertTrue(captured)

    def test_no_observer_pid_never_filters_another_session(self):
        item = next(
            v
            for v in self.items.values()
            if v["kind"] == "access" and v["spec"]["privilege"] == "CONNECT"
        )
        with (
            patch("scripts.pgmanager.postgres.access_state", return_value=(400, [], False)),
            patch("scripts.pgmanager.postgres.one", side_effect=[(False,), (True,)]) as one,
        ):
            self.assertEqual(observe(Mock(), item, self.items, retired=True), (400, False))
        self.assertIsNone(one.call_args.args[-2])
