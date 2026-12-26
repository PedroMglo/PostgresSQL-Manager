import os
import tempfile
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from scripts.pgmanager.contracts import Invalid, digest
from scripts.pgmanager.postgres import Blocked

from scripts.pgmanager import github, sealed_reporting

FIRST_SHA = "1" * 64
SECOND_SHA = "2" * 64
SNAPSHOT = "a" * 40
AUTHORITY = {"repository": "example/authority", "instance": "mesh-prd", "environment": "prd"}
INSTANCE = {"id": "mesh-prd", "environment": "prd", "major": 18, "system_identifier": "1000"}
NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
OFFSET = "2027-12-25T21:18:28.853188+01:00"
EXPIRY = "2027-12-25T20:18:28.853188Z"
REFERENCE = {
    "project": "testsource",
    "id": "database_reference",
    "kind": "database",
    "operation": "reference",
    "depends_on": [],
    "spec": {"name": "source_domain", "reference": {"metadata": "example"}},
    "expires_at": OFFSET,
}
ACCESS = {
    "project": "testsource",
    "id": "read_connect",
    "kind": "access",
    "operation": "grant",
    "depends_on": [FIRST_SHA],
    "spec": {
        "target": "database",
        "database": "source_domain",
        "grantee": "source_reader",
        "privilege": "CONNECT",
    },
}


def approvals():
    return {
        FIRST_SHA: {
            "request": REFERENCE,
            "request_sha256": FIRST_SHA,
            "issue": 8,
            "pr": 4,
            "merge_commit": "b" * 40,
        },
        SECOND_SHA: {
            "request": ACCESS,
            "request_sha256": SECOND_SHA,
            "issue": 9,
            "pr": 4,
            "merge_commit": "b" * 40,
        },
    }


class SealedReporting(unittest.TestCase):
    def test_receipt_expiry_preserves_reference_and_inherited_instant(self):
        prepared = sealed_reporting.prepare_payloads(
            approvals(), [FIRST_SHA, SECOND_SHA], AUTHORITY, SNAPSHOT, "9", INSTANCE, NOW
        )
        self.assertEqual(prepared[FIRST_SHA]["expires_at"], EXPIRY)
        self.assertEqual(prepared[SECOND_SHA]["expires_at"], EXPIRY)
        self.assertEqual(
            prepared[FIRST_SHA]["resource"]["reference_sha256"],
            digest(REFERENCE["spec"]["reference"]),
        )
        self.assertEqual(prepared[SECOND_SHA]["decision_pr"], 4)
        self.assertEqual(prepared[SECOND_SHA]["manager_commit"], SNAPSHOT)
        self.assertEqual(REFERENCE["expires_at"], OFFSET)
        with self.assertRaisesRegex(Blocked, "expirou"):
            sealed_reporting.prepare_payloads(
                approvals(),
                [FIRST_SHA, SECOND_SHA],
                AUTHORITY,
                SNAPSHOT,
                "9",
                INSTANCE,
                datetime.fromisoformat(EXPIRY),
            )

    def test_readonly_connection_checks_caps_role_and_ledger_without_creation(self):
        connected = MagicMock()
        db = connected.__enter__.return_value
        with (
            patch.object(sealed_reporting.psycopg, "connect", return_value=connected) as connect,
            patch.object(sealed_reporting, "secure_transport", return_value=True),
            patch.object(
                sealed_reporting,
                "confirm_instance",
                return_value={"standby": False, "role": "admin"},
            ),
            patch.object(
                sealed_reporting, "one", side_effect=[(True, True), (5, -1), (True, True), (6, -1)]
            ),
            patch.object(sealed_reporting.Postgres, "initialize") as initialize,
        ):
            with sealed_reporting.read_database(
                "host=/run/postgresql",
                "postgres",
                INSTANCE,
                "admin",
                {"oid": 5, "connection_limit": -1},
            ):
                initialize.assert_called_once_with(db, stages=True, create=False)
            options = connect.call_args.kwargs
            self.assertIn("default_transaction_read_only=on", options["options"])
            db.execute.assert_called_once_with(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
            )
            with self.assertRaisesRegex(Blocked, "OID"):
                with sealed_reporting.read_database(
                    "host=/run/postgresql",
                    "postgres",
                    INSTANCE,
                    "admin",
                    {"oid": 5, "connection_limit": -1},
                ):
                    self.fail("A ligação com OID divergente foi disponibilizada")
            self.assertEqual(initialize.call_count, 1)

    def test_control_session_lock_precedes_observation_transaction(self):
        connected = MagicMock()
        db = connected.__enter__.return_value
        acquired = Mock()
        acquired.fetchone.return_value = {"acquired": True}
        db.execute.side_effect = [acquired, None]
        with (
            patch.object(sealed_reporting.psycopg, "connect", return_value=connected),
            patch.object(sealed_reporting, "secure_transport", return_value=True),
            patch.object(
                sealed_reporting,
                "confirm_instance",
                return_value={"standby": False, "role": "admin"},
            ) as identity,
            patch.object(sealed_reporting, "one", side_effect=[(True, True), (5, -1)]),
            patch.object(sealed_reporting.Postgres, "initialize") as ledger,
        ):
            timeline = Mock()
            timeline.attach_mock(db.execute, "execute")
            timeline.attach_mock(db.transaction, "transaction")
            timeline.attach_mock(identity, "identity")
            timeline.attach_mock(ledger, "ledger")
            with sealed_reporting.read_database(
                "host=/socket",
                "postgres",
                INSTANCE,
                "admin",
                {"oid": 5, "connection_limit": -1},
                control_lock=True,
            ):
                steps = [
                    call
                    for call in timeline.mock_calls
                    if call[0] in {"execute", "transaction", "identity", "ledger"}
                ]
            self.assertEqual(
                [step[0] for step in steps],
                [
                    "execute",
                    "transaction",
                    "execute",
                    "identity",
                    "ledger",
                ],
            )
            self.assertEqual(
                steps[0].args,
                ("SELECT pg_try_advisory_lock(%s) AS acquired", (sealed_reporting.LOCK,)),
            )
            connected.__exit__.assert_called_once()

    def test_busy_control_lock_never_starts_a_snapshot_or_checks_a_ledger(self):
        connected = MagicMock()
        db = connected.__enter__.return_value
        db.execute.return_value.fetchone.return_value = {"acquired": False}
        with (
            patch.object(sealed_reporting.psycopg, "connect", return_value=connected),
            patch.object(sealed_reporting, "secure_transport", return_value=True),
            patch.object(sealed_reporting, "confirm_instance") as identity,
            patch.object(sealed_reporting.Postgres, "initialize") as ledger,
            self.assertRaisesRegex(Blocked, "lock"),
        ):
            with sealed_reporting.read_database(
                "host=/socket",
                "postgres",
                INSTANCE,
                "admin",
                {"oid": 5, "connection_limit": -1},
                control_lock=True,
            ):
                self.fail("Um lock ocupado não pode produzir um snapshot")
        db.transaction.assert_not_called()
        identity.assert_not_called()
        ledger.assert_not_called()
        connected.__exit__.assert_called_once()

    def test_reference_relation_locks_precede_the_first_snapshot_query(self):
        connected = MagicMock()
        db = connected.__enter__.return_value
        with (
            patch.object(sealed_reporting.psycopg, "connect", return_value=connected),
            patch.object(sealed_reporting, "secure_transport", return_value=True),
            patch.object(
                sealed_reporting,
                "confirm_instance",
                return_value={"standby": False, "role": "admin"},
            ) as identity,
            patch.object(sealed_reporting, "one", side_effect=[(True, True), (8, -1)]),
            patch.object(sealed_reporting, "command") as lock,
            patch.object(sealed_reporting.Postgres, "initialize"),
        ):
            timeline = Mock()
            timeline.attach_mock(db.execute, "execute")
            timeline.attach_mock(lock, "lock")
            timeline.attach_mock(identity, "identity")
            with sealed_reporting.read_database(
                "host=/socket",
                "source_domain",
                INSTANCE,
                "admin",
                {"oid": 8, "connection_limit": -1},
                reference_views=[("domain", "view_one"), ("domain", "view_two")],
            ):
                pass
            self.assertEqual(
                [call[0] for call in timeline.mock_calls], ["execute", "lock", "lock", "identity"]
            )
            self.assertEqual(
                [call.args[1] for call in lock.call_args_list],
                ["LOCK TABLE {} IN ACCESS SHARE MODE NOWAIT"] * 2,
            )

    def test_existing_effect_must_be_active_at_both_ledger_and_live_oid(self):
        control = Mock()
        instance = {"system_identifier": "1000"}
        for row, live in (((7, True), 7), ((8, False), 7), (None, 7), ((7, False), 8)):
            with (
                self.subTest(row=row, live=live),
                patch.object(sealed_reporting, "one", return_value=row),
                patch.object(sealed_reporting, "observe", return_value=(live, True)),
                self.assertRaises(Blocked),
            ):
                sealed_reporting.observe_approval(
                    control, control, ACCESS, {SECOND_SHA: ACCESS}, SECOND_SHA, instance, 7
                )
        with (
            patch.object(sealed_reporting, "one", return_value=None),
            patch.object(sealed_reporting, "observe_reference", return_value=8) as reference,
        ):
            self.assertEqual(
                sealed_reporting.observe_approval(
                    control, control, REFERENCE, {FIRST_SHA: REFERENCE}, FIRST_SHA, instance, 8
                ),
                8,
            )
            reference.assert_called_once_with(control, REFERENCE, "1000")

    def test_scope_and_prepared_transactions_block_before_observing_objects(self):
        proof = {
            "oids": {FIRST_SHA: 8, SECOND_SHA: 8},
            "databases": {
                "postgres": {"oid": 5, "connection_limit": -1},
                "source_domain": {"oid": 8, "connection_limit": -1},
            },
        }
        items = {FIRST_SHA: REFERENCE, SECOND_SHA: ACCESS}
        with (
            ExitStack() as stack,
            patch.object(sealed_reporting, "read_database", return_value=MagicMock()) as reader,
            patch.object(sealed_reporting, "one", return_value=(True,)),
            patch.object(sealed_reporting, "observe_approval") as observe,
        ):
            with self.assertRaisesRegex(Blocked, "transações preparadas"):
                sealed_reporting.observe_batch(stack, "host=/socket", INSTANCE, None, items, proof)
            self.assertEqual(reader.call_count, 1)
            self.assertTrue(reader.call_args.kwargs["control_lock"])
            observe.assert_not_called()
        with (
            ExitStack() as stack,
            patch.object(sealed_reporting, "read_database") as reader,
            self.assertRaisesRegex(Invalid, "precisamente"),
        ):
            sealed_reporting.observe_batch(
                stack, "host=/socket", INSTANCE, None, items, proof | {"oids": {}}
            )
            reader.assert_not_called()

    def test_report_publishes_receipt_before_labels_and_refuses_conflict(self):
        api = Mock()
        issue = {"state": "open", "number": 8, "labels": [{"name": "pg-state:AWAITING_APPROVAL"}]}
        value = {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}
        with patch.object(github, "assert_ticket"), patch.object(github, "apply_labels") as labels:
            api.get.return_value = issue
            api.pages.return_value = []
            labels.return_value = issue
            timeline = Mock()
            timeline.attach_mock(api.send, "send")
            timeline.attach_mock(labels, "labels")
            github.report(
                api, AUTHORITY, approvals()[FIRST_SHA], value, {"example": 1}, receipt_first=True
            )
            self.assertEqual([call[0] for call in timeline.mock_calls], ["send", "labels", "send"])
            self.assertEqual(api.send.call_args_list[0].args[0], "POST")
            self.assertEqual(
                api.send.call_args_list[-1].args[2],
                {"state": "closed", "state_reason": "completed"},
            )
            api.send.reset_mock()
            labels.reset_mock()
            api.pages.return_value = [
                {
                    "id": 40,
                    "user": {"login": github.BOT},
                    "body": f"<!-- postgres-status:v1 {FIRST_SHA} -->\nold",
                }
            ]
            with self.assertRaisesRegex(Invalid, "outro relatório"):
                github.report(
                    api,
                    AUTHORITY,
                    approvals()[FIRST_SHA],
                    value,
                    {"example": 1},
                    receipt_first=True,
                )
            api.send.assert_not_called()
            labels.assert_not_called()

    def test_every_receipt_is_signed_and_persisted_before_any_publication(self):
        order = [FIRST_SHA, SECOND_SHA]
        api = Mock()
        observed = Mock()
        with tempfile.TemporaryDirectory() as area:
            with (
                patch.dict(
                    os.environ,
                    {"PGMANAGER_SEALED_REPORT_STATE": area, "PGMANAGER_DSN": "host=/socket"},
                ),
                patch.object(sealed_reporting, "job_guard", return_value=("private", "12", Mock())),
                patch.object(sealed_reporting, "incident_evidence", return_value={}),
                patch.object(
                    sealed_reporting,
                    "qualify_sealed_provisioning",
                    return_value=(approvals(), {}, order, None),
                ),
                patch.object(
                    sealed_reporting, "Catalog", return_value=Mock(get=Mock(return_value=INSTANCE))
                ),
                patch.object(
                    sealed_reporting, "private_input", return_value=Path("/private/input")
                ),
                patch.object(sealed_reporting, "read", return_value={}),
                patch.object(sealed_reporting, "require_waiting"),
                patch.object(sealed_reporting, "observe_batch", observed),
                patch.object(sealed_reporting, "sign") as sign,
                patch.object(sealed_reporting, "persist_batch") as persist,
                patch.object(sealed_reporting, "report") as publish,
            ):
                timeline = Mock()
                timeline.attach_mock(sign, "sign")
                timeline.attach_mock(persist, "persist")
                timeline.attach_mock(publish, "publish")
                args = (
                    api,
                    AUTHORITY,
                    Path("/private/manifest"),
                    SNAPSHOT,
                    "c" * 64,
                    Path("/private/incident"),
                    "d" * 64,
                )
                sign.side_effect = [{"first": 1}, Invalid("segunda assinatura inválida")]
                with self.assertRaisesRegex(Invalid, "segunda"):
                    sealed_reporting.report_sealed_provisioning(*args)
                self.assertEqual([call[0] for call in timeline.mock_calls], ["sign", "sign"])
                timeline.reset_mock()
                sign.side_effect = [{"first": 1}, {"second": 1}]
                value = sealed_reporting.report_sealed_provisioning(*args)
                self.assertEqual(value["verified"], 2)
                self.assertEqual(
                    [call[0] for call in timeline.mock_calls],
                    ["sign", "sign", "persist", "publish", "publish"],
                )
                for call in publish.call_args_list:
                    self.assertTrue(call.kwargs["receipt_first"])
                self.assertEqual(observed.call_count, 2)

    def test_authentication_and_reporting_flags_fail_closed(self):
        api = Mock()
        target = Path("/private/manifest")
        with patch.dict(
            os.environ,
            {"PGMANAGER_ENABLED": "true", "PGMANAGER_SEALED_PROVISIONING_ENABLED": "true"},
            clear=True,
        ):
            with self.assertRaisesRegex(Blocked, "opt-in"):
                sealed_reporting.job_guard(api, AUTHORITY, SNAPSHOT, target, target)
            api.get.assert_not_called()
