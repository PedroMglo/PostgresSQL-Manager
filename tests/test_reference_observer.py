import copy
import hashlib
import unittest
from unittest.mock import Mock, patch

from scripts.pgmanager.contracts import digest, reference_system_identifier_sha256
from scripts.pgmanager.postgres import Blocked, Drift
from scripts.pgmanager.references import (
    _check_objects,
    check_reference_audience,
    observe_reference,
)


def reference(kind="database"):
    identity = {
        "system_identifier_sha256": reference_system_identifier_sha256("1234567890"),
        "oid": 101,
        "owner": "existing_owner",
        "owner_oid": 10,
    }
    spec = {"name": "existing_database", "reference": identity}
    if kind == "schema":
        identity["oid"] = 202
        identity["views"] = [
            {
                "name": "approved_view",
                "oid": 303,
                "owner": "existing_owner",
                "owner_oid": 10,
                "definition_sha256": hashlib.sha256(b"SELECT 1;").hexdigest(),
                "options": [],
                "columns": [{"name": "value", "type": "integer"}],
            }
        ]
        spec = {"database": "existing_database", "schema": "existing_schema", "reference": identity}
    return {
        "kind": kind,
        "operation": "reference",
        "expires_at": "2099-01-01T00:00:00Z",
        "spec": spec,
    }


def database(rows):
    db = Mock()
    cursors = []
    for row in rows:
        cursor = Mock()
        cursor.fetchone.return_value = row
        cursors.append(cursor)
    db.execute.side_effect = cursors
    return db


class ReferenceObservation(unittest.TestCase):
    def test_reference_identity_uses_raw_text_hash_not_json_digest(self):
        item = reference()
        self.assertEqual(
            item["spec"]["reference"]["system_identifier_sha256"],
            hashlib.sha256(b"1234567890").hexdigest(),
        )
        self.assertNotEqual(
            item["spec"]["reference"]["system_identifier_sha256"], digest("1234567890")
        )
        item["spec"]["reference"]["system_identifier_sha256"] = digest("1234567890")
        with self.assertRaises(Drift):
            observe_reference(database([("on",), ("1234567890",)]), item, "1234567890")

    def test_existing_database_is_observed_without_any_write(self):
        db = database([("on",), ("1234567890",), (101, 10, "existing_owner", True)])
        self.assertEqual(observe_reference(db, reference(), "1234567890"), 101)
        self.assertTrue(
            all(call.args[0].strip().startswith("SELECT") for call in db.execute.call_args_list)
        )
        db.transaction.assert_not_called()

    def test_pure_reference_refuses_read_write_connection(self):
        db = database([("off",)])
        with self.assertRaises(Blocked):
            observe_reference(db, reference(), "1234567890")
        self.assertEqual(db.execute.call_count, 1)

    def test_grant_revalidation_can_use_authorized_transaction(self):
        db = database([("1234567890",), (101, 10, "existing_owner", True)])
        self.assertEqual(
            observe_reference(db, reference(), "1234567890", require_read_only=False), 101
        )
        self.assertTrue(
            all(c.args[0].strip().startswith("SELECT") for c in db.execute.call_args_list)
        )

    def test_wrong_instance_oid_owner_or_availability_refused(self):
        for state in (
            (999, 10, "existing_owner", True),
            (101, 11, "existing_owner", True),
            (101, 10, "another_owner", True),
            (101, 10, "existing_owner", False),
            None,
        ):
            with self.subTest(state=state), self.assertRaises(Drift):
                observe_reference(
                    database([("on",), ("1234567890",), state]),
                    reference(),
                    "1234567890",
                )
        with self.assertRaises(Drift):
            observe_reference(database([("on",), ("9876543210",)]), reference(), "1234567890")

    def test_expired_or_missing_deadline_does_not_query(self):
        for expiry in (None, "2000-01-01T00:00:00Z", "2099-01-01T00:00:00", "invalid"):
            value = reference()
            if expiry is None:
                del value["expires_at"]
            else:
                value["expires_at"] = expiry
            db = Mock()
            with self.subTest(expiry=expiry), self.assertRaises(Blocked):
                observe_reference(db, value, "1234567890")
            db.execute.assert_not_called()

    def test_expired_reference_can_only_be_physically_rechecked_for_withdrawal(self):
        value = reference()
        value["expires_at"] = "2000-01-01T00:00:00Z"
        db = database([("on",), ("1234567890",), (101, 10, "existing_owner", True)])
        self.assertEqual(observe_reference(db, value, "1234567890", allow_expired=True), 101)
        value["expires_at"] = "2000-01-01T00:00:00"
        with self.assertRaises(Blocked):
            observe_reference(Mock(), value, "1234567890", allow_expired=True)

    def test_schema_view_definition_and_columns_exact(self):
        one_rows = [
            ("on",),
            ("1234567890",),
            ("existing_database",),
            (202, 10, "existing_owner"),
            (303, "v", 10, "existing_owner", "SELECT 1;", []),
        ]
        db = database(one_rows)
        last = Mock()
        last.fetchall.return_value = [("value", "integer")]
        db.execute.side_effect = [*db.execute.side_effect, last]
        self.assertEqual(observe_reference(db, reference("schema"), "1234567890"), 202)
        self.assertTrue(
            all(c.args[0].strip().startswith("SELECT") for c in db.execute.call_args_list)
        )

    def test_view_kind_oid_owner_definition_and_columns_drift(self):
        original = reference("schema")
        for field, value in (
            ("oid", 999),
            ("owner_oid", 11),
            ("owner", "other_owner"),
            ("definition_sha256", "0" * 64),
            ("columns", [{"name": "other", "type": "integer"}]),
        ):
            item = copy.deepcopy(original)
            item["spec"]["reference"]["views"][0][field] = value
            rows = [
                ("on",),
                ("1234567890",),
                ("existing_database",),
                (202, 10, "existing_owner"),
                (303, "v", 10, "existing_owner", "SELECT 1;", []),
            ]
            db = database(rows)
            column_cursor = Mock()
            column_cursor.fetchall.return_value = [("value", "integer")]
            db.execute.side_effect = [*db.execute.side_effect, column_cursor]
            with self.subTest(field=field), self.assertRaises(Drift):
                observe_reference(db, item, "1234567890")

    def test_view_options_are_pinned_despite_identical_owner_definition_columns(self):
        for expected, actual in (
            ([], ["security_invoker=true"]),
            ([], ["security_barrier=true"]),
            (["security_barrier=true"], ["security_barrier=false"]),
            (["check_option=local"], ["check_option=cascaded"]),
            (["security_invoker=false"], []),
            ([], None),
        ):
            item = reference("schema")
            item["spec"]["reference"]["views"][0]["options"] = expected
            db = database(
                [
                    ("on",),
                    ("1234567890",),
                    ("existing_database",),
                    (202, 10, "existing_owner"),
                    (303, "v", 10, "existing_owner", "SELECT 1;", actual),
                ]
            )
            with self.subTest(expected=expected, actual=actual), self.assertRaises(Drift):
                observe_reference(db, item, "1234567890")

    def test_view_options_compare_canonical_order(self):
        item = reference("schema")
        item["spec"]["reference"]["views"][0]["options"] = [
            "security_barrier=true",
            "security_invoker=false",
        ]
        db = database(
            [
                ("on",),
                ("1234567890",),
                ("existing_database",),
                (202, 10, "existing_owner"),
                (
                    303,
                    "v",
                    10,
                    "existing_owner",
                    "SELECT 1;",
                    ["security_invoker=false", "security_barrier=true"],
                ),
            ]
        )
        columns = Mock()
        columns.fetchall.return_value = [("value", "integer")]
        db.execute.side_effect = [*db.execute.side_effect, columns]
        self.assertEqual(observe_reference(db, item, "1234567890"), 202)
        sql = " ".join(c.args[0] for c in db.execute.call_args_list)
        self.assertIn("coalesce(c.reloptions,ARRAY[]::text[])", sql)
        self.assertTrue(
            all(c.args[0].strip().startswith("SELECT") for c in db.execute.call_args_list)
        )


def audience_items():
    return {
        "parent": reference(),
        "role": {
            "kind": "role",
            "operation": "create",
            "spec": {"name": "fixture_reader", "login": True, "connection_limit": 2},
        },
        "grant": {
            "kind": "access",
            "spec": {
                "target": "database",
                "database": "existing_database",
                "grantee": "fixture_reader",
                "privilege": "CONNECT",
            },
        },
    }


class ReferenceAudience(unittest.TestCase):
    def test_pending_login_visibility_only_limits_remote_object_checks(self):
        for visible, expected in ((None, None), ((404,), 404)):
            control = database(
                [
                    ("off", "1234567890"),
                    (404, False, False, False, False, False, True, 2),
                    (False,),
                ]
            )
            rows, privilege = Mock(), Mock()
            rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
            privilege.fetchone.return_value = (True, False, False, False, False, False)
            control.execute.side_effect = [*control.execute.side_effect, rows, privilege]
            db = database([("on",), ("1234567890",), ("existing_database",), visible])
            context = Mock()
            context.__enter__ = Mock(return_value=db)
            context.__exit__ = Mock(return_value=False)
            with (
                self.subTest(visible=visible),
                patch("scripts.pgmanager.references._check_objects") as check,
            ):
                check_reference_audience(
                    control,
                    Mock(return_value=context),
                    audience_items(),
                    require_read_only=False,
                    pending_roles=frozenset({"fixture_reader"}),
                )
            check.assert_called_once_with(db, expected, set(), set())
            database_check = next(
                c for c in control.execute.call_args_list if "has_database_privilege" in c.args[0]
            )
            self.assertEqual(database_check.args[1], (404, 101) * 6)

    def test_pending_identity_oid_difference_is_not_treated_as_public(self):
        control = database(
            [
                ("off", "1234567890"),
                (404, False, False, False, False, False, True, 2),
                (False,),
            ]
        )
        rows, privilege = Mock(), Mock()
        rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
        privilege.fetchone.return_value = (True, False, False, False, False, False)
        control.execute.side_effect = [*control.execute.side_effect, rows, privilege]
        db = database([("on",), ("1234567890",), ("existing_database",), (999,)])
        context = Mock()
        context.__enter__ = Mock(return_value=db)
        context.__exit__ = Mock(return_value=False)
        with (
            patch("scripts.pgmanager.references._check_objects") as check,
            self.assertRaises(Drift),
        ):
            check_reference_audience(
                control,
                Mock(return_value=context),
                audience_items(),
                require_read_only=False,
                pending_roles={"fixture_reader"},
            )
        check.assert_not_called()

    def test_pending_names_require_executor_create_login_scope_and_rw_mode(self):
        for pending, read_only in (
            ({"unknown"}, False),
            (["fixture_reader"], False),
            ({"fixture_reader"}, True),
        ):
            control = database([("off", "1234567890")])
            with self.subTest(pending=pending), self.assertRaises(Blocked):
                check_reference_audience(
                    control,
                    Mock(),
                    audience_items(),
                    require_read_only=read_only,
                    pending_roles=pending,
                )
        for defect in ("operation", "login", "missing-control-role"):
            items = audience_items()
            if defect == "operation":
                items["role"]["operation"] = "not-create"
            elif defect == "login":
                items["role"]["spec"]["login"] = False
            control = database([("off", "1234567890"), None])
            with self.subTest(defect=defect), self.assertRaises(Blocked):
                check_reference_audience(
                    control,
                    Mock(),
                    items,
                    require_read_only=False,
                    pending_roles={"fixture_reader"},
                )

    def test_pending_login_does_not_skip_control_flags_or_database_create(self):
        for superuser, create in ((True, False), (False, True)):
            control = database(
                [
                    ("off", "1234567890"),
                    (404, superuser, False, False, False, False, True, 2),
                    (False,),
                ]
            )
            rows, privilege = Mock(), Mock()
            rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
            privilege.fetchone.return_value = (True, False, False, False, create, False)
            control.execute.side_effect = [*control.execute.side_effect, rows, privilege]
            connect = Mock()
            with self.subTest(superuser=superuser, create=create), self.assertRaises(Blocked):
                check_reference_audience(
                    control,
                    connect,
                    audience_items(),
                    require_read_only=False,
                    pending_roles={"fixture_reader"},
                )
            connect.assert_not_called()

    def test_candidate_login_requires_decided_finite_cap_before_any_effect(self):
        for limit in (None, -1, 0, True, 501):
            items = audience_items()
            if limit is None:
                del items["role"]["spec"]["connection_limit"]
            else:
                items["role"]["spec"]["connection_limit"] = limit
            control = database([("on", "1234567890")])
            with self.subTest(limit=limit), self.assertRaises(Blocked):
                check_reference_audience(control, Mock(), items)
            self.assertEqual(control.execute.call_count, 1)

    def test_login_is_audited_before_first_explicit_access_grant(self):
        items = audience_items()
        del items["grant"]
        control = database([("on", "1234567890"), None])
        rows = Mock()
        rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
        control.execute.side_effect = [*control.execute.side_effect, rows]
        with self.assertRaises(Blocked):
            check_reference_audience(control, Mock(), items)

    def test_public_database_create_blocks_even_when_login_absent(self):
        control = database([("on", "1234567890"), None])
        cursor = Mock()
        cursor.fetchall.return_value = [(101, "existing_database", True, False, True)]
        control.execute.side_effect = [*control.execute.side_effect, cursor]
        connect = Mock()
        with self.assertRaises(Blocked):
            check_reference_audience(control, connect, audience_items())
        connect.assert_not_called()

    def test_effective_database_create_and_grant_option_block_existing_login(self):
        for state in (
            (True, False, False, False, True, False),
            (True, False, False, False, True, True),
            (True, False, True, False, False, False),
        ):
            control = database(
                [
                    ("on", "1234567890"),
                    (404, False, False, False, False, False, True, 2),
                    (False,),
                ]
            )
            rows, privilege = Mock(), Mock()
            rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
            privilege.fetchone.return_value = state
            control.execute.side_effect = [*control.execute.side_effect, rows, privilege]
            connect = Mock()
            with self.subTest(state=state), self.assertRaises(Blocked):
                check_reference_audience(control, connect, audience_items())
            connect.assert_not_called()
            self.assertTrue(
                all(c.args[0].strip().startswith("SELECT") for c in control.execute.call_args_list)
            )

    def test_audience_control_identity_is_rechecked_before_inspecting_roles(self):
        for identity in (("off", "1234567890"), ("on", "9876543210")):
            control = database([identity])
            with self.subTest(identity=identity), self.assertRaises((Blocked, Drift)):
                check_reference_audience(control, Mock(), audience_items())
            self.assertEqual(control.execute.call_count, 1)

    def test_approved_grant_audit_can_recheck_in_read_write_transaction(self):
        control = database([("off", "1234567890"), None])
        rows = Mock()
        rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
        control.execute.side_effect = [*control.execute.side_effect, rows]
        db = database([("off",), ("1234567890",), ("existing_database",)])
        context = Mock()
        context.__enter__ = Mock(return_value=db)
        context.__exit__ = Mock(return_value=False)
        with patch("scripts.pgmanager.references._check_objects"):
            check_reference_audience(
                control, Mock(return_value=context), audience_items(), require_read_only=False
            )
        self.assertTrue(
            all(
                c.args[0].strip().startswith("SELECT")
                for c in control.execute.call_args_list + db.execute.call_args_list
            )
        )
        with self.assertRaises(Drift):
            check_reference_audience(
                database([("off", "9876543210")]),
                Mock(),
                audience_items(),
                require_read_only=False,
            )

    def test_public_temp_and_other_database_connect_block_before_connection(self):
        for name, public_connect, public_temp in (
            ("existing_database", True, True),
            ("unapproved_database", True, False),
        ):
            db = database([("on", "1234567890"), None])
            rows = Mock()
            rows.fetchall.return_value = [
                (101, "existing_database", True, False, False),
                (102, name, public_connect, public_temp, False),
            ]
            db.execute.side_effect = [*db.execute.side_effect, rows]
            connect = Mock()
            with self.subTest(name=name), self.assertRaises(Blocked):
                check_reference_audience(db, connect, audience_items())
            connect.assert_not_called()

    def test_clean_public_audience_passes_and_checks_actual_target_identity(self):
        control = database([("on", "1234567890"), None])
        rows = Mock()
        rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
        control.execute.side_effect = [*control.execute.side_effect, rows]
        db = database([("on",), ("1234567890",), ("existing_database",)])
        context = Mock()
        context.__enter__ = Mock(return_value=db)
        context.__exit__ = Mock(return_value=False)
        connect = Mock(return_value=context)
        with patch("scripts.pgmanager.references._check_objects") as check:
            check_reference_audience(control, connect, audience_items())
        connect.assert_called_once_with("existing_database")
        check.assert_called_once_with(db, None, set(), set())
        self.assertTrue(
            all(
                c.args[0].strip().startswith("SELECT")
                for c in control.execute.call_args_list + db.execute.call_args_list
            )
        )

    def test_audience_target_swapped_after_parent_observation_refuses(self):
        control = database([("on", "1234567890"), None])
        rows = Mock()
        rows.fetchall.return_value = [(101, "existing_database", True, False, False)]
        control.execute.side_effect = [*control.execute.side_effect, rows]
        db = database([("on",), ("9876543210",)])
        context = Mock()
        context.__enter__ = Mock(return_value=db)
        context.__exit__ = Mock(return_value=False)
        with self.assertRaises(Drift):
            check_reference_audience(control, Mock(return_value=context), audience_items())

    def test_membership_is_not_masked_by_narrow_direct_grants(self):
        db = database(
            [("on", "1234567890"), (404, False, False, False, False, False, True, 2), (True,)]
        )
        with self.assertRaises(Blocked):
            check_reference_audience(db, Mock(), audience_items())

    def test_allowed_view_cannot_have_dml(self):
        db = Mock()
        with (
            patch(
                "scripts.pgmanager.references._all",
                side_effect=[[], [(303, "existing_schema", "approved_view", "v")]],
            ),
            patch("scripts.pgmanager.references._privileges", return_value={"SELECT", "UPDATE"}),
            self.assertRaises(Blocked),
        ):
            _check_objects(db, 404, {"existing_schema"}, {("existing_schema", "approved_view")})

    def test_unlisted_schema_public_usage_is_not_silently_removed(self):
        db = Mock()
        with (
            patch("scripts.pgmanager.references._all", return_value=[(505, "public")]),
            patch("scripts.pgmanager.references._privileges", return_value={"USAGE"}),
            self.assertRaises(Blocked),
        ):
            _check_objects(db, None, {"existing_schema"}, set())
        db.execute.assert_not_called()

    def test_security_invoker_function_execute_is_also_outside_closed_allowlist(self):
        db = Mock()
        with (
            patch("scripts.pgmanager.references._all", side_effect=[[], [], [(606,)]]) as all_rows,
            patch(
                "scripts.pgmanager.references._privileges", return_value={"EXECUTE"}
            ) as privileges,
            self.assertRaises(Blocked),
        ):
            _check_objects(db, None, set(), set())
        self.assertNotIn("prosecdef", all_rows.call_args_list[-1].args[1])
        privileges.assert_called_once_with(db, None, 606, "function")


if __name__ == "__main__":
    unittest.main()
