"""Receipt serialization for timezone-aware reference deadlines; no database."""

import copy
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock

from scripts.pgmanager.contracts import Invalid, digest, validate
from scripts.pgmanager.receipts import payload, sign, verify, verify_signed_payload
from scripts.pgmanager.reconcile import reconcile
from test_reference_contracts import reference_catalog

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import catalog_scope, provisioning_requests


class ReferenceReceiptExpiryTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.area = tempfile.TemporaryDirectory(prefix="receipt-expiry-test-")
        cls.addClassCleanup(cls.area.cleanup)
        cls.key, cls.public = Path(cls.area.name) / "key", Path(cls.area.name) / "public"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", cls.key],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", cls.key, "-pubout", "-out", cls.public],
            check=True,
            capture_output=True,
        )

    def graph(self, deadline):
        value = reference_catalog()
        for collection in ("databases", "schemas"):
            value[collection][0]["expires_at"] = deadline
        catalog = Catalog(value)
        items = provisioning_requests(catalog, "readers-dev", "source-dev")
        policy = {
            "instance": "source-dev",
            "environment": "dev",
            "projects": {
                "legacyread": {"catalog_scope": catalog_scope(catalog, "readers-dev", "source-dev")}
            },
        }
        approvals = {
            sha: {"request": item, "merge_commit": "a" * 40, "pr": 1, "issue": index}
            for index, (sha, item) in enumerate(items.items(), 1)
        }
        native = Mock()
        native.apply.return_value = (False, 400)
        return items, policy, approvals, native

    def receipt(self, sha, approvals, state, policy, now):
        return payload(
            sha, approvals[sha], state, policy, "b" * 40, "42", now, system_identifier="1234"
        )

    def test_reference_and_transitive_receipts_sign_with_canonical_utc_deadline(self):
        canonical = "2027-12-25T20:18:28.853188Z"
        instant = datetime.fromisoformat(canonical)
        now = instant - timedelta(seconds=1)
        for deadline in (
            canonical,
            "2027-12-25T20:18:28.853188+00:00",
            "2027-12-25T21:48:28.853188+01:30",
            "2027-12-25T15:18:28.853188-05:00",
        ):
            with self.subTest(deadline=deadline):
                items, policy, approvals, native = self.graph(deadline)
                original = copy.deepcopy(items)
                states = reconcile(native, approvals, {}, lambda: None, now=now, policy=policy)
                self.assertEqual(len(states), 11)
                self.assertTrue(all(state["status"] == "VERIFIED" for state in states.values()))
                original_states = copy.deepcopy(states)
                for sha, item in items.items():
                    # Includes both references, LOGINs and CONNECT/USAGE/SELECT
                    # whose deadlines come from the reference dependency graph.
                    self.assertEqual(states[sha]["expires_at"], deadline)
                    proof = self.receipt(sha, approvals, states[sha], policy, now)
                    self.assertEqual(proof["expires_at"], canonical)
                    self.assertEqual(datetime.fromisoformat(proof["expires_at"]), instant)
                    self.assertEqual(
                        datetime.fromisoformat(proof["expires_at"]).microsecond, 853188
                    )
                    validate(proof, "receipt")
                    envelope = sign(self.key, proof)
                    self.assertEqual(verify_signed_payload(envelope, self.public), proof)
                    if item["kind"] == "access" and item["spec"]["privilege"] == "CONNECT":
                        binding = {
                            "version": 1,
                            "instance": "source-dev",
                            "project": "legacyread",
                            "scope": proof["scope"],
                            "request_sha256": sha,
                            "receipt_sha256": digest(envelope),
                            "resource": {
                                "database": item["spec"]["database"],
                                "role": item["spec"]["grantee"],
                                "credential_ref": "opaque",
                            },
                        }
                        self.assertEqual(
                            verify(
                                envelope,
                                self.public,
                                binding,
                                "b" * 40,
                                environment="dev",
                                now=instant - timedelta(microseconds=1),
                            ),
                            proof,
                        )
                        for expired in (instant, instant + timedelta(microseconds=1)):
                            with self.assertRaises(Invalid):
                                verify(
                                    envelope,
                                    self.public,
                                    binding,
                                    "b" * 40,
                                    environment="dev",
                                    now=expired,
                                )
                self.assertEqual(items, original)
                self.assertEqual(states, original_states)

    def test_expiry_withdrawal_and_deadline_fallback_keep_existing_semantics(self):
        deadline = "2027-12-25T20:18:28.853188+00:00"
        instant = datetime.fromisoformat(deadline)
        items, policy, approvals, native = self.graph(deadline)
        connect = next(
            sha
            for sha, item in items.items()
            if item["kind"] == "access" and item["spec"]["privilege"] == "CONNECT"
        )
        now = instant - timedelta(seconds=1)
        states = reconcile(native, approvals, {connect: {}}, lambda: None, now=now, policy=policy)
        self.assertEqual(states[connect]["status"], "REVOKED")
        states = reconcile(native, approvals, {}, lambda: None, now=instant, policy=policy)
        self.assertEqual(states[connect]["status"], "DEPENDENCY_RETIRED")
        ref = next(sha for sha, item in items.items() if item["operation"] == "reference")
        self.assertEqual(states[ref]["status"], "EXPIRED")
        for expired in (instant, instant + timedelta(microseconds=1)):
            with self.assertRaises(Invalid):
                self.receipt(ref, approvals, {"pre": "PASS", "post": "PASS"}, policy, expired)
        # The builder also normalizes the request fallback when state has no expiry.
        proof = self.receipt(ref, approvals, {"pre": "PASS", "post": "PASS"}, policy, now)
        self.assertEqual(proof["expires_at"], "2027-12-25T20:18:28.853188Z")

    def test_invalid_or_naive_deadlines_remain_rejected(self):
        items, policy, approvals, _ = self.graph("2027-12-25T20:18:28.853188Z")
        ref = next(sha for sha, item in items.items() if item["operation"] == "reference")
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        for invalid in (
            "2027-12-25T20:18:28.853188",
            "2027-12-25T20:18:28.853188+ab:00",
            "not-a-date",
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(Invalid):
                    self.graph(invalid)
                with self.assertRaises(Invalid):
                    self.receipt(
                        ref,
                        approvals,
                        {"pre": "PASS", "post": "PASS", "expires_at": invalid},
                        policy,
                        now,
                    )

    def test_out_of_range_offset_fails_before_emission(self):
        items, policy, approvals, _ = self.graph("2027-12-25T20:18:28.853188Z")
        ref = next(sha for sha, item in items.items() if item["operation"] == "reference")
        with self.assertRaises(Invalid):
            self.receipt(
                ref,
                approvals,
                {"pre": "PASS", "post": "PASS", "expires_at": "2027-12-25T20:18:28.853188+25:00"},
                policy,
                datetime(2027, 1, 1, tzinfo=timezone.utc),
            )
