import copy
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from manager_fixture import fixture

from scripts.pgmanager import github
from scripts.pgmanager.contracts import KINDS, ROOT, Invalid, digest, load, plan, read, request
from scripts.pgmanager.git_state import decision_path, validate_decision, verify_decision_graph
from scripts.pgmanager.receipts import payload, sign, verify


class Contracts(unittest.TestCase):
    def setUp(self):
        self.items = fixture(digest)

    def test_examples_all_contract_types_and_plan(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(
                    request(read(ROOT / "examples/valid" / f"{kind}.json"))["kind"], kind
                )
                with self.assertRaises(Invalid):
                    request(read(ROOT / "examples/invalid" / f"{kind}.json"))
        by_sha = {digest(item): item for item in self.items.values()}
        ordered = plan(by_sha)
        for sha, item in by_sha.items():
            self.assertTrue(
                all(ordered.index(dep) < ordered.index(sha) for dep in item["depends_on"])
            )

    def test_strict_json(self):
        for raw in (b'{"version":1,"version":2}', b'{"value":NaN}', b"[" * 70000):
            with self.assertRaises(Invalid):
                load(raw)
        self.assertEqual(digest({"b": 1, "a": 2}), digest({"a": 2, "b": 1}))

    def test_scope_and_dependency_errors(self):
        for key, update in [
            ("writer_connect", {"grantee": "other__writer"}),
            ("writer_connect", {"privilege": "ALL"}),
            ("writer", {"name": "demo__bad;ddl"}),
            ("future_tables", {"privilege": "USAGE"}),
            ("event_note", {"column": {"name": "x", "type": "text", "nullable": False}}),
        ]:
            with self.subTest(key=key, update=update), self.assertRaises(Invalid):
                item = self.items[key]
                request(item | {"spec": item["spec"] | update})
        for key, update in [
            ("writer_connect", {"depends_on": [digest(self.items["other_user"])]}),
            ("event_note", {"depends_on": []}),
            (
                "events_unique",
                {"spec": self.items["events_unique"]["spec"] | {"columns": ["note"]}},
            ),
        ]:
            with self.subTest(key=key), self.assertRaises(Invalid):
                items = self.items | {key: self.items[key] | update}
                plan({digest(item): item for item in items.values()})

    def test_conflicting_physical_identity(self):
        role = self.items["writer"] | {"id": "second"}
        items = [*self.items.values(), role]
        with self.assertRaises(Invalid):
            plan({digest(item): item for item in items})


class Authorization(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "repository": "example/manager",
            "projects": {
                "demo": {"repository": "example/demo", "branch": "main"},
            },
            "administrators": ["admin"],
        }
        self.value = fixture(digest)["writer_connect"]
        self.sha = digest(self.value)
        self.source = {
            "repository": "example/demo",
            "commit": "a" * 40,
            "path": "requests/demo/writer_connect.json",
        }
        self.grant = {
            "version": 1,
            "action": "approve",
            "request_sha256": self.sha,
            "issue": 14,
            "source": self.source,
            "request": self.value,
        }
        self.issue = {
            "number": 14,
            "user": {"login": github.BOT},
            "body": github.issue_body(self.sha, self.value, self.source),
            "labels": [],
            "state": "open",
        }

    def test_approval_scope(self):
        self.assertEqual(validate_decision(self.grant, self.policy), self.grant)
        for update in (
            {"request_sha256": "b" * 64},
            {"source": self.source | {"repository": "wrong/demo"}},
        ):
            with self.assertRaises(Invalid):
                validate_decision(self.grant | update, self.policy)
        with self.assertRaises(Invalid):
            verify_decision_graph({decision_path(self.grant): self.grant})
        with self.assertRaises(Invalid):
            verify_decision_graph({"revoke": self.grant | {"action": "revoke"}})

    def test_ticket_and_protected_main(self):
        github.assert_ticket(self.issue, self.grant)
        with self.assertRaises(Invalid):
            github.assert_ticket(self.issue | {"user": {"login": "admin"}}, self.grant)

        class API:
            def get(self, path):
                if path.endswith("/branches/main") and "/rules/" not in path:
                    return {"protected": True, "commit": {"sha": "a" * 40}}
                return [
                    {
                        "type": "pull_request",
                        "parameters": {
                            "required_approving_review_count": 1,
                            "dismiss_stale_reviews_on_push": True,
                        },
                    },
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "strict_required_status_checks_policy": True,
                            "required_status_checks": [
                                {"context": name, "integration_id": 15368}
                                for name in ("approval", "quality")
                            ],
                        },
                    },
                    {"type": "deletion"},
                    {"type": "non_fast_forward"},
                ]

        github.main_protection(API(), "example/manager", "a" * 40)
        with self.assertRaises(github.GitHubError):
            github.main_protection(API(), "example/manager", "b" * 40)

    def test_only_signed_effective_receipt_closes_issue(self):
        writes = []
        issue = self.issue

        class API:
            def get(self, path):
                return issue

            def pages(self, path):
                return []

            def send(self, method, path, body):
                writes.append((method, path, body))
                return issue | body

        github.report(
            API(), self.policy, self.grant, {"status": "DRIFT", "pre": "PASS", "post": "MISMATCH"}
        )
        self.assertFalse(any(body.get("state") == "closed" for _, _, body in writes))
        github.report(
            API(), self.policy, self.grant, {"status": "VERIFIED", "pre": "PASS", "post": "PASS"}
        )
        self.assertFalse(any(body.get("state") == "closed" for _, _, body in writes))

    def test_receipt_signature_binding_and_freshness(self):
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        policy = {"instance": "fixture"}
        snapshot = "b" * 40
        value = payload(
            self.sha,
            self.grant | {"merge_commit": snapshot, "pr": 20},
            {"pre": "PASS", "post": "PASS"},
            policy,
            snapshot,
            "1",
            now,
        )
        with tempfile.TemporaryDirectory() as area:
            key, pub = Path(area) / "key", Path(area) / "pub"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)
            envelope = sign(key, value)
            binding = {
                "version": 1,
                "project": "demo",
                "instance": "fixture",
                "request_sha256": self.sha,
                "receipt_sha256": digest(envelope),
                "resource": {
                    "database": "demo__data",
                    "role": "demo__writer",
                    "credential_ref": "opaque",
                },
            }
            self.assertEqual(verify(envelope, pub, binding, snapshot, now=now), value)
            altered = copy.deepcopy(envelope)
            altered["payload"]["issue"] += 1
            with self.assertRaises(Invalid):
                verify(
                    altered, pub, binding | {"receipt_sha256": digest(altered)}, snapshot, now=now
                )
            with self.assertRaises(Invalid):
                verify(envelope, pub, binding, snapshot, now=now.replace(hour=3))
            with self.assertRaises(Invalid):
                verify(envelope, pub, binding | {"instance": "other"}, snapshot, now=now)


if __name__ == "__main__":
    unittest.main()
