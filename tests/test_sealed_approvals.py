import json
import os
import subprocess
import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.pgmanager.contracts import ROOT, Invalid, digest, read
from scripts.pgmanager.sealed_approvals import (
    MANAGER,
    check_public_pull,
    private_commitment,
    public_path,
    read_envelope,
    verify_public_approval,
    verify_public_approvals,
    verify_public_withdrawals,
)


class PrivateEnvelope(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "version": 1,
            "repository": "fixture/private-authority",
            "environment": "dev",
            "instance": "test-dev",
            "administrators": ["fixture-admin"],
            "projects": {"example": {"repository": "fixture/consumer", "branch": "main"}},
        }
        self.envelope = {
            "version": 1,
            "nonce": "3" * 64,
            "environment": "dev",
            "instance": "test-dev",
            "system_identifier": "1234567890",
            "action": "stage-security",
            "policy_sha256": digest(self.policy),
            "request": read(ROOT / "examples/valid/security-operation.json"),
        }

    def commitment(
        self, value=None, policy=None, *, action="stage-security", system_id="1234567890"
    ):
        return private_commitment(
            value or self.envelope,
            policy or self.policy,
            action=action,
            system_identifier=system_id,
        )

    def test_digest_binds_nonce_request_environment_action_and_instance(self):
        first = self.commitment()
        self.assertNotEqual(first, self.commitment(self.envelope | {"nonce": "4" * 64}))
        item = self.envelope["request"]
        changed_request = item | {"spec": item["spec"] | {"csr_sha256": "d" * 64}}
        self.assertNotEqual(first, self.commitment(self.envelope | {"request": changed_request}))
        for change in ({"nonce": "short"}, {"instance": "other"}, {"environment": "prd"}):
            with self.subTest(change=change), self.assertRaises(Invalid):
                self.commitment(self.envelope | change)
        with self.assertRaises(Invalid):
            self.commitment(action="execute-maintenance")
        with self.assertRaises(Invalid):
            self.commitment(system_id="9876543210")
        with self.assertRaises(Invalid):
            self.commitment(policy=self.policy | {"administrators": ["another-admin"]})

    def test_non_private_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            envelope = Path(work) / "envelope.json"
            envelope.write_text(json.dumps(self.envelope))
            envelope.chmod(0o644)
            with self.assertRaises(Invalid):
                read_envelope(envelope)
            envelope.chmod(0o600)
            self.assertEqual(read_envelope(envelope), self.envelope)
            linked = envelope.with_name("linked.json")
            linked.symlink_to(envelope)
            with self.assertRaises(Invalid):
                read_envelope(linked)


class PublicApproval(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        patcher = patch("scripts.pgmanager.sealed_approvals.ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.git("init", "-qb", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        # The API test double supplies the verification verdicts for these Git objects.
        self.git("config", "commit.gpgsign", "false")
        policy_path = self.root / "policies/authority.json"
        policy_path.parent.mkdir()
        policy_path.write_text(json.dumps(read(ROOT / "policies/authority.json")))
        self.base = self.commit()
        self.commitment = "a" * 64
        self.relative = public_path(self.commitment)
        self.approval = self.root / self.relative
        self.approval.parent.mkdir()
        self.approval.write_text(self.commitment + "\n")
        self.merge = self.commit()
        self.change = {"filename": self.relative, "status": "added"}
        self.changes = [self.change]
        self.api = Mock()
        self.api.get.side_effect = self.response
        self.api.pages.side_effect = self.pages
        self.api.permission.return_value = "admin"

    def git(self, *args):
        # A Git hook exports repository-local variables that override git -C.
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True, env=env)

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "Synthetic approval history")
        return self.git("rev-parse", "HEAD").strip()

    def response(self, path):
        if path.endswith("/pulls/7"):
            return {
                "number": 7,
                "merged": True,
                "merged_by": {"login": "PedroMglo"},
                "merge_commit_sha": self.merge,
                "base": {"ref": "main", "repo": {"full_name": MANAGER}},
                "head": {"sha": "b" * 40, "repo": {"full_name": MANAGER}},
                "changed_files": len(self.changes),
            }
        if "/contents/" in path:
            name = path.split("/contents/", 1)[1].split("?", 1)[0].split("/")[-1]
            return {
                "type": "file",
                "encoding": "base64",
                "size": 65,
                "content": b64encode((name + "\n").encode()).decode(),
            }
        raise AssertionError(f"Unexpected API read: {path}")

    def pages(self, path):
        if path.endswith("/files"):
            return self.changes
        if path.endswith("/pulls"):
            return [{"number": 7}]
        raise AssertionError(f"Unexpected API read: {path}")

    @patch("scripts.pgmanager.sealed_approvals.protected_review", return_value=True)
    @patch("scripts.pgmanager.sealed_approvals.verified_commit", return_value=True)
    @patch("scripts.pgmanager.sealed_approvals.main_protection")
    def test_first_add_is_approved_removal_and_reintroduction_are_blocked(
        self, gate, signature, review
    ):
        proof = verify_public_approval(self.api, self.merge, self.commitment)
        self.assertEqual(
            proof,
            {
                "commitment": self.commitment,
                "revision": self.merge,
                "approval_pr": 7,
                "approval_commit": self.merge,
            },
        )
        self.assertEqual(gate.call_count, 2)
        review.return_value = False
        with self.assertRaisesRegex(Invalid, "PR aprovado"):
            verify_public_approval(self.api, self.merge, self.commitment)
        review.return_value = True
        self.approval.unlink()
        withdrawn = self.commit()
        with self.assertRaisesRegex(Invalid, "ausente, revogada"):
            verify_public_approval(self.api, withdrawn, self.commitment)
        self.approval.parent.mkdir(exist_ok=True)
        self.approval.write_text(self.commitment + "\n")
        reintroduced = self.commit()
        with self.assertRaisesRegex(Invalid, "única adição"):
            verify_public_approval(self.api, reintroduced, self.commitment)
        with self.assertRaisesRegex(Invalid, "retirada definitiva"):
            check_public_pull(self.api, withdrawn, reintroduced, [self.change])

    def test_pull_must_contain_only_verified_commitments(self):
        check_public_pull(self.api, self.base, self.merge, [self.change])
        check_public_pull(self.api, self.merge, self.merge, [self.change | {"status": "removed"}])
        with self.assertRaisesRegex(Invalid, "só admite impressões"):
            check_public_pull(
                self.api,
                self.base,
                self.merge,
                [self.change, {"filename": "private.json", "status": "added"}],
            )
        with self.assertRaisesRegex(Invalid, "retirada definitiva"):
            check_public_pull(
                self.api, self.merge, self.merge, [self.change | {"status": "modified"}]
            )
        self.api.get.side_effect = None
        self.api.get.return_value = {"type": "file", "encoding": "base64", "size": 300}
        with self.assertRaisesRegex(Invalid, "retirada definitiva"):
            check_public_pull(self.api, self.base, self.merge, [self.change])

    @patch("scripts.pgmanager.sealed_approvals.protected_review", return_value=True)
    @patch("scripts.pgmanager.sealed_approvals.verified_commit", return_value=True)
    @patch("scripts.pgmanager.sealed_approvals.main_protection")
    def test_withdrawal_proves_original_grant_and_reviewed_removal(self, gate, signature, review):
        self.approval.unlink()
        removed = self.commit()
        head = "d" * 40

        def response(endpoint):
            if endpoint.endswith("/pulls/8"):
                original = self.response(endpoint.removesuffix("8") + "7")
                return original | {
                    "number": 8,
                    "merge_commit_sha": removed,
                    "head": original["head"] | {"sha": head},
                }
            return self.response(endpoint)

        def pages(endpoint):
            if endpoint.endswith(f"/commits/{removed}/pulls"):
                return [{"number": 8}]
            if endpoint.endswith("/pulls/8/files"):
                return [self.change | {"status": "removed"}]
            return self.pages(endpoint)

        self.api.get.side_effect = response
        self.api.pages.side_effect = pages
        proof = verify_public_withdrawals(self.api, removed, [self.commitment])[self.commitment]
        self.assertEqual(proof["approval_commit"], self.merge)
        self.assertEqual(proof["approval_pr"], 7)
        self.assertEqual(proof["withdrawal_commit"], removed)
        self.assertEqual(proof["withdrawal_pr"], 8)
        self.assertEqual(gate.call_count, 2)
        signature.side_effect = lambda _, __, commit: commit != removed
        with self.assertRaisesRegex(Invalid, "assinatura verificada"):
            verify_public_withdrawals(self.api, removed, [self.commitment])
        with self.assertRaisesRegex(Invalid, "remoção definitiva"):
            verify_public_withdrawals(self.api, self.merge, [self.commitment])
        signature.side_effect = None
        review.side_effect = lambda _, __, pull: pull["number"] == 7
        with self.assertRaisesRegex(Invalid, "PR aprovado"):
            verify_public_withdrawals(self.api, removed, [self.commitment])

    @patch("scripts.pgmanager.sealed_approvals.protected_review", return_value=True)
    @patch("scripts.pgmanager.sealed_approvals.verified_commit", return_value=True)
    @patch("scripts.pgmanager.sealed_approvals.main_protection")
    def test_batch_verifies_each_merge_once_and_requires_each_path(self, gate, signature, review):
        other = "c" * 64
        relative = public_path(other)
        (self.root / relative).write_text(other + "\n")
        self.git("add", relative)
        self.git("commit", "-q", "--amend", "--no-edit")
        self.merge = self.git("rev-parse", "HEAD").strip()
        self.changes.append({"filename": relative, "status": "added"})

        proofs = verify_public_approvals(self.api, self.merge, [self.commitment, other])
        self.assertEqual(set(proofs), {self.commitment, other})
        self.assertTrue(all(proof["approval_commit"] == self.merge for proof in proofs.values()))
        self.assertEqual(self.api.pages.call_count, 2)
        self.assertEqual(gate.call_count, 2)
        self.assertEqual(signature.call_count, 2)
        review.assert_called_once()

        self.changes.pop()
        with self.assertRaisesRegex(Invalid, "PR aprovado"):
            verify_public_approvals(self.api, self.merge, [self.commitment, other])
