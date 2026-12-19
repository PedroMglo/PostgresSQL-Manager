import json
import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.pgmanager.__main__ import api_client
from scripts.pgmanager.contracts import ROOT, Invalid, digest, read
from scripts.pgmanager.github import BOT, PUBLIC_MANAGER, issue_body
from scripts.pgmanager.postgres import Blocked
from scripts.pgmanager.sealed_provisioning import (
    execute_sealed_provisioning,
    preflight_sealed_provisioning,
)

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import catalog_scope, provisioning_requests


class ProvisioningPreflight(unittest.TestCase):
    def test_public_approval_reader_does_not_replace_private_credentials(self):
        with tempfile.TemporaryDirectory() as area:
            token = Path(area) / "approval-token"
            token.write_text("public-proof-token\n")
            token.chmod(0o600)
            with (
                patch.dict(
                    "os.environ",
                    {
                        "GH_TOKEN": "private-authority-token",
                        "CONSUMER_READ_TOKEN": "private-consumer-token",
                        "PGMANAGER_PUBLIC_APPROVAL_TOKEN_FILE": str(token),
                    },
                ),
                patch("scripts.pgmanager.github.build_opener") as open_api,
            ):
                connection = open_api.return_value.open
                reply = connection.return_value.__enter__.return_value
                reply.headers = {"Content-Length": "2"}
                reply.read.return_value = b"{}"
                client = api_client()
                public = f"repos/{PUBLIC_MANAGER}"
                cases = (
                    (client, "GET", f"{public}/branches/main", "public-proof-token"),
                    (client, "GET", public, "public-proof-token"),
                    (client, "GET", f"{public}-other/pulls/1", "private-authority-token"),
                    (client, "POST", f"{public}/issues/1/comments", "private-authority-token"),
                    (
                        client,
                        "POST",
                        "repos/org/private/issues/1/comments",
                        "private-authority-token",
                    ),
                    (client.consumer_reader, "GET", "repos/org/consumer", "private-consumer-token"),
                )
                for reader, method, path, expected in cases:
                    with self.subTest(method=method, path=path):
                        reader.send(method, path)
                        sent = connection.call_args.args[0]
                        self.assertEqual(sent.get_header("Authorization"), f"Bearer {expected}")
                token.chmod(0o644)
                with self.assertRaisesRegex(Blocked, "privada"):
                    api_client()

    def test_apply_checks_job_and_private_revision_before_reconciliation(self):
        authority = "fixture/authority"
        public, private, code = "a" * 40, "b" * 40, "d" * 40
        env = {
            "PGMANAGER_ENABLED": "true",
            "PGMANAGER_SEALED_PROVISIONING_ENABLED": "true",
            "GITHUB_REPOSITORY": authority,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_RUN_ID": "7",
            "GITHUB_SHA": private,
        }
        policy = {"repository": authority}
        manifest = Path("/fixture/manifest.json")
        manifest_sha = "e" * 64
        api = Mock()
        path = "scripts.pgmanager.sealed_provisioning"
        approvals = {"request": {}}
        withdrawals = {"request": {"withdrawal_pr": 51}}
        current = {"commit": {"sha": private}}
        api.get.side_effect = {
            f"repos/{authority}/branches/main": current,
            f"repos/{authority}": {"visibility": "private"},
        }.__getitem__

        def guarded_reconcile(_api, _policy, _approvals, selected, guard, _revision, **_):
            guard()
            self.assertEqual(selected, withdrawals)
            return {"request": {"status": "REVOKED"}}

        with (
            patch.dict("os.environ", {**env, "PGMANAGER_SEALED_PROVISIONING_ENABLED": "false"}),
            patch(f"{path}.authority_root", return_value=Path("/fixture/authority")),
            patch(f"{path}.revision", return_value=private),
            patch(f"{path}.code_git", side_effect=[code.encode(), code.encode(), b""] * 2),
            patch(f"{path}.verified_commit", return_value=True) as signed,
            patch(f"{path}.verify_authority_layout"),
            patch(f"{path}.git", return_value=b""),
            patch(f"{path}.main_protection") as protected_tip,
            patch(
                f"{path}.qualify_sealed_provisioning",
                return_value=(approvals, withdrawals, ["request"], None),
            ),
            patch(f"{path}.reconcile_and_report", side_effect=guarded_reconcile) as reconciler,
        ):
            with self.assertRaisesRegex(Blocked, "opt-in"):
                execute_sealed_provisioning(api, policy, manifest, public, manifest_sha)
            reconciler.assert_not_called()
            with patch.dict("os.environ", env):
                self.assertEqual(
                    execute_sealed_provisioning(api, policy, manifest, public, manifest_sha),
                    {"request": {"status": "REVOKED"}},
                )
                current["commit"]["sha"] = "c" * 40
                with self.assertRaisesRegex(Blocked, "autoridade privada mudou"):
                    execute_sealed_provisioning(api, policy, manifest, public, manifest_sha)
            self.assertEqual(protected_tip.call_count, 2)
            self.assertTrue(all(call.args[-1] == code for call in signed.call_args_list))

    def test_exact_catalog_dependency_order_and_private_origin(self):
        catalog_source = ROOT / "templates/domains.catalog.example.json"
        catalog = Catalog(read(catalog_source))
        items = provisioning_requests(catalog, "model-dev", "home-dev")
        authority, consumer = "fixture/authority", "example/home-model"
        policy = {
            "environment": "dev",
            "instance": "home-dev",
            "repository": authority,
            "projects": {
                "homemodel": {
                    "repository": consumer,
                    "branch": "main",
                    "catalog_scope": catalog_scope(catalog, "model-dev", "home-dev"),
                }
            },
        }
        head, source_sha = "b" * 40, "c" * 40
        replies = {
            f"repos/{authority}": {"visibility": "private"},
            f"repos/{consumer}": {"visibility": "private"},
            f"repos/{consumer}/branches/main": {"commit": {"sha": source_sha}},
        }
        api = Mock(consumer_reader=None)
        api.get.side_effect = replies.__getitem__
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            catalog_file = root / "catalog.json"
            catalog_file.write_bytes(catalog_source.read_bytes())
            catalog_file.chmod(0o600)
            manifest = root / "batch.json"
            manifest.touch(mode=0o600)
            entries = []
            for issue, (sha, item) in enumerate(items.items(), 1):
                path = f"requests/homemodel/{item['id']}.json"
                source = {"repository": consumer, "commit": source_sha, "path": path}
                entries.append({"request_sha256": sha, "issue": issue, "source": source})
                body = json.dumps(item).encode()
                replies[f"repos/{consumer}/contents/{path}?ref={source_sha}"] = {
                    "type": "file",
                    "encoding": "base64",
                    "size": len(body),
                    "content": b64encode(body).decode(),
                }
                replies[f"repos/{authority}/issues/{issue}"] = {
                    "user": {"login": BOT},
                    "body": issue_body(sha, item, source),
                }
                envelope = root / f"{sha}.json"
                envelope.touch(mode=0o600)
                envelope.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "nonce": f"{issue:064x}",
                            "action": "reconcile",
                            "environment": "dev",
                            "instance": "home-dev",
                            "system_identifier": "2001",
                            "policy_sha256": digest(policy),
                            "request": item,
                        }
                    )
                )
            manifest.write_text(json.dumps({"version": 1, "requests": list(reversed(entries))}))
            path = "scripts.pgmanager.sealed_provisioning"
            with (
                patch.dict(
                    "os.environ",
                    {
                        "PGMANAGER_CATALOG_FILE": str(catalog_file),
                        "PGMANAGER_SYSTEM_IDENTIFIER": "2001",
                    },
                ),
                patch(
                    f"{path}.verify_public_approvals",
                    side_effect=lambda _api, _revision, commitments: {
                        item: {"approval_pr": 42, "approval_commit": "e" * 40}
                        for item in commitments
                    },
                ) as public_approvals,
            ):
                before = {item.name: item.read_bytes() for item in root.iterdir()}
                proof = preflight_sealed_provisioning(api, policy, manifest, head)
                self.assertEqual(
                    proof,
                    {
                        "preflight": "PASS",
                        "operation": "READ_ONLY",
                        "environment": "dev",
                        "revision": head,
                        "requests": len(items),
                        "order_sha256": digest(list(items)),
                    },
                )
                self.assertEqual(before, {item.name: item.read_bytes() for item in root.iterdir()})
                api.send.assert_not_called()
                public_approvals.assert_called_once()
                grant_sha = next(sha for sha, item in items.items() if item["kind"] == "access")
                batch = {"version": 1, "requests": entries, "withdrawals": [grant_sha]}
                manifest.write_text(json.dumps(batch))
                with patch(
                    f"{path}.verify_public_withdrawals",
                    side_effect=lambda _api, _revision, commitments: {
                        item: {"approval_pr": 42, "approval_commit": "e" * 40, "withdrawal_pr": 43}
                        for item in commitments
                    },
                ) as public_withdrawals:
                    proof = preflight_sealed_provisioning(api, policy, manifest, head)
                    self.assertEqual(proof["withdrawals"], 1)
                    public_withdrawals.assert_called_once()
                database_sha = next(
                    sha for sha, item in items.items() if item["kind"] == "database"
                )
                manifest.write_text(json.dumps(batch | {"withdrawals": [database_sha]}))
                with self.assertRaisesRegex(Invalid, "permissões revogáveis"):
                    preflight_sealed_provisioning(api, policy, manifest, head)
                manifest.write_text(json.dumps(batch | {"withdrawals": []}))
                replies[f"repos/{consumer}"]["visibility"] = "public"
                with self.assertRaisesRegex(Invalid, "origem privada"):
                    preflight_sealed_provisioning(api, policy, manifest, head)
                replies[f"repos/{consumer}"]["visibility"] = "private"
                required = next(
                    item["depends_on"][0] for item in items.values() if item["kind"] == "database"
                )
                manifest.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "requests": [
                                entry for entry in entries if entry["request_sha256"] != required
                            ],
                        }
                    )
                )
                with self.assertRaisesRegex(Invalid, "Dependência não aprovada"):
                    preflight_sealed_provisioning(api, policy, manifest, head)
                manifest.write_text(
                    json.dumps({"version": 1, "requests": [entries[0], entries[0]]})
                )
                with self.assertRaisesRegex(Invalid, "duplicada"):
                    preflight_sealed_provisioning(api, policy, manifest, head)
                with (
                    patch.dict("os.environ", {"PGMANAGER_SYSTEM_IDENTIFIER": "2002"}),
                    self.assertRaisesRegex(Invalid, "âmbito privado"),
                ):
                    preflight_sealed_provisioning(api, policy, manifest, head)
