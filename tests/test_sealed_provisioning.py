import json
import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.pgmanager.contracts import ROOT, Invalid, digest, read
from scripts.pgmanager.github import BOT, issue_body
from scripts.pgmanager.sealed_provisioning import preflight_sealed_provisioning

from postgres_manager.catalog import Catalog
from postgres_manager.catalog.provisioning import catalog_scope, provisioning_requests


class ProvisioningPreflight(unittest.TestCase):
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
                    f"{path}.verify_public_approval",
                    return_value={"approval_pr": 42, "approval_commit": "e" * 40},
                ),
                patch(f"{path}.main_protection") as protected_tip,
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
                protected_tip.assert_called_once()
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
