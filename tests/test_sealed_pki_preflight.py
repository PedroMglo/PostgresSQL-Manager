import json
import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.pgmanager.contracts import ROOT, Invalid, digest, read
from scripts.pgmanager.postgres import Blocked

from postgres_manager.catalog import Catalog
from postgres_manager.operations.backup import sha256
from postgres_manager.security.pki import inspect, openssl
from postgres_manager.security.preflight import preflight_sealed_security
from postgres_manager.security.requests import security_binding


class PkiPreflight(unittest.TestCase):
    def test_pki_reuses_connect_grants_for_roles_without_a_deployment_binding(self):
        value = read(ROOT / "templates/domains.catalog.example.json")
        catalog = Catalog(value)
        instance = catalog.get("instances", "home-dev")
        repository = catalog.get("projects", "model-dev")["repository"]
        binding = {"binding": "dev-retrieval-connect", "binding_kind": "connect"}
        self.assertEqual(
            security_binding(catalog, instance, binding, repository)["id"], "dev-retrieval"
        )
        for invalid in ("prd-retrieval-connect", "dev-retrieval-structured-usage"):
            with self.subTest(binding=invalid), self.assertRaises(Blocked):
                security_binding(catalog, instance, binding | {"binding": invalid}, repository)
        with self.assertRaises(Blocked):
            security_binding(catalog, instance, binding, "fixture/other-consumer")
        grant = catalog.get("grants", binding["binding"])
        grant["classification"] = "external"
        with self.assertRaises(Blocked):
            security_binding(catalog, instance, binding, repository)

    def test_reads_approved_origin_and_material_without_creating_state(self):
        catalog_file = ROOT / "templates/domains.catalog.example.json"
        catalog = Catalog(read(catalog_file))
        instance = catalog.get("instances", "home-dev")
        consumer = catalog.get("projects", "model-dev")["repository"]
        request_project = catalog.get("projects", "model-dev")["request_project"]
        authority = "fixture/private-authority"
        policy = {
            "repository": authority,
            "environment": "dev",
            "instance": "home-dev",
            "projects": {request_project: {"repository": consumer, "branch": "main"}},
        }
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            ca_root = work / "ca"
            ca = ca_root / "home-dev"
            ca.mkdir(parents=True, mode=0o700)
            inbox = work / "requests"
            inbox.mkdir(mode=0o700)
            openssl(
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=Disposable PRE CA",
                "-keyout",
                "ca.key",
                "-out",
                "ca.crt",
                cwd=ca,
            )
            certificate = ca / "ca.crt"
            ca_digest = inspect(certificate, certificate, horizon=0)["sha256"]
            openssl(
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-subj",
                "/CN=Disposable request",
                "-keyout",
                "client.key",
                "-out",
                "candidate.csr",
                cwd=work,
            )
            csr = work / "candidate.csr"
            csr_digest = sha256(csr)
            material = inbox / f"{csr_digest}.csr"
            csr.rename(material)
            catalog_input = work / "catalog.json"
            catalog_input.write_bytes(catalog_file.read_bytes())
            catalog_input.chmod(0o600)
            item = read(ROOT / "examples/valid/security-operation.json")
            item["project"] = request_project
            item["spec"].update(
                instance=instance["id"],
                catalog_sha256=digest(catalog.value),
                binding="dev-retrieval-connect",
                binding_kind="connect",
                ca_sha256=ca_digest,
                csr_sha256=csr_digest,
            )
            envelope = {
                "version": 1,
                "action": "stage-security",
                "nonce": "3" * 64,
                "environment": "dev",
                "instance": instance["id"],
                "system_identifier": instance["system_identifier"],
                "request": item,
                "policy_sha256": digest(policy),
            }
            main_sha, source_sha = "b" * 40, "c" * 40
            source_request = json.dumps(item).encode()
            api = Mock(consumer_reader=None)
            api.get.side_effect = {
                f"repos/{authority}": {"visibility": "private"},
                f"repos/{consumer}": {"visibility": "private"},
                f"repos/{consumer}/branches/main": {"commit": {"sha": source_sha}},
                f"repos/{consumer}/contents/requests/{request_project}/{item['id']}.json?ref={source_sha}": {
                    "type": "file",
                    "encoding": "base64",
                    "size": len(source_request),
                    "content": b64encode(source_request).decode(),
                },
            }.__getitem__
            source_state = {
                path.relative_to(work): path.stat().st_mtime_ns for path in work.rglob("*")
            }
            runtime = {
                "PGMANAGER_SYSTEM_IDENTIFIER": instance["system_identifier"],
                "PGMANAGER_CATALOG_FILE": str(catalog_input),
                "PGMANAGER_CLIENT_CA_ROOT": str(ca_root),
                "PGMANAGER_PKI_STATE": str(inbox),
            }
            with (
                patch.dict("os.environ", runtime),
                patch(
                    "postgres_manager.security.preflight.verify_public_approval",
                    return_value={"approval_pr": 42},
                ),
            ):
                self.assertEqual(
                    preflight_sealed_security(api, policy, envelope, main_sha, source_sha),
                    {"approval_pr": 42, "preflight": "PASS", "operation": "READ_ONLY"},
                )
                self.assertEqual(
                    source_state,
                    {path.relative_to(work): path.stat().st_mtime_ns for path in work.rglob("*")},
                )
                material.write_bytes(b"not the approved CSR")
                with self.assertRaisesRegex(Blocked, "CSR difere"):
                    preflight_sealed_security(api, policy, envelope, main_sha, source_sha)
                alternate_source = item | {"spec": item["spec"] | {"ca_sha256": "d" * 64}}
                with (
                    patch(
                        "postgres_manager.security.preflight.remote_request",
                        return_value=alternate_source,
                    ),
                    self.assertRaisesRegex(Invalid, "origem privada diverge"),
                ):
                    preflight_sealed_security(api, policy, envelope, main_sha, source_sha)
                with (
                    patch(
                        "postgres_manager.security.requests.inspect",
                        return_value={"sha256": "d" * 64},
                    ),
                    self.assertRaisesRegex(Blocked, "Fingerprint da CA"),
                ):
                    preflight_sealed_security(api, policy, envelope, main_sha, source_sha)
                with (
                    patch.dict("os.environ", {"PGMANAGER_SYSTEM_IDENTIFIER": "12"}),
                    self.assertRaises(Invalid),
                ):
                    preflight_sealed_security(api, policy, envelope, main_sha, source_sha)
            self.assertFalse((ca / "index.txt").exists())
