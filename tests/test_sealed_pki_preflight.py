import json
import tempfile
import unittest
from base64 import b64encode
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.pgmanager.contracts import ROOT, Invalid, digest, read
from scripts.pgmanager.github import BOT, issue_body
from scripts.pgmanager.postgres import Blocked

from postgres_manager.catalog import Catalog
from postgres_manager.operations.backup import sha256
from postgres_manager.security.pki import inspect, openssl
from postgres_manager.security.preflight import preflight_sealed_security
from postgres_manager.security.requests import client_ca_directory, security_binding
from postgres_manager.security.sealed_execution import execute_sealed_security


class PkiPreflight(unittest.TestCase):
    def test_existing_issuer_directory_is_pinned_by_the_catalog(self):
        value = read(ROOT / "templates/domains.catalog.example.json")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            existing = root / "existing-issuer"
            existing.mkdir(mode=0o700)
            alternate = root / "link"
            alternate.symlink_to(existing, target_is_directory=True)
            value["instances"][0]["client_ca_directory"] = str(existing)
            instance = Catalog(value).get("instances", "home-dev")
            with patch.dict("os.environ", {"PGMANAGER_CLIENT_CA_ROOT": str(root / "unused")}):
                self.assertEqual(client_ca_directory(instance), existing)
                self.assertFalse((root / "unused").exists())
                self.assertEqual(list(existing.iterdir()), [])
                with self.assertRaisesRegex(Invalid, "diretório privado"):
                    client_ca_directory(instance | {"client_ca_directory": str(alternate)})
                with self.assertRaisesRegex(Invalid, "caminho canónico"):
                    client_ca_directory(instance | {"client_ca_directory": str(existing) + "/"})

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

    def test_preflight_then_sealed_execution_with_private_receipt(self):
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
            code_sha = "a" * 40
            source_request = json.dumps(item).encode()
            private_sha = "d" * 40
            native_sha = digest(item)
            source = {
                "repository": consumer,
                "commit": source_sha,
                "path": f"requests/{request_project}/{item['id']}.json",
            }
            api = Mock(consumer_reader=None)
            api.get.side_effect = {
                f"repos/{authority}": {"visibility": "private"},
                f"repos/{consumer}": {"visibility": "private"},
                f"repos/{consumer}/branches/main": {"commit": {"sha": source_sha}},
                f"repos/{authority}/branches/main": {"commit": {"sha": private_sha}},
                f"repos/{authority}/issues/51": {
                    "body": issue_body(native_sha, item, source),
                    "user": {"login": BOT},
                },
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
                    return_value={"approval_pr": 42, "approval_commit": "e" * 40},
                ),
            ):
                self.assertEqual(
                    preflight_sealed_security(api, policy, envelope, main_sha, source_sha),
                    {
                        "approval_pr": 42,
                        "approval_commit": "e" * 40,
                        "preflight": "PASS",
                        "operation": "READ_ONLY",
                    },
                )
                self.assertEqual(
                    source_state,
                    {path.relative_to(work): path.stat().st_mtime_ns for path in work.rglob("*")},
                )
                approved_csr = material.read_bytes()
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
                material.write_bytes(approved_csr)
                (ca / "ca.key").chmod(0o600)
                (ca / "serial").write_text("01\n")
                (ca / "crlnumber").write_text("01\n")
                (ca / "issued").mkdir(mode=0o700)
                openssl("genpkey", "-algorithm", "Ed25519", "-out", "receipt.key", cwd=work)
                (work / "receipt.key").chmod(0o600)
                runtime |= {
                    "PGMANAGER_ENABLED": "true",
                    "PGMANAGER_SEALED_SECURITY_ENABLED": "true",
                    "GITHUB_REPOSITORY": authority,
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_SHA": private_sha,
                    "GITHUB_RUN_ID": "230",
                    "PGMANAGER_RECEIPT_KEY_FILE": str(work / "receipt.key"),
                }
                sealed = "postgres_manager.security.sealed_execution"
                journal = inbox / f"{native_sha}.json"
                checkout = work / "authority"
                checkout.mkdir()
                packet = {"version": 1, "envelope": envelope, "source_sha": source_sha, "issue": 51}
                packet_path = work / "packet.json"
                packet_path.write_text(json.dumps(packet))
                packet_path.chmod(0o600)
                packet_sha = digest(packet)

                def execute(path=packet_path, sha=packet_sha):
                    return execute_sealed_security(api, policy, path, main_sha, sha)

                with (
                    patch.dict("os.environ", runtime),
                    patch(f"{sealed}.authority_root", return_value=checkout),
                    patch(f"{sealed}.revision", return_value=private_sha),
                    patch(f"{sealed}.git", return_value=b""),
                    patch(f"{sealed}.code_git") as git,
                    patch(f"{sealed}.verify_authority_layout") as layout,
                    patch(f"{sealed}.verified_commit", return_value=True) as signed,
                    patch(f"{sealed}.main_protection") as protected_tip,
                    patch(f"{sealed}.report") as report,
                ):
                    merge_base = ("merge-base", code_sha, main_sha)
                    git_output = {
                        ("rev-parse", "HEAD"): code_sha.encode(),
                        merge_base: b"",
                        ("status", "--porcelain", "--untracked-files=all", "--ignored"): b"",
                    }
                    git.side_effect = lambda *command: git_output[command]
                    with self.assertRaisesRegex(Invalid, "fora da autoridade"):
                        execute(checkout / "packet.json")
                    with self.assertRaisesRegex(Invalid, "digest selecionado"):
                        execute(sha="0" * 64)
                    packet_path.chmod(0o640)
                    with self.assertRaisesRegex(Invalid, "acesso exclusivo"):
                        execute()
                    packet_path.chmod(0o600)
                    with (
                        patch.dict("os.environ", {"PGMANAGER_SEALED_SECURITY_ENABLED": "false"}),
                        self.assertRaises(Blocked),
                    ):
                        execute()
                    with self.assertRaisesRegex(Blocked, "checkouts fixados"):
                        execute()
                    git_output[merge_base] = code_sha.encode()
                    signed.return_value = False
                    with self.assertRaisesRegex(Blocked, "checkouts fixados"):
                        execute()
                    signed.return_value = True
                    layout.side_effect = Invalid("workflow divergente")
                    with self.assertRaisesRegex(Invalid, "workflow divergente"):
                        execute()
                    layout.side_effect = None
                    self.assertFalse(journal.exists())
                    protected_tip.side_effect = Blocked("main changed before issuing")
                    with self.assertRaisesRegex(Blocked, "before issuing"):
                        execute()
                    self.assertFalse((inbox / f".{native_sha}.lock").exists())
                    protected_tip.side_effect = None
                    with self.assertRaisesRegex(ValueError, "Estado da CA incompleto"):
                        execute()
                    self.assertFalse(journal.exists())
                    self.assertEqual(list((ca / "issued").iterdir()), [])
                    (ca / "index.txt").touch()
                    protected_tip.side_effect = [
                        None,
                        None,
                        None,
                        Blocked("main changed after issuing"),
                    ]
                    with self.assertRaisesRegex(Blocked, "main changed"):
                        execute()
                    self.assertEqual(len(list((ca / "issued").glob("*.pem"))), 1)
                    self.assertNotIn("receipt", read(journal))
                    report.assert_not_called()
                    protected_tip.side_effect = None
                    self.assertEqual(execute(), 0)
                    git.assert_any_call("merge-base", code_sha, main_sha)
                    payload = read(journal)["receipt"]["payload"]
                    self.assertEqual(payload["decision_commit"], "e" * 40)
                    self.assertEqual(
                        payload["scope"]["system_identifier_sha256"],
                        digest(instance["system_identifier"]),
                    )
                    self.assertEqual(len(list((ca / "issued").glob("*.pem"))), 1)
                    self.assertEqual(report.call_args.args[1]["repository"], authority)
