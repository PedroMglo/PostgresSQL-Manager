import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from scripts.pgmanager.contracts import Invalid, digest, request  # noqa: E402

from postgres_manager.administration.contracts import Invalid as RecoveryInvalid  # noqa: E402
from postgres_manager.catalog import Catalog  # noqa: E402
from postgres_manager.operations import (  # noqa: E402
    backup,
    project_backup,
    project_restore,
    requests,
)
from postgres_manager.operations.authority import job_receipt  # noqa: E402
from postgres_manager.operations.project_recovery_proof import (  # noqa: E402
    verify_project_backup,
    verify_project_recovery,
)
from postgres_manager.operations.project_window import project_window_verifier  # noqa: E402


class ProjectBackupTests(unittest.TestCase):
    def setUp(self):
        area = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(area)
        value = json.loads((ROOT / "templates/catalog.example.json").read_text())
        next(item for item in value["projects"] if item["id"] == "example-dev")[
            "request_project"
        ] = "example"
        base = next(db for db in value["databases"] if db["id"] == "dev-app")
        for i in range(3):
            value["databases"].append(base | {"id": f"dev-extra-{i}", "name": f"demo_extra_{i}"})
        self.catalog = Catalog(value)
        self.ids = [row["id"] for row in value["databases"] if row["project"] == "example-dev"]
        self.live = [
            {
                "name": item["name"],
                "oid": 30001 + i,
                "owner": self.catalog.get("roles", item["owner"])["name"],
                "allow_connections": True,
                "is_template": False,
            }
            for i, item in enumerate(self.catalog.get("databases", db) for db in self.ids)
        ]
        instance = self.catalog.get("instances", "test-dev")
        self.source = {key: instance[key] for key in ("system_identifier", "major")}

    def scope(self, **overrides):
        approved = {
            "project": "example-dev",
            "instance": "test-dev",
            "database_ids": self.ids,
            "live": self.live,
            "source": self.source,
            "window_sha256": "1" * 64,
            "role_baseline_sha256": "2" * 64,
            "restore_image": "sha256:" + "3" * 64,
        }
        return project_backup.project_scope(self.catalog, **(approved | overrides))

    def test_scope_accepts_exact_four_and_rejects_drift(self):
        self.assertEqual(len(self.scope()["databases"]), 4)
        for changes in (
            {"database_ids": self.ids[:-1]},
            {"database_ids": self.ids[:-1] + ["prd-app"]},
            {"database_ids": self.ids + [self.ids[-1]]},
            {"live": [*self.live, self.live[0] | {"name": "unrelated"}]},
            {"live": [self.live[0], self.live[1] | {"oid": self.live[0]["oid"]}, *self.live[2:]]},
            {"live": [self.live[0] | {"owner": "wrong"}, *self.live[1:]]},
            {"source": self.source | {"major": 99}},
            {"role_baseline_sha256": "unknown"},
            {"window_sha256": "unknown"},
            {"restore_image": "postgres:18"},
        ):
            with self.subTest(fields=changes.keys()), self.assertRaises(ValueError):
                self.scope(**changes)

    def write_tar(self, manifest, dumps, name):
        archive = self.root / f"{name}.tar"
        with tarfile.open(archive, "w") as bundle:
            for path, data in (
                {project_backup.MANIFEST: json.dumps(manifest).encode()} | dumps
            ).items():
                entry = tarfile.TarInfo(path)
                entry.size = len(data)
                bundle.addfile(entry, io.BytesIO(data))
        return archive

    def test_signed_recovery_proof_binds_capture_copy_and_restore(self):
        private, public = self.root / "issuer.key", self.root / "issuer.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
        scope = self.scope()
        common = {
            field: scope[field]
            for field in ("project", "source", "window_sha256", "role_baseline_sha256")
        } | {"scope_sha256": digest(scope)}
        archive_started_at = datetime.now(timezone.utc) - timedelta(days=2)
        archive = {
            "archive": archive_started_at.strftime("pgproject-%Y%m%dT%H%M%S%fZ.gpg"),
            "sha256": "a" * 64,
        }
        capture = {
            "status": "PASS",
            **common,
            **archive,
            "databases": 4,
            "independent_copy": {
                "status": "PASS",
                **archive,
                "local_file": {"device": 1},
                "offsite_file": {"device": 2},
            },
        }
        restore = {
            "status": "PASS",
            **common,
            "archive_sha256": archive["sha256"],
            "restore_image": scope["restore_image"],
            "independent_copy_verified": True,
            "role_security_comparison": "PASS",
            "databases": [
                {
                    "name": database["name"],
                    "data_comparison": "PASS",
                    "schema_security_comparison": "PASS",
                }
                for database in scope["databases"]
            ],
        }
        binding = {
            "version": 1,
            "receipt_project": "example",
            "scope": scope,
            "issuer_key_sha256": hashlib.sha256(public.read_bytes()).hexdigest(),
        }
        for action, request_hash, issue in (
            ("project-backup", "b", 10),
            ("project-restore-test", "c", 11),
        ):
            binding[action] = {
                "request_sha256": request_hash * 64,
                "manager_commit": "d" * 40,
                "decision_commit": "e" * 40,
                "decision_pr": issue + 4,
                "issue": issue,
            }

        def signed(action, evidence):
            approval = binding[action]
            grant = {
                "request": {
                    "project": "example",
                    "kind": "maintenance-operation",
                    "spec": {
                        "environment": scope["environment"],
                        "instance": scope["instance"],
                        "action": action,
                    },
                },
                "request_sha256": approval["request_sha256"],
                "merge_commit": approval["decision_commit"],
                "pr": approval["decision_pr"],
                "issue": approval["issue"],
                "system_identifier": scope["source"]["system_identifier"],
            }
            with patch.dict(os.environ, {"GITHUB_RUN_ID": "123"}):
                receipt = job_receipt(grant, private, approval["manager_commit"], evidence)
            return {"status": "COMPLETE", "evidence": evidence, "receipt": receipt}

        first = signed("project-backup", capture)
        second = signed("project-restore-test", restore)
        audit_time = datetime.now(timezone.utc) + timedelta(days=1)
        proof = verify_project_recovery(binding, first, second, public, now=audit_time)
        self.assertEqual(
            (proof["status"], proof["databases"], proof["archive_sha256"]),
            ("PROJECT_RECOVERY_VERIFIED", 4, archive["sha256"]),
        )
        inputs = []
        for name, value in (("binding", binding), ("capture", first), ("restore", second)):
            path = self.root / f"{name}.json"
            path.write_text(json.dumps(value))
            inputs.append(path)
        cli = subprocess.run(
            [
                sys.executable,
                ROOT / "postgresctl",
                "admin",
                "verify-project-recovery",
                *inputs,
                public,
            ],
            cwd=ROOT,
            capture_output=True,
            check=True,
            timeout=15,
        )
        self.assertEqual(json.loads(cli.stdout), proof)
        capture_binding = self.root / "capture-binding.json"
        capture_binding.write_text(
            json.dumps(
                {key: value for key, value in binding.items() if key != "project-restore-test"}
            )
        )
        capture_command = [
            sys.executable,
            ROOT / "postgresctl",
            "admin",
            "verify-project-backup",
            capture_binding,
            inputs[1],
            public,
        ]
        checked = subprocess.run(
            capture_command, cwd=ROOT, capture_output=True, check=True, timeout=15
        )
        copied = json.loads(checked.stdout)
        self.assertEqual(
            (copied["status"], copied["archive"], copied["archive_sha256"], copied["databases"]),
            ("PROJECT_BACKUP_VERIFIED", archive["archive"], archive["sha256"], 4),
        )
        self.assertEqual(datetime.fromisoformat(copied["captured_at"]), archive_started_at)
        self.assertGreater(
            datetime.fromisoformat(copied["verified_at"]) - archive_started_at, timedelta(days=1)
        )
        self.assertNotIn("restore_request_sha256", copied)
        capture_only = {
            key: value for key, value in binding.items() if key != "project-restore-test"
        }
        first_database, *remaining_databases = scope["databases"]
        for replacement in (
            first_database | {"name": "unapproved_database"},
            first_database | {"oid": first_database["oid"] + 1},
        ):
            changed_scope = scope | {"databases": [replacement, *remaining_databases]}
            with (
                self.subTest(replacement=replacement),
                self.assertRaisesRegex(RecoveryInvalid, "captura"),
            ):
                verify_project_backup(
                    capture_only | {"scope": changed_scope}, first, public, now=audit_time
                )
        same_device = capture["independent_copy"] | {"offsite_file": {"device": 1}}
        future_name = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime(
            "pgproject-%Y%m%dT%H%M%S%fZ.gpg"
        )
        future_copy = capture["independent_copy"] | {"archive": future_name}
        for invalid, message in (
            (
                signed("project-backup", capture | {"independent_copy": same_device}),
                "cópia independente",
            ),
            (
                signed(
                    "project-backup",
                    capture | {"archive": future_name, "independent_copy": future_copy},
                ),
                "posterior",
            ),
        ):
            inputs[1].write_text(json.dumps(invalid))
            rejected = subprocess.run(capture_command, cwd=ROOT, capture_output=True, timeout=15)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertFalse(rejected.stdout)
            self.assertIn(message, rejected.stderr.decode())
        for invalid in (
            second | {"evidence": restore | {"databases": []}},
            signed("project-restore-test", restore | {"archive_sha256": "f" * 64}),
            signed("project-restore-test", restore | {"databases": restore["databases"][:-1]}),
            signed("project-restore-test", restore | {"scope_sha256": "f" * 64}),
            signed(
                "project-restore-test",
                {key: value for key, value in restore.items() if key != "scope_sha256"},
            ),
            first,
        ):
            with self.assertRaises(RecoveryInvalid):
                verify_project_recovery(binding, first, invalid, public, now=audit_time)
        copy = capture["independent_copy"] | {"offsite_file": {"device": 1}}
        with self.assertRaises(RecoveryInvalid):
            verify_project_recovery(
                binding,
                signed("project-backup", capture | {"independent_copy": copy}),
                second,
                public,
                now=audit_time,
            )

    def test_exact_manifest_and_dump_content_before_restore(self):
        scope = self.scope()
        dumps = {row["file"]: f"synthetic {row['name']}".encode() for row in scope["databases"]}
        for name, data in dumps.items():
            (self.root / name).write_bytes(data)
        manifest = project_backup.archive_manifest(scope, self.root)
        archive = self.write_tar(manifest, dumps, "clean")
        out = self.root / "restore"
        out.mkdir(mode=0o700)
        self.assertEqual(
            project_backup.unpack_project_archive(archive, out, expected_scope=scope), manifest
        )
        self.assertEqual({path.name: path.read_bytes() for path in out.iterdir()}, dumps)
        with self.assertRaisesRegex(ValueError, "Contrato de backup desconhecido"):
            backup.safe_unpack(archive, self.root / "cluster-reader")

        first = sorted(dumps)[0]
        for name, record, contents in (
            ("fifth", manifest, dumps | {"db-004.dump": b"unapproved"}),
            ("cluster", manifest, dumps | {"globals.sql": b"unapproved"}),
            ("traversal", manifest, dumps | {"../outside": b"unapproved"}),
            (
                "changed_baseline",
                manifest | {"scope": scope | {"role_baseline_sha256": "a" * 64}},
                dumps,
            ),
            ("changed_window", manifest | {"scope": scope | {"window_sha256": "b" * 64}}, dumps),
            ("tampered_bytes", manifest, dumps | {first: b"x" * len(dumps[first])}),
        ):
            with self.subTest(name=name):
                out = self.root / name
                out.mkdir(mode=0o700)
                with self.assertRaises(ValueError):
                    project_backup.unpack_project_archive(
                        self.write_tar(record, contents, name), out, expected_scope=scope
                    )
                self.assertEqual(list(out.iterdir()), [])

    def test_copy_only_the_approved_archive_to_an_independent_device(self):
        tmpfs = Path("/dev/shm")
        if not tmpfs.is_dir() or self.root.stat().st_dev == tmpfs.stat().st_dev:
            self.skipTest("requires two fixture filesystem devices")
        destination = Path(self.enterContext(tempfile.TemporaryDirectory(dir=tmpfs)))
        fd = os.open(destination, os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        source = self.root / "pgproject-20261220T003010123456Z.gpg"
        source.write_bytes(b"synthetic encrypted archive")
        digest = backup.sha256(source)
        prior = {
            f"pgops-202612{day:02d}T000000000000Z.gpg": b"existing independent backup"
            for day in range(1, 17)
        }
        for name, data in prior.items():
            (destination / name).write_bytes(data)
        with patch.object(
            project_backup, "offsite_directory", return_value=nullcontext((destination, fd))
        ) as offsite:
            with self.assertRaisesRegex(ValueError, "difere do SHA-256"):
                project_backup.copy_project_archive(source, expected_sha256="0" * 64)
            with self.assertRaisesRegex(RuntimeError, "registada está ausente"):
                project_backup.copy_project_archive(
                    source, expected_sha256=digest, verify_only=True
                )
            offsite.assert_called_with(create=False)
            self.assertFalse((destination / source.name).exists())
            proof = project_backup.copy_project_archive(source, expected_sha256=digest)
            self.assertEqual(proof["sha256"], digest)
            self.assertNotEqual(proof["local_file"]["device"], proof["offsite_file"]["device"])
            self.assertEqual(
                project_backup.copy_project_archive(
                    source, expected_sha256=digest, verify_only=True
                ),
                proof,
            )
            self.assertEqual(
                {path.name: path.read_bytes() for path in destination.iterdir()},
                prior | {source.name: source.read_bytes()},
            )
            (destination / source.name).write_bytes(b"wrong")
            with self.assertRaisesRegex(RuntimeError, "diverge"):
                project_backup.copy_project_archive(
                    source, expected_sha256=digest, verify_only=True
                )
            self.assertEqual((destination / source.name).read_bytes(), b"wrong")

    def test_role_baseline_requires_the_bound_scope_and_owned_role_set(self):
        scope = self.scope()
        owner = scope["databases"][0]["owner"]
        rows = [
            {"name": owner, "login": False, "connection_limit": -1},
            {"name": "fixture_reader", "login": True, "connection_limit": 3},
        ]
        baseline = {
            "contract": project_restore.ROLE_BASELINE,
            "project": scope["project"],
            "instance": scope["instance"],
            "roles": rows,
            "memberships": [{"group": owner, "member": "fixture_reader"}],
        }
        path = self.root / "role-baseline.json"

        def verify(value):
            path.write_text(json.dumps(value))
            return project_restore.load_role_baseline(
                path, scope | {"role_baseline_sha256": backup.sha256(path)}
            )

        roles, memberships = verify(baseline)
        statements = project_restore.role_baseline_sql(roles, memberships)
        self.assertIn(b"NOSUPERUSER", statements)
        self.assertIn(b"WITH ADMIN FALSE, INHERIT TRUE, SET FALSE", statements)
        self.assertNotIn(b"PASSWORD", statements)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            project_restore.load_role_baseline(path, scope)
        for invalid in (
            baseline | {"project": "wrong"},
            baseline | {"roles": rows[1:]},
            baseline | {"roles": rows + [rows[-1]]},
            baseline | {"roles": rows + [rows[-1] | {"name": "pg_read_all_data"}]},
            baseline | {"roles": [rows[0] | {"password": "forbidden"}, rows[1]]},
            baseline | {"memberships": [{"group": "other_project", "member": "fixture_reader"}]},
        ):
            with self.assertRaises(ValueError):
                verify(invalid)

    def test_scoped_restore_uses_protected_scope_and_never_uses_global_restore(self):
        scope = self.scope()
        owner = scope["databases"][0]["owner"]
        baseline = self.root / "role-baseline.json"
        baseline.write_text(
            json.dumps(
                {
                    "contract": project_restore.ROLE_BASELINE,
                    "project": scope["project"],
                    "instance": scope["instance"],
                    "roles": [{"name": owner, "login": False, "connection_limit": -1}],
                    "memberships": [],
                }
            )
        )
        scope["role_baseline_sha256"] = backup.sha256(baseline)
        scope_file = self.root / "scope.json"
        scope_file.write_text(json.dumps(scope))
        spec = {
            "action": "project-restore-test",
            "instance": "test-dev",
            "environment": "dev",
            "catalog_sha256": digest(self.catalog.value),
            "archive_name": "pgproject-20261220T003010123456Z.gpg",
            "archive_sha256": "a" * 64,
            "scope_sha256": digest(scope),
        }
        item = {
            "version": 1,
            "kind": "maintenance-operation",
            "operation": "execute",
            "project": "example",
            "id": "fixture_restore",
            "depends_on": [],
            "spec": spec,
        }
        request(item)
        for invalid in (
            {key: value for key, value in spec.items() if key != "scope_sha256"},
            spec | {"archive_name": "../pgproject-20261220T003010123456Z.gpg"},
            spec | {"action": "restore-test"},
        ):
            with self.assertRaises(Invalid):
                request(item | {"spec": invalid})

        grant = {"request": item, "source": {"repository": "example/authority"}}
        policy = {"repository": "example/authority"}
        instance = self.catalog.get("instances", "test-dev")
        proof = {
            key: scope[key]
            for key in (
                "project",
                "source",
                "restore_image",
                "window_sha256",
                "role_baseline_sha256",
            )
        }
        proof.update(
            status="PASS",
            scope_sha256=digest(scope),
            archive_sha256="a" * 64,
            role_security_comparison="PASS",
            independent_copy_verified=True,
            databases=[
                {
                    "name": row["name"],
                    "data_comparison": "PASS",
                    "schema_security_comparison": "PASS",
                }
                for row in scope["databases"]
            ],
        )
        inputs = {
            "PGMANAGER_RECEIPT_KEY_FILE": self.root / "receipt-key",
            "PGMANAGER_PROJECT_BACKUP_SCOPE_FILE": scope_file,
            "PGMANAGER_PROJECT_ROLE_BASELINE_FILE": baseline,
        }
        journal = self.root / "journal"
        with (
            patch.dict(os.environ, {"PGMANAGER_OPERATION_STATE": str(journal)}),
            patch.object(
                requests, "instance_job", return_value=(grant, lambda: None, self.catalog, instance)
            ),
            patch.object(requests, "private_input", side_effect=inputs.__getitem__),
            patch.object(requests, "preflight_key"),
            patch.object(requests, "source_identity", return_value=self.source),
            patch.object(requests, "restore_project_archive", return_value=proof) as restore,
            patch.object(requests.subprocess, "run") as global_restore,
            patch.object(requests, "job_receipt", return_value={"verified": True}) as sign,
            patch.object(requests, "report"),
        ):
            self.assertEqual(requests.execute_maintenance(None, policy, "rev", "a" * 64, None), 0)
            restore.assert_called_once_with(
                spec["archive_name"],
                expected_sha256=spec["archive_sha256"],
                scope=scope,
                role_baseline=baseline,
            )
            global_restore.assert_not_called()
            sign.assert_called_once()
            self.assertEqual(requests.execute_maintenance(None, policy, "rev", "a" * 64, None), 0)
            restore.assert_called_once()

            sign.reset_mock()
            restore.return_value = proof | {"independent_copy_verified": False}
            with self.assertRaisesRegex(requests.Blocked, "cópia independente"):
                requests.execute_maintenance(None, policy, "rev", "b" * 64, None)
            sign.assert_not_called()
            scope_file.write_text(json.dumps(scope | {"window_sha256": "f" * 64}))
            with self.assertRaisesRegex(requests.Blocked, "digest protegido"):
                requests.execute_maintenance(None, policy, "rev", "c" * 64, None)
            self.assertFalse((journal / ("c" * 64 + ".json")).exists())

    def test_window_verifier_requires_live_scope_and_does_not_forward_runner_token(self):
        verifier = self.root / "window.py"
        verifier.write_text(
            "import json, os, sys\n"
            "assert not os.environ.get('GH_TOKEN')\n"
            "request = json.load(sys.stdin)\n"
            "print(json.dumps(request | {'status': 'HELD'}))\n"
        )
        scope = self.scope()
        checksum = backup.sha256(verifier)
        with patch.dict(os.environ, {"GH_TOKEN": "synthetic-runner-secret"}):
            check = project_window_verifier(verifier, checksum, scope)
            self.assertEqual(check(), scope["window_sha256"])
        verifier.write_text(
            "import json, sys\n"
            "request = json.load(sys.stdin)\n"
            "print(json.dumps(request | {'status': 'HELD', 'challenge': 'stale'}))\n"
        )
        with self.assertRaisesRegex(requests.Blocked, "SHA-256"):
            project_window_verifier(verifier, checksum, scope)
        with self.assertRaisesRegex(requests.Blocked, "desafio"):
            project_window_verifier(verifier, backup.sha256(verifier), scope)()

    def test_approved_capture_retries_only_the_copy(self):
        scope = self.scope()
        archive = "pgproject-20261220T003010123456Z.gpg"
        spec = {
            "action": "project-backup",
            "instance": "test-dev",
            "environment": "dev",
            "catalog_sha256": digest(self.catalog.value),
            "scope_sha256": digest(scope),
            "window_verifier_sha256": "a" * 64,
        }
        item = {
            "version": 1,
            "kind": "maintenance-operation",
            "operation": "execute",
            "project": "example",
            "id": "fixture_backup",
            "depends_on": [],
            "spec": spec,
        }
        request(item)
        for invalid in (
            {key: value for key, value in spec.items() if key != "window_verifier_sha256"},
            spec | {"archive_sha256": "a" * 64},
            spec | {"action": "backup"},
        ):
            with self.assertRaises(Invalid):
                request(item | {"spec": invalid})
        capture = {
            key: scope[key]
            for key in ("project", "source", "window_sha256", "role_baseline_sha256")
        } | {"scope_sha256": digest(scope)}
        capture.update(status="PASS", archive=archive, sha256="d" * 64, databases=4)
        copy = {
            "status": "PASS",
            "archive": archive,
            "sha256": "d" * 64,
            "local_file": {"device": 15},
            "offsite_file": {"device": 17},
        }
        grant = {"request": item, "source": {"repository": "example/authority"}}
        policy = {"repository": "example/authority"}
        instance = self.catalog.get("instances", "test-dev")
        journal = self.root / "journal"
        state = self.root / "pg-state"
        with (
            patch.dict(os.environ, {"PGMANAGER_OPERATION_STATE": str(journal)}),
            patch.object(requests, "STATE", state),
            patch.object(
                requests, "instance_job", return_value=(grant, lambda: None, self.catalog, instance)
            ),
            patch.object(requests, "private_input", return_value=self.root / "private-fixture"),
            patch.object(requests, "preflight_key"),
            patch.object(requests, "source_identity", return_value=self.source),
            patch.object(requests, "reviewed_project_scope", return_value=scope),
            patch.object(requests, "load_role_baseline"),
            patch.object(
                requests, "project_window_verifier", return_value=lambda: scope["window_sha256"]
            ),
            patch.object(requests, "capture_project_archive", return_value=capture) as dump,
            patch.object(
                requests,
                "copy_project_archive",
                side_effect=[
                    RuntimeError("destination unavailable"),
                    copy,
                    copy,
                    RuntimeError("recorded copy unavailable"),
                ],
            ) as replicate,
            patch.object(requests.subprocess, "run") as global_backup,
            patch.object(requests, "job_receipt", return_value={"verified": True}) as sign,
            patch.object(requests, "report") as report,
        ):
            with self.assertRaisesRegex(RuntimeError, "destination unavailable"):
                requests.execute_maintenance(None, policy, "rev", "a" * 64, None)
            sign.assert_not_called()
            self.assertEqual(
                json.loads((journal / ("a" * 64 + ".json")).read_text())["status"], "CAPTURED"
            )
            self.assertEqual(requests.execute_maintenance(None, policy, "rev", "a" * 64, None), 0)
            dump.assert_called_once()
            self.assertEqual(replicate.call_count, 2)
            replicate.assert_called_with(
                state / "project-backups" / archive, expected_sha256="d" * 64, verify_only=False
            )
            self.assertEqual(sign.call_args.args[-1]["independent_copy"], copy)
            self.assertEqual(requests.execute_maintenance(None, policy, "rev", "a" * 64, None), 0)
            replicate.assert_called_with(
                state / "project-backups" / archive, expected_sha256="d" * 64, verify_only=True
            )
            completed = journal / ("a" * 64 + ".json")
            previous_journal = completed.read_bytes()
            with self.assertRaisesRegex(RuntimeError, "recorded copy unavailable"):
                requests.execute_maintenance(None, policy, "rev", "a" * 64, None)
            self.assertEqual(completed.read_bytes(), previous_journal)
            self.assertEqual(sign.call_count, 2)
            self.assertEqual(report.call_count, 2)
            dump.assert_called_once()
            global_backup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
