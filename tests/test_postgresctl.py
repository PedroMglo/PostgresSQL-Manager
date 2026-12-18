import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scripts.pgmanager.postgres import Blocked  # noqa: E402

from postgres_manager.adapters import docker  # noqa: E402
from postgres_manager.operations import backup, recovery, requests, state  # noqa: E402
from postgres_manager.operations.requests import restore_security_verified  # noqa: E402


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.area = Path(self.tmp.name)
        for module in (docker, backup, state):
            patcher = patch.object(module, "STATE", self.area)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_psql_no_rc_no_password_prompt_and_separate_database(self):
        args = docker.psql_args("synthetic", "demo")
        self.assertEqual(args[-4], "postgres")
        self.assertIn("-X", args)
        self.assertIn("-w", args)
        self.assertIn("PGDATABASE=demo", args)

    def test_queries_are_read_only_with_bounded_lock_wait(self):
        with patch.object(docker, "run", return_value=b"[]") as run:
            docker.query("SELECT 1")
        sql = run.call_args.kwargs["data"].decode()
        self.assertTrue(sql.startswith("BEGIN READ ONLY;"))
        self.assertIn("statement_timeout='15s'", sql)
        self.assertIn("lock_timeout='2s'", sql)

    def test_row_order_does_not_change_fingerprint(self):
        a = b"COPY public.t (x) FROM stdin;\na\nb\na\n\\.\n"
        b = b"COPY public.t (x) FROM stdin;\na\na\nb\n\\.\n"
        self.assertEqual(recovery.copy_fingerprints(a), recovery.copy_fingerprints(b))
        self.assertNotEqual(
            recovery.copy_fingerprints(a), recovery.copy_fingerprints(b.replace(b"b\n", b"c\n"))
        )

    def test_duplicates_and_sequences_are_checked(self):
        a = b"COPY public.t (x) FROM stdin;\na\na\n\\.\nSELECT pg_catalog.setval('s', 2, true);\n"
        self.assertNotEqual(
            recovery.copy_fingerprints(a), recovery.copy_fingerprints(a.replace(b"a\na", b"a"))
        )
        self.assertNotEqual(
            recovery.copy_fingerprints(a),
            recovery.copy_fingerprints(a.replace(b"2, true", b"3, true")),
        )

    def test_large_object_contents_and_permissions_are_checked(self):
        dump = (
            b"SELECT pg_catalog.lo_create('42001');\n"
            b"ALTER LARGE OBJECT 42001 OWNER TO fixture_owner;\n"
            b"SELECT pg_catalog.lo_open('42001', 131072);\n"
            b"SELECT pg_catalog.lowrite(0, '\\x61626300646566');\n"
            b"SELECT pg_catalog.lo_close(0);\n"
            b"GRANT SELECT ON LARGE OBJECT 42001 TO fixture_reader;\n"
        )
        expected = recovery.copy_fingerprints(dump)
        for old, new in (
            (b"61626300646566", b"00000000000000"),
            (b"fixture_reader", b"fixture_other"),
            (b"fixture_owner", b"fixture_other"),
        ):
            with self.subTest(old=old):
                self.assertNotEqual(expected, recovery.copy_fingerprints(dump.replace(old, new)))

    def test_incomplete_copy_rejected(self):
        with self.assertRaises(ValueError):
            recovery.copy_fingerprints(b"COPY public.t FROM stdin;\na\n")

    def test_metadata_fingerprint_ignores_only_dump_header_versions_and_restrict_keys(self):
        dump = (
            b"-- PostgreSQL database dump\n\n\\restrict abc123\n\n"
            b"-- Dumped by pg_dump version 18.7\n\n"
            b"CREATE FUNCTION f() RETURNS integer AS $$\n"
            b"-- Dumped by pg_dump version application\nSELECT 1\n$$ LANGUAGE sql;\n"
            b"GRANT SELECT ON example TO reader;\n\n\\unrestrict abc123\n"
        )
        changed_envelope = dump.replace(b"18.7", b"18.8").replace(b"abc123", b"cba321")
        self.assertEqual(
            recovery.dump_metadata_fingerprint(dump),
            recovery.dump_metadata_fingerprint(changed_envelope),
        )
        for change in (
            dump.replace(b"TO reader", b"TO PUBLIC"),
            dump.replace(b"application", b"comment"),
        ):
            self.assertNotEqual(
                recovery.dump_metadata_fingerprint(dump), recovery.dump_metadata_fingerprint(change)
            )
        with self.assertRaisesRegex(ValueError, "restrição"):
            recovery.dump_metadata_fingerprint(
                dump.replace(b"unrestrict abc123", b"unrestrict bad")
            )

    def test_restore_receipt_requires_complete_metadata_proof_of_the_approved_archive(self):
        archive = "a" * 64
        data_only = {
            "status": "PASS",
            "archive_sha256": archive,
            "databases": [{"data_comparison": "PASS"}],
        }
        self.assertFalse(restore_security_verified(data_only, archive))
        verified = data_only | {
            "global_security_comparison": "PASS",
            "databases": [{"data_comparison": "PASS", "schema_security_comparison": "PASS"}],
        }
        self.assertTrue(restore_security_verified(verified, archive))
        self.assertFalse(restore_security_verified(verified, "b" * 64))
        self.assertFalse(restore_security_verified(verified | {"databases": []}, archive))
        self.assertFalse(
            restore_security_verified(verified | {"global_security_comparison": "FAIL"}, archive)
        )

    def test_maintenance_receipt_requires_source_evidence_from_the_approved_instance(self):
        source = {"system_identifier": "100", "major": 18}
        instance = source | {"id": "mesh-prd", "environment": "prd"}
        grant = {
            "request": {"spec": {"action": "backup"}},
            "source": {"repository": "example/private-authority"},
        }
        policy = {"repository": "example/private-authority"}
        with (
            patch.dict(os.environ, {"PGMANAGER_OPERATION_STATE": str(self.area)}),
            patch.object(requests, "instance_job", return_value=(grant, Mock(), None, instance)),
            patch.object(requests, "private_input"),
            patch.object(requests, "preflight_key"),
            patch.object(requests, "source_identity", return_value=source),
            patch.object(requests.subprocess, "run") as run,
            patch.object(requests, "job_receipt", return_value={}) as sign,
            patch.object(requests, "report") as report,
        ):
            run.return_value = Mock(
                returncode=0, stdout=json.dumps({"status": "PASS", "source": source})
            )
            self.assertEqual(requests.execute_maintenance(None, policy, "rev", "a" * 64, None), 0)
            self.assertEqual(run.call_args.args[0][-3:], ["--expected-source", "100", "18"])
            self.assertEqual(sign.call_args.args[0]["system_identifier"], "100")
            sign.reset_mock()
            report.reset_mock()
            run.return_value = Mock(
                returncode=0,
                stdout=json.dumps({"status": "PASS", "source": source | {"major": 17}}),
            )
            with self.assertRaisesRegex(Blocked, "origem PostgreSQL"):
                requests.execute_maintenance(None, policy, "rev", "b" * 64, None)
            sign.assert_not_called()
            report.assert_not_called()
            grant["request"]["spec"]["action"] = "maintenance-check"
            run.return_value = Mock(returncode=0, stdout="[]")
            self.assertEqual(requests.execute_maintenance(None, policy, "rev", "c" * 64, None), 0)
            self.assertNotIn("--expected-source", run.call_args.args[0])

    def test_tar_traversal_symlink_and_duplicates_rejected(self):
        for kind in ("path", "symlink", "duplicate"):
            archive = self.area / (kind + ".tar")
            with tarfile.open(archive, "w") as tar:
                member = tarfile.TarInfo("../escape" if kind == "path" else "item")
                if kind == "symlink":
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/etc/passwd"
                tar.addfile(member)
                if kind == "duplicate":
                    tar.addfile(member)
            with self.assertRaises(ValueError):
                backup.safe_unpack(archive, self.area / "out")

    def test_manifest_detects_corruption(self):
        archive = self.area / "backup.tar"
        globals_sql = b"-- synthetic globals"
        content = {
            "contract": "postgres-ops.backup.v1",
            "databases": [
                {"name": "fixture_domain", "file": "db-000.dump", "owner": "fixture_owner"}
            ],
            "files": {
                "globals.sql": hashlib.sha256(globals_sql).hexdigest(),
                "db-000.dump": "0" * 64,
            },
        }
        with tarfile.open(archive, "w") as tar:
            for name, value in [
                ("manifest.json", json.dumps(content).encode()),
                ("globals.sql", globals_sql),
                ("db-000.dump", b"changed"),
            ]:
                member = tarfile.TarInfo(name)
                member.size = len(value)
                tar.addfile(member, io.BytesIO(value))
        with self.assertRaisesRegex(ValueError, "Integridade do manifesto falhou"):
            backup.safe_unpack(archive, self.area / "out")

    def test_manifest_covers_globals_and_exact_database_inventory(self):
        contents = {"globals.sql": b"-- synthetic globals", "db-000.dump": b"synthetic"}
        files = {name: hashlib.sha256(value).hexdigest() for name, value in contents.items()}
        database = {"name": "fixture_domain", "file": "db-000.dump", "owner": "fixture_owner"}
        manifest = {"contract": "postgres-ops.backup.v1", "databases": [database], "files": files}

        def write_archive(name, declared, members):
            archive = self.area / f"{name}.tar"
            with tarfile.open(archive, "w") as tar:
                for member, value in (
                    members | {"manifest.json": json.dumps(declared).encode()}
                ).items():
                    entry = tarfile.TarInfo(member)
                    entry.size = len(value)
                    tar.addfile(entry, io.BytesIO(value))
            return archive

        valid = write_archive("valid", manifest, contents)
        self.assertEqual(backup.safe_unpack(valid, self.area / "valid"), manifest)
        extra_dump = "db-001.dump"
        for name, declarations, members in (
            (
                "undeclared-globals",
                manifest | {"files": {"db-000.dump": files["db-000.dump"]}},
                contents,
            ),
            ("undeclared-member", manifest, contents | {"extra": b"synthetic"}),
            (
                "duplicate-file",
                manifest | {"databases": [database, database | {"name": "other"}]},
                contents,
            ),
            (
                "duplicate-database",
                manifest
                | {
                    "databases": [database, database | {"file": extra_dump}],
                    "files": files | {extra_dump: files["db-000.dump"]},
                },
                contents | {extra_dump: contents["db-000.dump"]},
            ),
            (
                "orphan-dump",
                manifest | {"files": files | {extra_dump: files["db-000.dump"]}},
                contents | {extra_dump: contents["db-000.dump"]},
            ),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                backup.safe_unpack(write_archive(name, declarations, members), self.area / name)

    def test_key_never_overwritten_and_modes_checked(self):
        os.chmod(self.area, 0o700)
        old = os.umask(0o077)
        try:
            backup.init_backup()
            original = (self.area / "recovery.key").read_bytes()
            with self.assertRaises(FileExistsError):
                backup.init_backup()
            self.assertEqual((self.area / "recovery.key").read_bytes(), original)
            os.chmod(self.area / "recovery.key", 0o644)
            with self.assertRaises(ValueError):
                backup.secure_key()
        finally:
            os.umask(old)

    def test_lock_contention_rejected(self):
        with state.operation_lock():
            with self.assertRaises(RuntimeError), state.operation_lock():
                pass

    def test_missing_backup_is_not_ok(self):
        self.assertEqual(backup.backup_status()["status"], "MISSING")

    def test_offsite_requires_mounted_independent_filesystem(self):
        with patch.dict(os.environ, {"POSTGRES_OPS_OFFSITE_MOUNT": str(self.area)}):
            with self.assertRaises(RuntimeError):
                backup.sync_offsite()

    def test_offsite_receipt_does_not_verify_an_unmounted_destination(self):
        stored = self.area / "backups"
        stored.mkdir()
        archive = stored / "pgops-synthetic.gpg"
        archive.write_bytes(b"fixture")
        (self.area / "last-offsite.json").write_text(
            json.dumps(
                {"status": "PASS", "archive": archive.name, "sha256": backup.sha256(archive)}
            )
        )
        with patch.dict(os.environ, {"POSTGRES_OPS_OFFSITE_MOUNT": str(self.area)}):
            self.assertEqual(backup.backup_status()["independent_copy"], "UNAVAILABLE")
            self.assertEqual(
                backup.backup_status(verify_offsite=True)["independent_copy"], "UNAVAILABLE"
            )

    def test_offsite_status_reuses_metadata_or_verifies_both_hashes(self):
        stored = self.area / "backups"
        stored.mkdir()
        archive = stored / "pgops-synthetic.gpg"
        archive.write_bytes(b"archive")
        remote = self.area / archive.name
        remote.write_bytes(archive.read_bytes())
        receipt_path = self.area / "last-offsite.json"
        receipt = {"status": "PASS", "archive": archive.name, "sha256": backup.sha256(archive)}
        receipt_path.write_text(json.dumps(receipt))
        fd = os.open(self.area, os.O_DIRECTORY)
        try:
            with patch.object(
                backup, "offsite_directory", return_value=nullcontext((self.area, fd))
            ):
                self.assertEqual(backup.backup_status()["independent_copy"], "UNVERIFIED")
                self.assertEqual(
                    backup.backup_status(verify_offsite=True)["independent_copy"], "VERIFIED"
                )
                receipt_path.write_text(
                    json.dumps(
                        receipt
                        | {
                            "local_file": backup.file_snapshot(archive),
                            "offsite_file": backup.file_snapshot(remote),
                        }
                    )
                )
                with patch.object(backup, "sha256") as digest:
                    self.assertEqual(backup.backup_status()["independent_copy"], "VERIFIED")
                    digest.assert_not_called()
                remote.write_bytes(b"corrupt")
                self.assertEqual(backup.backup_status()["independent_copy"], "DRIFT")
                self.assertEqual(
                    backup.backup_status(verify_offsite=True)["independent_copy"], "DRIFT"
                )
                remote.unlink()
                self.assertEqual(backup.backup_status()["independent_copy"], "MISSING")
        finally:
            os.close(fd)

    def test_subprocess_failure_does_not_expose_stderr(self):
        import subprocess

        with patch.object(
            docker.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 3, b"", b"synthetic-sensitive-value"),
        ):
            with self.assertRaises(RuntimeError) as error:
                docker.run(["docker", "exec"])
        self.assertNotIn("synthetic-sensitive-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()
