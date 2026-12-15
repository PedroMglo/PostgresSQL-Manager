import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from postgres_manager.adapters import docker  # noqa: E402
from postgres_manager.operations import backup, recovery, state  # noqa: E402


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

    def test_incomplete_copy_rejected(self):
        with self.assertRaises(ValueError):
            recovery.copy_fingerprints(b"COPY public.t FROM stdin;\na\n")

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
        content = {
            "contract": "postgres-ops.backup.v1",
            "databases": [],
            "files": {"db.dump": "0" * 64},
        }
        with tarfile.open(archive, "w") as tar:
            for name, value in [
                ("manifest.json", json.dumps(content).encode()),
                ("db.dump", b"changed"),
            ]:
                member = tarfile.TarInfo(name)
                member.size = len(value)
                tar.addfile(member, io.BytesIO(value))
        with self.assertRaises(ValueError):
            backup.safe_unpack(archive, self.area / "out")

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
