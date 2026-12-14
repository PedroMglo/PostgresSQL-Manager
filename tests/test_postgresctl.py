import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "ctl", Path(__file__).resolve().parents[1] / "scripts/postgresctl.py"
)
ctl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctl)


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.area = Path(self.tmp.name)
        self.state_patch = patch.object(ctl, "STATE", self.area)
        self.state_patch.start()

    def tearDown(self):
        self.state_patch.stop()
        self.tmp.cleanup()

    def test_psql_no_rc_no_password_prompt_and_separate_database(self):
        args = ctl.psql_args("synthetic", "demo")
        self.assertEqual(args[-4], "postgres")
        self.assertIn("-X", args)
        self.assertIn("-w", args)
        self.assertIn("PGDATABASE=demo", args)

    def test_queries_are_read_only_with_bounded_lock_wait(self):
        with patch.object(ctl, "run", return_value=b"[]") as run:
            ctl.query("SELECT 1")
        sql = run.call_args.kwargs["data"].decode()
        self.assertTrue(sql.startswith("BEGIN READ ONLY;"))
        self.assertIn("statement_timeout='15s'", sql)
        self.assertIn("lock_timeout='2s'", sql)

    def test_row_order_does_not_change_fingerprint(self):
        a = b"COPY public.t (x) FROM stdin;\na\nb\na\n\\.\n"
        b = b"COPY public.t (x) FROM stdin;\na\na\nb\n\\.\n"
        self.assertEqual(ctl.copy_fingerprints(a), ctl.copy_fingerprints(b))
        self.assertNotEqual(
            ctl.copy_fingerprints(a), ctl.copy_fingerprints(b.replace(b"b\n", b"c\n"))
        )

    def test_duplicates_and_sequences_are_checked(self):
        a = b"COPY public.t (x) FROM stdin;\na\na\n\\.\nSELECT pg_catalog.setval('s', 2, true);\n"
        self.assertNotEqual(
            ctl.copy_fingerprints(a), ctl.copy_fingerprints(a.replace(b"a\na", b"a"))
        )
        self.assertNotEqual(
            ctl.copy_fingerprints(a), ctl.copy_fingerprints(a.replace(b"2, true", b"3, true"))
        )

    def test_incomplete_copy_rejected(self):
        with self.assertRaises(ValueError):
            ctl.copy_fingerprints(b"COPY public.t FROM stdin;\na\n")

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
                ctl.safe_unpack(archive, self.area / "out")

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
            ctl.safe_unpack(archive, self.area / "out")

    def test_key_never_overwritten_and_modes_checked(self):
        os.chmod(self.area, 0o700)
        old = os.umask(0o077)
        try:
            ctl.init_backup()
            original = (self.area / "recovery.key").read_bytes()
            with self.assertRaises(FileExistsError):
                ctl.init_backup()
            self.assertEqual((self.area / "recovery.key").read_bytes(), original)
            os.chmod(self.area / "recovery.key", 0o644)
            with self.assertRaises(ValueError):
                ctl.secure_key()
        finally:
            os.umask(old)

    def test_lock_contention_rejected(self):
        with ctl.operation_lock():
            with self.assertRaises(RuntimeError), ctl.operation_lock():
                pass

    def test_missing_backup_is_not_ok(self):
        self.assertEqual(ctl.backup_status()["status"], "MISSING")

    def test_offsite_requires_mounted_independent_filesystem(self):
        with patch.dict(os.environ, {"POSTGRES_OPS_OFFSITE_MOUNT": str(self.area)}):
            with self.assertRaises(RuntimeError):
                ctl.sync_offsite()

    def test_subprocess_failure_does_not_expose_stderr(self):
        import subprocess

        with patch.object(
            ctl.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 3, b"", b"synthetic-sensitive-value"),
        ):
            with self.assertRaises(RuntimeError) as error:
                ctl.run(["docker", "exec"])
        self.assertNotIn("synthetic-sensitive-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()
