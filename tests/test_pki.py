import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from postgres_manager.security.pki import inspect, issue, revoke  # noqa: E402


class CertificateLifecycle(unittest.TestCase):
    def test_issue_rotate_revoke_with_disposable_ca(self):
        with tempfile.TemporaryDirectory() as temporary:
            ca = Path(temporary)
            self.openssl(
                ca,
                "req",
                "-new",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "10",
                "-subj",
                "/CN=Disposable Fixture CA",
                "-keyout",
                "ca.key",
                "-out",
                "ca.crt",
            )
            (ca / "ca.key").chmod(0o600)
            (ca / "index.txt").touch()
            (ca / "serial").write_text("01\n")
            (ca / "crlnumber").write_text("01\n")
            original_ca = (ca / "ca.crt").read_bytes()
            self.openssl(
                ca,
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=ignored",
                "-addext",
                "basicConstraints=CA:true",
                "-keyout",
                "client.key",
                "-out",
                "client.csr",
            )
            csr = ca / "client.csr"
            with self.assertRaisesRegex(ValueError, "CA mudou"):
                issue(ca, csr, "fixture", days=5, expected_ca="a" * 64)
            with self.assertRaisesRegex(ValueError, "CSR mudou"):
                issue(ca, csr, "fixture", days=5, expected_csr="b" * 64)
            self.assertEqual(list((ca / "issued").iterdir()), [])
            old, proof = issue(ca, csr, "fixture", days=5)
            new, rotated = issue(ca, csr, "fixture", days=5)
            self.assertNotEqual(proof["serial"], rotated["serial"])
            self.assertTrue(inspect(old, ca / "ca.crt")["valid_client_chain"])
            self.assertEqual(original_ca, (ca / "ca.crt").read_bytes())
            with self.assertRaises(ValueError):
                revoke(ca, old, rotated["sha256"])
            for _ in range(2):
                crl = revoke(ca, old, proof["sha256"])
                denied = self.openssl(
                    ca,
                    "verify",
                    "-CAfile",
                    "ca.crt",
                    "-CRLfile",
                    str(crl),
                    "-crl_check",
                    str(old),
                    check=False,
                )
                self.assertIn(b"certificate revoked", denied.stderr)
                self.openssl(
                    ca, "verify", "-CAfile", "ca.crt", "-CRLfile", str(crl), "-crl_check", str(new)
                )

    @staticmethod
    def openssl(ca, *args, check=True):
        return subprocess.run(["openssl", *args], cwd=ca, check=check, capture_output=True)
