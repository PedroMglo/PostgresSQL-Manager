"""Prova HBA/mTLS num cluster descartável e com CA sintética."""

import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg

IMAGE = "pgvector/pgvector:pg18-bookworm@sha256:38681dc6eaf55308e2a4c6de392d131652dcfac70e1263e35cd9b5ea3fe39782"


def run(*a, cwd=None):
    p = subprocess.run(a, cwd=cwd, check=True, capture_output=True, text=True, timeout=100)
    return p.stdout.strip()


def docker(*args):
    return run("docker", *args)


def ossl(area, *args):
    return run("openssl", *args, cwd=area)


def psql(name, *args):
    return docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-At", *args)


def reject(parameters, expected):
    try:
        with psycopg.connect(**parameters):
            raise AssertionError("Ligação mTLS indevida autorizada")
    except psycopg.OperationalError as error:
        assert expected in str(error), str(error)


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="pgmanager-mtls-") as area:
        root = Path(area)
        ossl(
            area,
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-subj",
            "/CN=PostgresSQL Manager Fixture CA",
            "-days",
            "1",
        )
        for kind, cn, usages in [
            (
                "server",
                "localhost",
                "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth",
            ),
            ("client", "fixture_tls", "extendedKeyUsage=clientAuth"),
            ("wrong", "fixture_wrong", "extendedKeyUsage=clientAuth"),
        ]:
            ossl(
                area,
                "req",
                "-new",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                kind + ".key",
                "-out",
                kind + ".csr",
                "-subj",
                "/CN=" + cn,
            )
            (root / "ext").write_text(usages + "\n")
            ossl(
                area,
                "x509",
                "-req",
                "-in",
                kind + ".csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                kind + ".crt",
                "-extfile",
                "ext",
                "-days",
                "1",
            )
        name = "pgmanager-mtls-" + secrets.token_hex(5)
        docker(
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "--publish",
            "127.0.0.1::5432",
            "--tmpfs",
            "/var/lib/postgresql:rw,size=1g",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
            "-e",
            "POSTGRES_PASSWORD=" + secrets.token_hex(20),
            IMAGE,
        )
        try:
            for i in range(60):
                try:
                    psql(name, "-c", "SELECT 1")
                    break
                except subprocess.CalledProcessError:
                    time.sleep(1)
            else:
                raise AssertionError("PostgreSQL fixture unavailable")
            docker("exec", name, "mkdir", "/tmp/fixture-tls")
            for f in ("server.crt", "server.key", "ca.crt"):
                docker("cp", str(root / f), f"{name}:/tmp/fixture-tls/{f}")
            docker(
                "exec", "-u", "root", name, "chown", "-R", "postgres:postgres", "/tmp/fixture-tls"
            )
            docker("exec", "-u", "root", name, "chmod", "0600", "/tmp/fixture-tls/server.key")
            hba = psql(name, "-c", "SHOW hba_file")
            (root / "hba").write_text(
                "local all all trust\nhostssl postgres fixture_tls all cert\nhost all all all reject\n"
            )
            docker("cp", str(root / "hba"), f"{name}:/tmp/fixture-hba")
            docker(
                "exec",
                "-u",
                "root",
                name,
                "install",
                "-o",
                "postgres",
                "-g",
                "postgres",
                "-m",
                "0600",
                "/tmp/fixture-hba",
                hba,
            )
            psql(
                name,
                "-c",
                "CREATE ROLE fixture_tls LOGIN",
                "-c",
                "ALTER SYSTEM SET ssl_cert_file='/tmp/fixture-tls/server.crt'",
                "-c",
                "ALTER SYSTEM SET ssl_key_file='/tmp/fixture-tls/server.key'",
                "-c",
                "ALTER SYSTEM SET ssl_ca_file='/tmp/fixture-tls/ca.crt'",
                "-c",
                "ALTER SYSTEM SET ssl=on",
                "-c",
                "SELECT pg_reload_conf()",
            )
            port = docker("port", name, "5432/tcp").rsplit(":", 1)[1]
            args = {
                "host": "localhost",
                "hostaddr": "127.0.0.1",
                "port": port,
                "dbname": "postgres",
                "user": "fixture_tls",
                "connect_timeout": 3,
                "sslmode": "verify-full",
                "sslrootcert": str(root / "ca.crt"),
                "sslcert": str(root / "client.crt"),
                "sslkey": str(root / "client.key"),
            }
            for i in range(12):
                try:
                    with psycopg.connect(**args) as db:
                        observed = db.execute(
                            "SELECT ssl, client_dn FROM pg_stat_ssl WHERE pid=pg_backend_pid()"
                        ).fetchone()
                        assert observed[0] and observed[1].removeprefix("/") == "CN=fixture_tls", (
                            observed
                        )
                        break
                except psycopg.OperationalError:
                    time.sleep(1)
            else:
                with psycopg.connect(**args):
                    raise AssertionError("Retry after mTLS setup")
            reject(
                args | {"sslcert": str(root / "wrong.crt"), "sslkey": str(root / "wrong.key")},
                "certificate authentication failed",
            )
            reject(args | {"host": "fixture-mismatch.invalid"}, "does not match host name")
            print(
                "PASS: HBA cert, verify-full, CN de role exato, CN incorreto rejeitado e nome de instância incorreto rejeitado"
            )
        finally:
            docker("rm", "-f", name)


if __name__ == "__main__":
    main()
