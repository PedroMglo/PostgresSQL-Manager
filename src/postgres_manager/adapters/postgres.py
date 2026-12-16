"""Acesso libpq por perfis privados e verificação da identidade física."""

from contextlib import contextmanager


@contextmanager
def connection(service, database=None, *, write=False, autocommit=False):
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError("Instalar os requisitos do Control Plane") from exc

    options = "-c statement_timeout=30000 -c lock_timeout=5000 -c search_path=pg_catalog"
    if not write:
        options += " -c default_transaction_read_only=on"
    params = {"dbname": database} if database is not None else {}
    try:
        with psycopg.connect(
            service=service,
            connect_timeout=5,
            options=options,
            row_factory=dict_row,
            autocommit=autocommit,
            **params,
        ) as db:
            yield db
    except psycopg.Error as error:
        raise RuntimeError(f"Operação PostgreSQL falhou ({error.sqlstate or 'ligação'})") from None


def identity(db):
    return db.execute(
        """
        SELECT system_identifier::text,
               current_setting('server_version_num')::integer / 10000 AS major,
               current_database() AS database, current_user AS role,
               pg_is_in_recovery() AS standby
        FROM pg_control_system()
        """
    ).fetchone()


def secure_transport(db):
    params = db.info.get_parameters()
    host = params.get("host", "")
    return bool(
        host
        and "," not in host
        and not params.get("hostaddr")
        and (
            host.startswith("/")
            or (params.get("sslmode") == "verify-full" and db.pgconn.ssl_in_use)
        )
    )


def confirm_instance(db, instance, database=None, *, write=False):
    actual = identity(db)
    if (
        actual["system_identifier"] != instance["system_identifier"]
        or actual["major"] != instance["major"]
        or (database is not None and actual["database"] != database)
        or (write and actual["standby"])
    ):
        raise ValueError("A ligação PostgreSQL diverge da instância registada")
    return actual
