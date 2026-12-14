SELECT datname,pg_database_size(oid) AS bytes FROM pg_database ORDER BY bytes DESC;
