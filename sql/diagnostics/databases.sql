SELECT datname, pg_get_userbyid(datdba) AS owner, pg_database_size(oid) AS bytes,
 datallowconn, datistemplate, datconnlimit, datacl, age(datfrozenxid) AS xid_age
 FROM pg_database ORDER BY datname;
