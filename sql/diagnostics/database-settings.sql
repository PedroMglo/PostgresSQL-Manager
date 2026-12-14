SELECT COALESCE(d.datname,'*') AS database,COALESCE(r.rolname,'*') AS role,s.setting
FROM pg_db_role_setting x LEFT JOIN pg_database d ON d.oid=x.setdatabase
LEFT JOIN pg_roles r ON r.oid=x.setrole CROSS JOIN LATERAL unnest(x.setconfig) AS s(setting)
WHERE split_part(s.setting,'=',1) IN ('search_path','work_mem','statement_timeout','idle_in_transaction_session_timeout','maintenance_work_mem','default_transaction_read_only') ORDER BY 1,2,3;
