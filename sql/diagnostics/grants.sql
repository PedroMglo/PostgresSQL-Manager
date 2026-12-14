SELECT 'schema' AS type,nspname AS object,pg_get_userbyid(nspowner) AS owner,
 nspacl::text AS acl FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema'
 UNION ALL SELECT 'default', COALESCE(n.nspname,'*'), pg_get_userbyid(d.defaclrole), d.defaclacl::text
 FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace
 UNION ALL SELECT 'function', p.oid::regprocedure::text,pg_get_userbyid(p.proowner),p.proacl::text
 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema';
