SELECT n.nspname AS schema,c.relname,c.relkind,pg_get_userbyid(c.relowner) AS owner,
 c.relacl,c.relrowsecurity,pg_total_relation_size(c.oid) AS bytes,
 (SELECT count(*) FROM pg_constraint x WHERE x.conrelid=c.oid) AS constraints
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
 AND c.relkind IN ('r','p','m','v','S','i','I') ORDER BY 1,2;
