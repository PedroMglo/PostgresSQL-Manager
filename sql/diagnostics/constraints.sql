SELECT n.nspname AS schema,c.relname AS relation,x.conname,x.contype,x.convalidated,x.condeferrable,x.condeferred
FROM pg_constraint x JOIN pg_class c ON c.oid=x.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' ORDER BY 1,2,3;
