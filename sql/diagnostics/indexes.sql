SELECT s.schemaname,s.relname,s.indexrelname,s.idx_scan,s.idx_tup_read,
 s.idx_tup_fetch,pg_relation_size(s.indexrelid) AS bytes,i.indisunique,i.indisprimary,
 i.indisvalid,pg_get_indexdef(s.indexrelid) AS definition FROM pg_stat_user_indexes s
 JOIN pg_index i ON i.indexrelid=s.indexrelid ORDER BY bytes DESC;
