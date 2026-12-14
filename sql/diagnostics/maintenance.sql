SELECT schemaname,relname,n_live_tup,n_dead_tup,n_mod_since_analyze,
 last_vacuum,last_autovacuum,last_analyze,last_autoanalyze,vacuum_count,autovacuum_count,
 analyze_count,autoanalyze_count,seq_scan,idx_scan FROM pg_stat_user_tables ORDER BY n_dead_tup DESC;
