SELECT slot_name,slot_type,active,wal_status,
 pg_wal_lsn_diff(pg_current_wal_lsn(),restart_lsn) AS retained_bytes FROM pg_replication_slots;
