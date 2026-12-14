SELECT pid,datname,usename,state,wait_event_type,wait_event,
 extract(epoch FROM (clock_timestamp()-xact_start)) AS xact_seconds,
 pg_blocking_pids(pid) AS blocking_pids FROM pg_stat_activity
 WHERE pid <> pg_backend_pid() AND (cardinality(pg_blocking_pids(pid))>0
 OR xact_start < clock_timestamp()-interval '60 seconds');
