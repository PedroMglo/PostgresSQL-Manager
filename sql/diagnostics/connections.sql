SELECT datname,usename,application_name,client_addr::text,state,backend_type,
 wait_event_type,wait_event,count(*) AS connections FROM pg_stat_activity
 GROUP BY 1,2,3,4,5,6,7,8 ORDER BY 1,2;
