SELECT rolname, CASE WHEN rolpassword IS NULL THEN 'none' WHEN rolpassword LIKE 'SCRAM-SHA-256$%' THEN 'scram-sha-256' ELSE 'legacy-or-other' END AS verifier_type,rolvaliduntil
FROM pg_authid WHERE rolcanlogin ORDER BY rolname;
