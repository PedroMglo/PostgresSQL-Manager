SELECT spcname,pg_get_userbyid(spcowner) AS owner,pg_tablespace_location(oid) AS location FROM pg_tablespace ORDER BY spcname;
