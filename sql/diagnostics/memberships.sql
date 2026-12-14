SELECT pg_get_userbyid(roleid) AS role,pg_get_userbyid(member) AS member,
 admin_option,inherit_option,set_option FROM pg_auth_members ORDER BY 1,2;
