-- T19: auth.users not exposed to anon/authenticated via a view/grant. Expect ZERO rows.
SELECT c.relname AS object, r.rolname AS grantee
FROM information_schema.role_table_grants g
JOIN pg_class c ON c.relname = g.table_name
JOIN pg_roles r ON r.rolname = g.grantee
WHERE g.table_schema = 'auth' AND g.table_name = 'users'
  AND g.grantee IN ('anon','authenticated');
