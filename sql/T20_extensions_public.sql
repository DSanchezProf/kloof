-- T20: extensions not installed in the public schema. Expect ZERO rows.
SELECT e.extname, n.nspname AS schema
FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
WHERE n.nspname = 'public';
