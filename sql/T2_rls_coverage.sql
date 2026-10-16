-- T2: every public table has RLS enabled AND >=1 policy. Expect ZERO rows.
SELECT c.relname AS table
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname='public' AND c.relkind='r'
  AND (NOT c.relrowsecurity
       OR NOT EXISTS (SELECT 1 FROM pg_policy pol WHERE pol.polrelid = c.oid));
