-- T30: any table with a pgvector column must have RLS enabled + >=1 policy.
-- RAG/embedding rows are tenant data; an unscoped vector table is a cross-tenant leak
-- with extra steps (and poisoning surface). If pgvector isn't installed, returns zero rows. Expect ZERO rows.
SELECT c.relname AS "table", a.attname AS "column"
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_type t ON t.oid = a.atttypid
WHERE n.nspname='public' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped
  AND t.typname = 'vector'
  AND (NOT c.relrowsecurity OR NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid));
