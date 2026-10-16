-- T27: every public function referenced in an RLS policy expression must be EXECUTE-grantable
-- by the roles the policy targets. A REVOKE-from-PUBLIC without a GRANT-to-authenticated turns
-- the policy into a guaranteed 42501 ("permission denied for function") — the "permission denied for function" class:
-- legitimate reads break AND the cross-tenant test is masked. Generalized, this is the highest-value
-- Supabase-specific check nobody else runs. Expect ZERO rows.
WITH pol AS (
  SELECT c.relname AS tbl, p.polname,
         coalesce(pg_get_expr(p.polqual, p.polrelid), '') || ' ' ||
         coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '') AS expr,
         p.polroles
  FROM pg_policy p
  JOIN pg_class c ON c.oid = p.polrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
),
fns AS (
  SELECT DISTINCT tbl, polname, polroles,
         lower((regexp_matches(expr, '([a-z_][a-z0-9_]*)\s*\(', 'g'))[1]) AS fn
  FROM pol
),
targets AS (
  SELECT f.tbl, f.polname, f.fn, pr.oid AS proc_oid, role.rolname
  FROM fns f
  JOIN pg_proc pr ON pr.proname = f.fn AND pr.pronamespace = 'public'::regnamespace
  CROSS JOIN (SELECT rolname FROM pg_roles WHERE rolname IN ('anon', 'authenticated')) role
  WHERE 0 = ANY (f.polroles)
     OR EXISTS (SELECT 1 FROM unnest(f.polroles) r WHERE pg_get_userbyid(r) = role.rolname)
)
SELECT tbl AS "table", polname AS policy, fn AS "function", rolname AS role
FROM targets
WHERE NOT has_function_privilege(rolname, proc_oid, 'execute');
