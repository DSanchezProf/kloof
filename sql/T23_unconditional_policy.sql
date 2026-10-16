-- T23: no client-role (anon/authenticated/PUBLIC) policy is unconditional (USING true / WITH CHECK true).
-- The subtle CVE-2025-48757 pattern: RLS is enabled (T2 passes) but the policy is a no-op.
-- Reference/config tables can be legitimately world-readable -> treat as advisory, human-review.
-- Expect ZERO rows.
SELECT c.relname AS "table", pol.polname AS policy,
       coalesce(pg_get_expr(pol.polqual, pol.polrelid), '') AS using_expr,
       coalesce(pg_get_expr(pol.polwithcheck, pol.polrelid), '') AS with_check
FROM pg_policy pol
JOIN pg_class c ON c.oid = pol.polrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND (
        pg_get_expr(pol.polqual, pol.polrelid) = 'true'
     OR pg_get_expr(pol.polwithcheck, pol.polrelid) = 'true'
      )
  AND (
        0 = ANY (pol.polroles)  -- PUBLIC
     OR EXISTS (SELECT 1 FROM unnest(pol.polroles) r
                WHERE pg_get_userbyid(r) IN ('anon', 'authenticated'))
      );
