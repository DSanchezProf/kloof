-- T24: no INSERT/ALL policy for a client role (anon/authenticated/PUBLIC) is missing a WITH CHECK,
-- or uses WITH CHECK (true). An unconstrained write policy lets a client write arbitrary rows.
-- (UPDATE is excluded: Postgres falls back to USING as the check when WITH CHECK is omitted.)
-- Expect ZERO rows.
SELECT c.relname AS "table", pol.polname AS policy,
       CASE pol.polcmd WHEN 'a' THEN 'INSERT' WHEN '*' THEN 'ALL' ELSE pol.polcmd::text END AS cmd,
       coalesce(pg_get_expr(pol.polwithcheck, pol.polrelid), '(none)') AS with_check
FROM pg_policy pol
JOIN pg_class c ON c.oid = pol.polrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND pol.polcmd IN ('a', '*')                        -- INSERT or ALL
  AND ( pol.polwithcheck IS NULL
        OR pg_get_expr(pol.polwithcheck, pol.polrelid) = 'true' )
  AND ( 0 = ANY (pol.polroles)
        OR EXISTS (SELECT 1 FROM unnest(pol.polroles) r
                   WHERE pg_get_userbyid(r) IN ('anon', 'authenticated')) );
