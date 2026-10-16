-- T31: audit/log tables should be append-only for client roles (no UPDATE/DELETE).
-- Heuristic over tables named like audit%/%_log/%_events with an UPDATE/DELETE/ALL policy
-- targeting anon/authenticated/PUBLIC. Supports HIPAA audit controls + SOC 2 monitoring. Expect ZERO rows.
SELECT c.relname AS "table", pol.polname AS policy,
       CASE pol.polcmd WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' WHEN '*' THEN 'ALL' ELSE pol.polcmd::text END AS cmd
FROM pg_policy pol
JOIN pg_class c ON c.oid = pol.polrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname='public'
  AND (c.relname ~ '(audit|_log$|_logs$|_events$|^log_|_audit$)')
  AND pol.polcmd IN ('w','d','*')
  AND ( 0 = ANY(pol.polroles)
        OR EXISTS (SELECT 1 FROM unnest(pol.polroles) r WHERE pg_get_userbyid(r) IN ('anon','authenticated')) );
