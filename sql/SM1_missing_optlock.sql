-- SM-1 (HEURISTIC — flags for human review): lifecycle tables without optimistic-concurrency control.
-- FAIL = a public base table that HAS a lifecycle column (name ~ state/status/phase/stage) but has
-- NO version/lock column (version/row_version/lock_version/*_lock/lock/xmin-guard). Without such a
-- guard, two concurrent transitions of the same row can lost-update / TOCTOU each other.
-- HEURISTIC: purely name-based. May FALSE-POSITIVE (concurrency enforced elsewhere, e.g. SELECT FOR
-- UPDATE in a definer function or app-level advisory locks) and FALSE-NEGATIVE (a differently-named
-- guard). Treat every row as a review signal, not a proven defect. Expect ZERO rows.
SELECT c.relname AS "table"
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r'
  AND EXISTS (
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      AND a.attname ~* '(^|_)(state|status|phase|stage)($|_)'
  )
  AND NOT EXISTS (
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      AND a.attname ~* '(^|_)(version|row_version|lock_version|rowversion|lock|xmin)($|_)'
  );
