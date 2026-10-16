-- SM-3 (HEURISTIC — flags for human review): submission tables with no double-submit / idempotency guard.
-- FAIL = a public base table that has BOTH a lifecycle column (state/status/phase/stage) AND an
-- owner-style column (user_id/owner_id/created_by/account_id/tenant_id) but has NO composite UNIQUE
-- index/constraint that spans an owner column plus at least one other column. Such an owner+natural-key
-- uniqueness is what stops a re-submit / re-report / double-claim race under concurrency.
-- HEURISTIC: the true natural key is unknowable from the catalog, so it is approximated as "a unique
-- index that includes an owner column AND >=1 non-owner column". This can both over-flag (idempotency
-- enforced by an app-level dedupe key) and under-flag. Treat as a review signal. Expect ZERO rows.
SELECT c.relname AS "table"
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r'
  AND EXISTS ( -- has a lifecycle column
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      AND a.attname ~* '(^|_)(state|status|phase|stage)($|_)'
  )
  AND EXISTS ( -- has an owner-style column
    SELECT 1 FROM pg_attribute a
    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      AND a.attname IN ('user_id', 'owner_id', 'created_by', 'account_id', 'tenant_id')
  )
  AND NOT EXISTS ( -- ...but no composite unique index covering owner + another column
    SELECT 1
    FROM pg_index i
    WHERE i.indrelid = c.oid AND i.indisunique
      AND EXISTS (
        SELECT 1 FROM pg_attribute a
        WHERE a.attrelid = c.oid
          AND a.attname IN ('user_id', 'owner_id', 'created_by', 'account_id', 'tenant_id')
          AND a.attnum = ANY (i.indkey)
      )
      AND EXISTS (
        SELECT 1 FROM pg_attribute a2
        WHERE a2.attrelid = c.oid
          AND a2.attname NOT IN ('user_id', 'owner_id', 'created_by', 'account_id', 'tenant_id')
          AND a2.attnum = ANY (i.indkey)
      )
  );
