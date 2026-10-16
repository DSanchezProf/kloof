-- SM-2 (HEURISTIC — flags for human review): state columns that do not constrain valid values.
-- FAIL = a public-table column named like state/status/phase/stage, of a free-text type
-- (text/varchar/char/bpchar), that is NOT an enum type AND has NO CHECK constraint referencing it.
-- An unconstrained free-text state column accepts any string as a "valid" state, enabling
-- invalid-state injection and skipped-transition abuse.
-- HEURISTIC: name+type based. A CHECK on a different column, a trigger, an FK to a lookup table, or
-- app-level validation are not visible here, so this can over-flag. Expect ZERO rows.
SELECT c.relname AS "table", a.attname AS "column"
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_type t ON t.oid = a.atttypid
WHERE n.nspname = 'public' AND c.relkind = 'r'
  AND a.attnum > 0 AND NOT a.attisdropped
  AND a.attname ~* '(^|_)(state|status|phase|stage)($|_)'
  AND t.typtype <> 'e'                                   -- not an enum type
  AND t.typname IN ('text', 'varchar', 'bpchar', 'char') -- free-text types only
  AND NOT EXISTS (
    SELECT 1 FROM pg_constraint con
    WHERE con.conrelid = c.oid AND con.contype = 'c'     -- a CHECK constraint...
      AND a.attnum = ANY (con.conkey)                    -- ...that references this column
  );
