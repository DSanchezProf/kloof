-- T29: mutating (VOLATILE) SECURITY DEFINER functions that anon/authenticated can EXECUTE.
-- A definer function runs as its owner and bypasses RLS; if a client role can call a volatile one,
-- it is a privilege-escalation / mass-assignment surface that must be individually justified.
-- Advisory (some are intentional public RPCs, e.g. a waitlist join) -> review each. Expect ZERO rows
-- for a locked-down app; every row is a function to justify.
SELECT n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS "function",
       role AS grantee
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
CROSS JOIN unnest(ARRAY['anon', 'authenticated']) AS role
WHERE n.nspname = 'public'
  AND p.prosecdef                         -- SECURITY DEFINER
  AND p.provolatile = 'v'                  -- VOLATILE (can mutate)
  AND has_function_privilege(role, p.oid, 'execute');
