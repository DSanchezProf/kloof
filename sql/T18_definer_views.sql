-- T18/T22: no SECURITY DEFINER views (views should run security_invoker). Expect ZERO rows.
SELECT c.relname AS view
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname='public' AND c.relkind='v'
  AND NOT (coalesce(array_to_string(c.reloptions,','),'') LIKE '%security_invoker=true%');
