-- SECURITY DEFINER function with no pinned search_path (T1 fail)
create function public.current_tenant() returns uuid language sql security definer as $$
  select tenant_id from public.profiles where user_id = auth.uid() limit 1;
$$;
-- view that exposes auth.users to client roles (T19 fail)
create view public.user_directory as select id, email, created_at from auth.users;
grant select on public.user_directory to authenticated;
-- definer function granted to anon — unauthenticated privileged entrypoint (GR-1b fail)
create function public.claim_preview(_token text) returns jsonb language plpgsql security definer as $$
  begin return jsonb_build_object('ok', true); end; $$;
grant execute on function public.claim_preview(text) to anon;
