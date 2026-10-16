create table public.profiles (id uuid primary key, user_id uuid, full_name text);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using (user_id = auth.uid());

create table public.properties (id uuid primary key, owner_id uuid, title text, nightly_rate int);
alter table public.properties enable row level security;
create policy "owners manage properties" on public.properties for all to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
