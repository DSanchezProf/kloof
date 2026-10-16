create table public.bookings (id uuid primary key, guest_id uuid, property_id uuid, total int);
alter table public.bookings enable row level security;
-- missing WITH CHECK on a FOR ALL policy (review-tier T24)
create policy "guests manage own bookings" on public.bookings for all to authenticated
  using (guest_id = auth.uid());

create table public.amenities (id uuid primary key, name text);
alter table public.amenities enable row level security;
-- unconditional read to every authenticated user (review-tier T23)
create policy "anyone can read amenities" on public.amenities for select to authenticated using (true);
