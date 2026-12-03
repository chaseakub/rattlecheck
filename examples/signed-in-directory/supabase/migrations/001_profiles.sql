create table public.profiles (
  id integer primary key,
  display_name text not null,
  email text not null,
  is_listed boolean not null default false
);

alter table public.profiles enable row level security;
create policy read_listed_profiles on public.profiles
  for select to anon, authenticated using (is_listed);

revoke all privileges on public.profiles from public, anon, authenticated;
grant select (id, display_name) on public.profiles to anon;
grant select on public.profiles to authenticated;
