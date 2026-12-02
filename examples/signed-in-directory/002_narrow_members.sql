revoke select on public.profiles from authenticated;
grant select (id, display_name) on public.profiles to authenticated;
