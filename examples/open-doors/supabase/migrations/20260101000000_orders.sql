-- A small shop. Customers can see their own orders and nobody else's.
create table public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null,
  customer_name text not null,
  note text,
  total_cents integer not null
);

alter table public.orders enable row level security;

create policy "customers read their own orders"
  on public.orders for select
  to authenticated
  using (customer_id = auth.uid());
