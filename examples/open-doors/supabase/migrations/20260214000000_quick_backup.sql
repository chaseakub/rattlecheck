-- A quick copy before a risky change. Copies inherit none of the original's
-- security, so this one is readable with the public key.
create table public._snapshot_orders as select * from public.orders;

-- A helper to fetch one customer's orders. It runs with the owner's rights and
-- nobody took away the public's right to call it.
create function public.get_orders(customer uuid)
returns setof public.orders
language sql
security definer
as $$
  select * from public.orders where customer_id = customer;
$$;
