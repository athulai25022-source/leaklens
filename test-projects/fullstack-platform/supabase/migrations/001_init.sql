-- Planted issue: invoices has no row level security.
create table public.invoices (
  id bigint generated always as identity primary key,
  customer_id uuid not null,
  amount_cents int not null
);
