create table public.payments (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  amount_cents integer not null,
  card_last4 text,
  created_at timestamptz not null default now()
);

alter table public.payments enable row level security;

create policy "signed in users can view payments"
  on public.payments for select
  to authenticated
  using (true);

create table public.products (
  id bigint generated always as identity primary key,
  name text not null,
  price_cents integer not null
);

alter table public.products enable row level security;

create policy "catalog is public"
  on public.products for select
  to anon, authenticated
  using (true);
