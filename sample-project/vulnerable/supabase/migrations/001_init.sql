-- Rule 9: Supabase tables without Row Level Security
create table public.profiles (
  id uuid primary key references auth.users,
  email text,
  plan text
);

create table public.notes (id bigint primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "anyone can edit notes" on public.notes for update using (true);
