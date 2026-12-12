-- Rule 9: every table has RLS and owner-only policies
create table public.profiles (
  id uuid primary key references auth.users,
  email text,
  plan text
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select using (auth.uid() = id);

create table public.notes (id bigint primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for update using (auth.uid() = user_id);
