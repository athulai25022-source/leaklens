create table public.documents (
  id bigint generated always as identity primary key,
  owner_id uuid references auth.users not null,
  title text,
  body text
);
alter table public.documents enable row level security;
create policy "owners read" on public.documents for select using (auth.uid() = owner_id);

create table public.usage (
  user_id uuid references auth.users,
  tokens int
);

create table public.feedback (id bigint primary key, message text);
alter table public.feedback enable row level security;
create policy "anyone can insert feedback" on public.feedback for insert to anon with check (true);
