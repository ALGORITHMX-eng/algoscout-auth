-- Run in the SQL editor of the USER Supabase project (the one with profiles).
create schema if not exists authx;

create table if not exists authx.users (
  id              uuid primary key default gen_random_uuid(),
  email           text not null unique check (email = lower(email)),
  password_hash   text not null,
  full_name       text,
  email_verified  boolean not null default false,
  failed_attempts int not null default 0,
  locked_until    timestamptz,
  last_login      timestamptz,
  created_at      timestamptz not null default now()
);

create table if not exists authx.refresh_tokens (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references authx.users(id) on delete cascade,
  family_id   uuid not null,
  token_hash  text not null unique,
  expires_at  timestamptz not null,
  revoked_at  timestamptz,
  created_at  timestamptz not null default now()
);
create index if not exists refresh_tokens_user_idx   on authx.refresh_tokens(user_id);
create index if not exists refresh_tokens_family_idx on authx.refresh_tokens(family_id);

create table if not exists authx.password_resets (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references authx.users(id) on delete cascade,
  token_hash  text not null unique,
  expires_at  timestamptz not null,
  used_at     timestamptz,
  created_at  timestamptz not null default now()
);

-- RLS on with no policies = only the service connection can touch these.
alter table authx.users           enable row level security;
alter table authx.refresh_tokens  enable row level security;
alter table authx.password_resets enable row level security;
revoke all on schema authx from anon, authenticated;
revoke all on all tables in schema authx from anon, authenticated;

-- OPTIONAL, run once: copy existing beta users (same UUIDs, same bcrypt hashes, no password reset).
-- insert into authx.users (id, email, password_hash, full_name, email_verified, created_at)
-- select id, lower(email), encrypted_password, raw_user_meta_data->>'full_name',
--        email_confirmed_at is not null, created_at
-- from auth.users
-- where encrypted_password is not null and encrypted_password <> ''
-- on conflict do nothing;

-- Every table whose foreign key points at auth.users (must be repointed to authx.users). Paste me the result.
-- select conrelid::regclass as table_name, conname, pg_get_constraintdef(oid) as definition
-- from pg_constraint where confrelid = 'auth.users'::regclass;

-- Triggers on auth.users (e.g. one that creates a profile row on signup):
-- select tgname, pg_get_triggerdef(oid) from pg_trigger where tgrelid = 'auth.users'::regclass and not tgisinternal;