-- Run in the USER Supabase project SQL editor, after schema.sql.
create table if not exists authx.oauth_states (
  state_hash text primary key,
  return_to  text not null,
  expires_at timestamptz not null
);
create table if not exists authx.oauth_codes (
  code_hash  text primary key,
  user_id    uuid not null references authx.users(id) on delete cascade,
  expires_at timestamptz not null
);
alter table authx.oauth_states enable row level security;
alter table authx.oauth_codes  enable row level security;
revoke all on table authx.oauth_states, authx.oauth_codes from anon, authenticated;