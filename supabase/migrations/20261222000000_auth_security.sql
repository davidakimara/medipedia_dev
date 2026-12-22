-- Extensions
create extension if not exists pgcrypto;

-- Roles lookup (extensible for future editors/reviewers/ethics_officer)
create table if not exists public.roles (
  id smallint primary key,
  name text not null unique check (name in ('student', 'super_admin', 'ethics_officer', 'editor', 'reviewer'))
);

insert into public.roles (id, name) values
  (1, 'student'),
  (2, 'super_admin'),
  (3, 'ethics_officer'),
  (4, 'editor'),
  (5, 'reviewer')
on conflict (name) do nothing;

-- Profiles (linked to auth.users; email stored lowercase for lookup index)
create table if not exists public.profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email_lower text not null unique,
  full_name text not null check (char_length(trim(full_name)) between 1 and 60),
  username text not null unique check (
    username ~ '^[a-z0-9](?:[a-z0-9]|_(?!_)){1,18}[a-z0-9]$'
    and username not in ('admin','support','medrevbank','medipedia','moderator','root','null','api')
  ),
  bio text check (bio is null or char_length(bio) <= 280),
  avatar_storage_path text,
  role_id smallint not null default 1 references public.roles(id),
  email_verified boolean not null default false,
  is_suspended boolean not null default false,
  suspension_reason text,
  backup_email_lower text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_profiles_role_id on public.profiles(role_id);

-- Privacy Policy acceptances (append-only audit of consent)
create table if not exists public.policy_acceptances (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  policy text not null check (policy in ('privacy_policy')),
  version text not null,
  accepted_at timestamptz not null default now()
);

create index if not exists idx_policy_acceptances_user on public.policy_acceptances(user_id, accepted_at desc);

-- OTP verification & 2FA codes (HMAC-SHA256 only; never plaintext)
create table if not exists public.otp_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  purpose text not null check (purpose in ('signup_verify', 'password_reset', 'admin_2fa', 'email_change', 'admin_pw_change')),
  code_hmac text not null,
  attempts integer not null default 0,
  max_attempts integer not null default 5,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_otp_codes_lookup on public.otp_codes(user_id, purpose, created_at desc);

-- Single-use password reset tokens (SHA-256 hash only)
create table if not exists public.password_reset_tokens (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  token_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

-- Server-side sessions (SHA-256 session_hash only; supports idle & absolute timeouts)
create table if not exists public.app_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(user_id) on delete cascade,
  session_hash text not null unique,
  scope text not null check (scope in ('student', 'admin')),
  ip_hash text,
  user_agent_hash text,
  created_at timestamptz not null default now(),
  last_active_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);

create index if not exists idx_app_sessions_user on public.app_sessions(user_id, revoked_at);

-- Account & deletion lockouts
create table if not exists public.account_lockouts (
  user_id uuid primary key references public.profiles(user_id) on delete cascade,
  failed_login_count integer not null default 0,
  login_window_started_at timestamptz,
  login_locked_until timestamptz,
  failed_delete_count integer not null default 0,
  delete_window_started_at timestamptz,
  delete_locked_until timestamptz,
  updated_at timestamptz not null default now()
);

-- Supabase-backed rate limit counters (no Redis in v1)
create table if not exists public.rate_limit_counters (
  bucket_key text primary key,
  window_start timestamptz not null,
  window_seconds integer not null,
  hits integer not null default 1
);

-- Admin recovery codes (Argon2/hash stored server-side)
create table if not exists public.admin_recovery_codes (
  id uuid primary key default gen_random_uuid(),
  admin_user_id uuid not null references public.profiles(user_id) on delete cascade,
  code_hash text not null unique,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

-- Outbox email queue (no plaintext OTPs stored in logs)
create table if not exists public.email_queue (
  id uuid primary key default gen_random_uuid(),
  recipient_email text not null,
  template text not null check (template in ('otp_verify', 'password_reset', 'password_changed', 'admin_2fa', 'admin_lockout', 'admin_email_change', 'delete_lockout', 'account_deleted')),
  payload_json jsonb not null default '{}'::jsonb,
  status text not null default 'pending' check (status in ('pending', 'sent', 'failed')),
  attempts integer not null default 0,
  next_attempt_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

-- Auth & security audit log (no passwords, OTPs, tokens, or emails in metadata)
create table if not exists public.auth_audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_user_id uuid,
  actor_user_hash text,
  event_type text not null,
  outcome text not null check (outcome in ('success', 'failure', 'blocked')),
  ip_hash text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_auth_audit_created on public.auth_audit_logs(created_at desc);

-- Atomic rate-limit increment helper
create or replace function public.consume_rate_limit(
  p_key text,
  p_window_seconds integer,
  p_limit integer
) returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now timestamptz := now();
  v_row public.rate_limit_counters%rowtype;
begin
  select * into v_row from public.rate_limit_counters where bucket_key = p_key for update;

  if not found or v_row.window_start + make_interval(secs => v_row.window_seconds) <= v_now then
    insert into public.rate_limit_counters (bucket_key, window_start, window_seconds, hits)
    values (p_key, v_now, p_window_seconds, 1)
    on conflict (bucket_key) do update
      set window_start = v_now, window_seconds = p_window_seconds, hits = 1;
    return true;
  end if;

  if v_row.hits >= p_limit then
    return false;
  end if;

  update public.rate_limit_counters set hits = hits + 1 where bucket_key = p_key;
  return true;
end;
$$;

-- RLS: enable on all tables; restrict direct client reads/writes to owner profile only
alter table public.roles enable row level security;
alter table public.profiles enable row level security;
alter table public.policy_acceptances enable row level security;
alter table public.otp_codes enable row level security;
alter table public.password_reset_tokens enable row level security;
alter table public.app_sessions enable row level security;
alter table public.account_lockouts enable row level security;
alter table public.rate_limit_counters enable row level security;
alter table public.admin_recovery_codes enable row level security;
alter table public.email_queue enable row level security;
alter table public.auth_audit_logs enable row level security;

drop policy if exists profiles_select_own on public.profiles;
create policy profiles_select_own on public.profiles
  for select using (auth.uid() = user_id);

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own on public.profiles
  for update using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists policy_acceptances_select_own on public.policy_acceptances;
create policy policy_acceptances_select_own on public.policy_acceptances
  for select using (auth.uid() = user_id);
