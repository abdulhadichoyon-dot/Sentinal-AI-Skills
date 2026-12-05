-- Sentinel AI starter schema for Supabase/PostgreSQL.
-- Apply only after review in a non-production project. No broad service-role access is provided here.
create extension if not exists pgcrypto;

create table if not exists public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 120),
  created_at timestamptz not null default now()
);

create table if not exists public.organization_memberships (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner','admin','analyst','viewer')),
  created_at timestamptz not null default now(),
  unique (organization_id, user_id)
);

create table if not exists public.authorization_scopes (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  asset_id text not null,
  owner_label text not null,
  authorizer_user_id uuid not null references auth.users(id),
  methods text[] not null default '{}',
  in_scope_paths text[] not null default '{}',
  exclusions text[] not null default '{}',
  valid_from timestamptz not null,
  valid_until timestamptz not null,
  evidence_ref text not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  check (valid_until > valid_from)
);

create table if not exists public.assessment_runs (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  scope_id uuid not null references public.authorization_scopes(id),
  source_ref text not null,
  profile text not null check (profile in ('quick','standard','deep')),
  status text not null default 'queued' check (status in ('queued','running','blocked','completed','failed','cancelled')),
  policy_version text not null,
  created_by uuid not null references auth.users(id),
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.findings (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  run_id uuid not null references public.assessment_runs(id) on delete cascade,
  fingerprint text not null,
  title text not null,
  status text not null check (status in ('candidate','confirmed','needs_validation','rejected','duplicate','accepted_risk','fixed_pending_verification','verified_fixed','regressed')),
  severity text check (severity in ('critical','high','medium','low','informational')),
  confidence text not null check (confidence in ('low','medium','high')),
  evidence jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  unique (run_id, fingerprint)
);

create table if not exists public.approvals (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references public.organizations(id) on delete cascade,
  run_id uuid references public.assessment_runs(id) on delete set null,
  target_id text not null,
  source_ref text not null,
  branch text not null,
  diff_sha256 text not null check (diff_sha256 ~ '^[a-f0-9]{64}$'),
  action text not null,
  approver_user_id uuid not null references auth.users(id),
  reason text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create table if not exists public.audit_events (
  id bigint generated always as identity primary key,
  organization_id uuid not null references public.organizations(id) on delete cascade,
  actor_user_id uuid references auth.users(id) on delete set null,
  run_id uuid references public.assessment_runs(id) on delete set null,
  event_type text not null,
  object_ref text,
  metadata_redacted jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_memberships_user on public.organization_memberships(user_id);
create index if not exists idx_scopes_org on public.authorization_scopes(organization_id);
create index if not exists idx_runs_org_created on public.assessment_runs(organization_id, created_at desc);
create index if not exists idx_findings_run on public.findings(run_id);
create index if not exists idx_audit_events_org_created on public.audit_events(organization_id, created_at desc);

alter table public.organizations enable row level security;
alter table public.organization_memberships enable row level security;
alter table public.authorization_scopes enable row level security;
alter table public.assessment_runs enable row level security;
alter table public.findings enable row level security;
alter table public.approvals enable row level security;
alter table public.audit_events enable row level security;

-- Membership rows are only directly visible to their own user by default.
-- Organization-level access to other tables checks membership via this policy-safe predicate.
create or replace function public.is_org_member(target_org uuid)
returns boolean language sql stable security definer set search_path = public
as $$
  select exists (
    select 1 from public.organization_memberships m
    where m.organization_id = target_org and m.user_id = auth.uid()
  );
$$;
revoke all on function public.is_org_member(uuid) from public;
grant execute on function public.is_org_member(uuid) to authenticated;

create policy "members read own memberships" on public.organization_memberships
  for select to authenticated using (user_id = auth.uid());

create policy "org members read organization" on public.organizations
  for select to authenticated using (public.is_org_member(id));

create policy "org members read scopes" on public.authorization_scopes
  for select to authenticated using (public.is_org_member(organization_id));

create policy "org members read runs" on public.assessment_runs
  for select to authenticated using (public.is_org_member(organization_id));

create policy "org members read findings" on public.findings
  for select to authenticated using (public.is_org_member(organization_id));

create policy "org members read approvals" on public.approvals
  for select to authenticated using (public.is_org_member(organization_id));

create policy "org members read audit events" on public.audit_events
  for select to authenticated using (public.is_org_member(organization_id));

-- No client INSERT/UPDATE/DELETE policies are intentionally defined.
-- Create server-side, authenticated, audited mutation paths after a dedicated review.

-- v0.3.0 hardening: prevent browser roles from mutating audit history directly.
revoke insert, update, delete, truncate, references, trigger on all tables in schema public from anon, authenticated;
grant select on public.organizations, public.organization_memberships, public.authorization_scopes,
  public.assessment_runs, public.findings, public.approvals, public.audit_events to authenticated;

-- Server-side mutations must use a separately reviewed Edge Function/service role path,
-- with explicit authorization, audit logging, idempotency and approval checks.
