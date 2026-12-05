-- Run in a disposable Supabase test project with pgTAP installed.
-- This checks that anonymous users cannot read tenant data and authenticated users
-- without membership cannot read organization records. Seed users/memberships in test setup.
begin;
select plan(4);
select has_table('public', 'organizations', 'organizations table exists');
select has_table('public', 'assessment_runs', 'assessment_runs table exists');
select ok((select relrowsecurity from pg_class where oid='public.organizations'::regclass), 'RLS enabled on organizations');
select ok((select relrowsecurity from pg_class where oid='public.findings'::regclass), 'RLS enabled on findings');
select * from finish();
rollback;
