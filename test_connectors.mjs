// Kloof connectors test suite — run with: node --import tsx test_connectors.mjs
// Mirrors test_external.mjs assert style. NO live calls. Imports TS via tsx.
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { analyzeRepo } from './src/connectors/repo-config.ts';
import { analyzeGrantsRealtime } from './src/connectors/grants-realtime.ts';
import { buildSqlFactsFromSql } from './src/connectors/sql-ast.ts';

let passed = 0, failed = 0;
const assert = (n, c) => { if (c) { passed++; console.log('  ok  -', n); } else { failed++; console.log('  FAIL-', n); } };

const b64urlToBuf = (s) => Buffer.from(s, 'base64url');
const decodeSeg = (s) => JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));

// ---------------------------------------------------------------------------
// analyzeRepo — static config-tier analysis of a fixture Supabase repo
// ---------------------------------------------------------------------------
const fixture = mkdtempSync(join(tmpdir(), 'kloof-fixture-'));
mkdirSync(join(fixture, 'supabase', 'migrations'), { recursive: true });
writeFileSync(join(fixture, 'supabase', 'migrations', '0001.sql'), [
  'create table public.good(id uuid);',
  'alter table public.good enable row level security;',
  'create policy p on public.good for select using (true);',
  'create table public.bad(id uuid);',
  'create function f() returns void language sql security definer as $$ select 1 $$;',
  "insert into storage.buckets (id,name,public) values ('x','x',true);",
].join('\n'));

const repoResults = await analyzeRepo(fixture);
const byId = (id) => repoResults.find((r) => r.id === id);

const t2 = byId('T2');
assert('analyzeRepo T2 (RLS) status fail', t2 && t2.status === 'fail');
assert('analyzeRepo T2 detail mentions "bad"', t2 && t2.detail.includes('bad'));
assert('analyzeRepo T2 does NOT list "good"', t2 && !t2.detail.includes('good'));

const t1 = byId('T1');
assert('analyzeRepo T1 (definer search_path) status fail', t1 && t1.status === 'fail');
assert('analyzeRepo T1 lists fn f', t1 && t1.detail.includes('f'));

const t3 = byId('T3');
assert('analyzeRepo T3 (storage bucket public) status fail', t3 && t3.status === 'fail');

const t23 = byId('T23');
assert('analyzeRepo T23 (unconditional policy) flagged fail', t23 && t23.status === 'fail');
assert('analyzeRepo T23 references policy p / table good', t23 && (t23.detail.includes('.p') || t23.detail.includes('good')));

// no supabase/migrations → graceful single 'na'
const emptyDir = mkdtempSync(join(tmpdir(), 'kloof-empty-'));
const naResults = await analyzeRepo(emptyDir);
assert('analyzeRepo non-Supabase repo → single na', naResults.length === 1 && naResults[0].status === 'na');

// ---------------------------------------------------------------------------
// AST UPGRADE regression fixtures — prove the false positives are GONE.
// The corpus below is deliberately shaped like the real bugs:
//  - `good` has CREATE TABLE + ENABLE RLS in a SEPARATE statement + a policy → T2 PASS
//  - `bad`  has CREATE TABLE and NO enable → T2 FAIL, lists bad ONLY
//  - a real GRANT on public.t TO anon → GR-1 fail
//  - a real GRANT on auth.users TO authenticated → T19 fail
//  - grants on OTHER objects (a function grant to anon, a table grant to authenticated)
//    must NOT trip T19 (the mis-attribution regression)
//  - a SECURITY DEFINER function with a DOLLAR-QUOTED body and no search_path → T1 fail
//    (proves the per-statement regex fallback works on parser-unparseable bodies)
// ---------------------------------------------------------------------------
const ast = mkdtempSync(join(tmpdir(), 'kloof-ast-'));
mkdirSync(join(ast, 'supabase', 'migrations'), { recursive: true });
// Split across two files to exercise ascending-order concatenation.
writeFileSync(join(ast, 'supabase', 'migrations', '0001_tables.sql'), [
  'create table public.good (id uuid primary key, household_id uuid);',
  'create table public.bad (id uuid primary key);',
  'create table public.other (id uuid primary key);',
  'alter table public.other enable row level security;',
  'create policy o on public.other for select to authenticated using (true);',
].join('\n'));
writeFileSync(join(ast, 'supabase', 'migrations', '0002_secure.sql'), [
  // ENABLE RLS for good is a SEPARATE statement, far from its CREATE TABLE, in another file.
  'alter table public.good enable row level security;',
  'create policy g_sel on public.good for select to authenticated using (household_id = auth.uid());',
  'create policy g_ins on public.good for insert to authenticated with check (household_id = auth.uid());',
  // A real direct grant to anon on a table (GR-1) and to authenticated on auth.users (T19).
  'grant select on public.t to anon;',
  'grant select on auth.users to authenticated;',
  // Grants that must NOT be attributed to auth.users (the false-positive regression):
  'grant execute on function public.preview_claim_token(text) to anon, authenticated;',
  'grant select on public.other to authenticated;',
  // A SECURITY DEFINER function with a dollar-quoted body that MENTIONS auth.users but is
  // NOT an exposure, and has NO search_path → T1 fail via fallback; must not trip T19.
  'create or replace function public.leaky() returns text language plpgsql security definer as $$ begin return (select email from auth.users limit 1); end; $$;',
  // A properly-pinned definer function → must NOT be flagged by T1.
  'create or replace function public.safe() returns void language plpgsql security definer set search_path = public as $$ begin perform 1; end; $$;',
].join('\n'));

const astRepo = await analyzeRepo(ast);
const astGrants = await analyzeGrantsRealtime(ast);
const rid = (id) => astRepo.find((r) => r.id === id);
const gid = (id) => astGrants.find((r) => r.id === id);

// T2 — the headline regression: `good` (separate-statement ENABLE) must PASS; only `bad` fails.
const at2 = rid('T2');
assert('AST T2 status fail (bad only)', at2 && at2.status === 'fail');
assert('AST T2 flags bad', at2 && at2.detail.includes('bad'));
assert('AST T2 does NOT flag good (separate-statement ENABLE)', at2 && !/\bgood\b/.test(at2.detail));
assert('AST T2 does NOT flag other', at2 && !/\bother\b/.test(at2.detail));

// T19 — must PASS-fail correctly: auth.users grant fires, function/table grants do NOT.
const at19 = rid('T19');
assert('AST T19 status fail (real auth.users grant)', at19 && at19.status === 'fail');
assert('AST T19 detail names auth.users', at19 && at19.detail.includes('auth.users'));
assert('AST T19 does NOT mis-attribute preview_claim_token grant', at19 && !at19.detail.includes('preview_claim_token'));
// exactly one exposure (the auth.users grant), not one-per-stray-mention
assert('AST T19 exactly one exposure entry', at19 && Array.isArray(at19.evidence) && at19.evidence.length === 1);

// T1 — leaky (dollar body, no search_path) fails; safe (pinned) does not.
const at1 = rid('T1');
assert('AST T1 status fail', at1 && at1.status === 'fail');
assert('AST T1 flags leaky (dollar-body fallback)', at1 && at1.detail.includes('leaky'));
assert('AST T1 does NOT flag safe', at1 && !at1.detail.includes('safe'));

// GR-1 — real table grant to anon fires; function grant to anon does NOT.
const agr1 = gid('GR-1');
assert('AST GR-1 status fail', agr1 && agr1.status === 'fail');
assert('AST GR-1 names public.t', agr1 && agr1.detail.includes('public.t'));
assert('AST GR-1 does NOT flag the function grant', agr1 && !agr1.detail.includes('preview_claim_token'));

// Coverage sanity: the analyzer parses real statements and never throws.
const facts = await buildSqlFactsFromSql([
  'create table public.x (id uuid);',
  'alter table public.x enable row level security;',
  'grant select on public.x to anon;',
].join('\n;\n'));
assert('buildSqlFacts parsedCount > 0', facts.parsedCount > 0);
assert('buildSqlFacts fallbackCount > 0 (grant/enable go to fallback)', facts.fallbackCount > 0);
assert('buildSqlFacts tables has x', facts.tables.has('x'));
assert('buildSqlFacts rlsEnabled has x', facts.rlsEnabled.has('x'));

rmSync(ast, { recursive: true, force: true });

// cleanup
try { rmSync(fixture, { recursive: true, force: true }); } catch {}
try { rmSync(emptyDir, { recursive: true, force: true }); } catch {}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
