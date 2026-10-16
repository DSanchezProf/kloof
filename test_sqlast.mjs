// Kloof SQL-AST fact extractor test — run with: node --import tsx test_sqlast.mjs
// Focuses on the core engine: the dollar-quote/comment/string-aware statement splitter
// and the per-statement fact extraction that eliminates cross-statement false positives.
import { splitStatements, buildSqlFactsFromSql } from './src/connectors/sql-ast.ts';

let passed = 0, failed = 0;
const assert = (n, c) => { if (c) { passed++; console.log('  ok  -', n); } else { failed++; console.log('  FAIL-', n); } };

// ---- splitter: dollar-quoted bodies with inner semicolons must stay one statement ----
{
  const sql = `
    create table public.a (id uuid);
    create function f() returns void language plpgsql as $$
      begin
        -- a comment with ; a semicolon
        perform 1; perform 2;
      end;
    $$;
    create table public.b (id uuid);
  `;
  const stmts = splitStatements(sql);
  assert('splitter: dollar-body kept intact → 3 statements', stmts.length === 3);
  assert('splitter: function body preserved', stmts[1].includes('perform 1; perform 2;'));
}

// ---- splitter: semicolons inside single-quoted strings and line comments ignored -----
{
  const sql = `insert into t (msg) values ('hello; world'); -- trailing; comment
                select 1;`;
  const stmts = splitStatements(sql);
  assert('splitter: string/line-comment semicolons ignored → 2 statements', stmts.length === 2);
}

// ---- splitter: custom dollar tag ----------------------------------------------------
{
  const sql = `do $body$ begin perform 1; end $body$; select 2;`;
  const stmts = splitStatements(sql);
  assert('splitter: custom $tag$ handled → 2 statements', stmts.length === 2);
}

// ---- facts: the auth.users mis-attribution regression -------------------------------
{
  const sql = [
    'grant execute on function public.preview(text) to anon, authenticated;',
    'create or replace function public.f() returns text language plpgsql security definer as $$ begin return (select email from auth.users); end; $$;',
    'grant select on public.orders to authenticated;',
  ].join('\n;\n');
  const f = await buildSqlFactsFromSql(sql);
  assert('facts: no auth.users exposure from function grant + body mention', f.authUsersExposed.length === 0);
  assert('facts: security-definer w/o search_path captured', f.functions.some((x) => x.name.includes('f') && x.securityDefiner && !x.hasSearchPath));
  const authGrants = f.grants.filter((g) => g.objectSchema === 'auth' && g.objectName === 'users');
  assert('facts: zero grants bound to auth.users', authGrants.length === 0);
}

// ---- facts: a REAL auth.users grant IS caught ---------------------------------------
{
  const f = await buildSqlFactsFromSql('grant select on auth.users to anon;');
  assert('facts: real auth.users grant → exposure', f.authUsersExposed.length === 1);
}

// ---- facts: ENABLE RLS bound to the right table across many statements --------------
{
  const sql = [
    'create table public.t1 (id uuid);',
    'create table public.t2 (id uuid);',
    'create table public.t3 (id uuid);',
    'alter table public.t1 enable row level security;',
    'alter table public.t3 enable row level security;',
  ].join('\n;\n');
  const f = await buildSqlFactsFromSql(sql);
  assert('facts: rlsEnabled = {t1,t3} exactly', f.rlsEnabled.has('t1') && f.rlsEnabled.has('t3') && !f.rlsEnabled.has('t2') && f.rlsEnabled.size === 2);
  assert('facts: tables = {t1,t2,t3}', f.tables.size === 3);
}

// ---- facts: policy command / using / withCheck parsing ------------------------------
{
  const sql = [
    'create policy w on public.t for insert to authenticated with check (owner = auth.uid());',
    'create policy r on public.t for select to anon using (true);',
    'create policy u on public.t for update to authenticated using (owner = auth.uid());',
  ].join('\n;\n');
  const f = await buildSqlFactsFromSql(sql);
  const w = f.policies.find((p) => p.name === 'w');
  const r = f.policies.find((p) => p.name === 'r');
  const u = f.policies.find((p) => p.name === 'u');
  assert('facts: INSERT policy withCheck captured', w && w.command === 'INSERT' && w.withCheck && w.withCheck.includes('owner'));
  assert('facts: SELECT policy using=true captured', r && r.command === 'SELECT' && r.using === 'true');
  assert('facts: UPDATE policy using-only, no withCheck', u && u.command === 'UPDATE' && u.using && u.withCheck === null);
}

// ---- robustness: a realistic mixed corpus does not throw ----------------------------
{
  const sql = [
    'create extension if not exists pgcrypto;',
    'create schema if not exists app;',
    'comment on table public.t is $$doc$$;',
    'create table public.t (id uuid);',
    'alter table public.t enable row level security;',
    'alter default privileges in schema public grant select on tables to anon;',
    'alter publication supabase_realtime add table public.t;',
    "insert into storage.buckets (id,name,public) values ('avatars','avatars',true);",
    'create view public.v as select id from public.t;',
  ].join('\n;\n');
  let threw = false;
  let f;
  try { f = await buildSqlFactsFromSql(sql); } catch { threw = true; }
  assert('robustness: mixed corpus does not throw', !threw);
  assert('robustness: parsedCount > 0', f && f.parsedCount > 0);
  assert('robustness: default-priv to anon captured', f && f.defaultPrivileges.some((d) => d.grantee === 'anon'));
  assert('robustness: publication table captured', f && f.publicationTables.has('t'));
  assert('robustness: public bucket captured', f && f.publicBuckets.includes('avatars'));
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
