// Kloof E-1 regression — DROP POLICY / drop-then-recreate supersession.
// The static path must materialize the FINAL policy set, not replay migration history.
// Run with: node --import tsx test_droppolicy.mjs
import { buildSqlFactsFromSql } from './src/connectors/sql-ast.ts';
import { analyzeRepo } from './src/connectors/repo-config.ts';
import { mkdtempSync, writeFileSync, mkdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

let passed = 0, failed = 0;
const assert = (n, c) => { if (c) { passed++; console.log('  ok  -', n); } else { failed++; console.log('  FAIL-', n); } };
const byName = (facts, table, name) =>
  facts.policies.find((p) => p.table === table && p.name === name);

// ---- 1. CREATE then final DROP → policy is GONE ----
{
  const sql = `
    create policy "Primary can manage members" on public.household_members for all using (auth.uid() = user_id);
    drop policy if exists "Primary can manage members" on public.household_members;
  `;
  const f = await buildSqlFactsFromSql(sql);
  assert('create → drop: policy absent from final set', !byName(f, 'household_members', 'Primary can manage members'));
  assert('create → drop: household_members has no surviving policy', f.policies.filter((p) => p.table === 'household_members').length === 0);
}

// ---- 2. drop-then-recreate with a stronger def → only the LAST def survives ----
{
  const sql = `
    create policy "Household primary can manage documents" on public.documents for all using (owner = auth.uid());
    drop policy if exists "Household primary can manage documents" on public.documents;
    create policy "Authorized users can insert documents" on public.documents
      for insert to authenticated with check (user_can_manage_household(household_id, auth.uid()));
    create policy "Authorized users can update documents" on public.documents
      for update to authenticated using (user_can_manage_household(household_id, auth.uid()))
      with check (user_can_manage_household(household_id, auth.uid()));
  `;
  const f = await buildSqlFactsFromSql(sql);
  assert('recreate: old FOR ALL policy is gone', !byName(f, 'documents', 'Household primary can manage documents'));
  const ins = byName(f, 'documents', 'Authorized users can insert documents');
  const upd = byName(f, 'documents', 'Authorized users can update documents');
  assert('recreate: new INSERT policy present', !!ins);
  assert('recreate: new INSERT policy has WITH CHECK', ins && ins.withCheck != null);
  assert('recreate: new UPDATE policy has WITH CHECK', upd && upd.withCheck != null);
  assert('recreate: documents has exactly the 2 surviving policies', f.policies.filter((p) => p.table === 'documents').length === 2);
}

// ---- 3. CREATE OR REPLACE → last definition wins, no duplicate ----
{
  const sql = `
    create policy "p" on public.t for select to authenticated using (true);
    create policy "p" on public.t for select to authenticated using (tenant_id = auth.uid());
  `;
  const f = await buildSqlFactsFromSql(sql);
  const ps = f.policies.filter((p) => p.table === 't' && p.name === 'p');
  assert('re-create: no duplicate policy row', ps.length === 1);
  assert('re-create: final def wins (identity-scoped, not USING(true))', ps[0] && ps[0].using === 'tenant_id = auth.uid()');
}

// ---- 4. drop a policy that was never created → no crash, no effect ----
{
  const sql = `
    drop policy if exists "ghost" on public.t;
    create policy "real" on public.t for select using (true);
  `;
  const f = await buildSqlFactsFromSql(sql);
  assert('drop-nonexistent: surviving policy intact', !!byName(f, 't', 'real'));
}

// ---- 5. same policy name on two different tables → drop affects only its table ----
{
  const sql = `
    create policy "own" on public.a for select using (true);
    create policy "own" on public.b for select using (true);
    drop policy if exists "own" on public.a;
  `;
  const f = await buildSqlFactsFromSql(sql);
  assert('table-scoped drop: a."own" gone', !byName(f, 'a', 'own'));
  assert('table-scoped drop: b."own" survives', !!byName(f, 'b', 'own'));
}

// ---- 6. T24 (integration): drop-then-recreate clears the FP; review-only ≠ gating ----
async function migReport(files) {
  const root = mkdtempSync(join(tmpdir(), 'kloof-t24-'));
  const mig = join(root, 'supabase', 'migrations');
  mkdirSync(mig, { recursive: true });
  for (const [name, sql] of Object.entries(files)) writeFileSync(join(mig, name), sql);
  const results = await analyzeRepo(root);
  return results;
}
{
  // A FOR ALL policy with no WITH CHECK, later dropped + replaced with split policies that
  // carry WITH CHECK, plus one UPDATE-USING-only survivor.
  const r = await migReport({
    '20260101000000_a.sql': `
      create table public.docs (id uuid, owner uuid, household_id uuid);
      alter table public.docs enable row level security;
      create policy "primary can manage docs" on public.docs for all using (owner = auth.uid());
    `,
    '20260201000000_b.sql': `
      drop policy if exists "primary can manage docs" on public.docs;
      create policy "insert docs" on public.docs for insert to authenticated with check (owner = auth.uid());
      create policy "update docs" on public.docs for update to authenticated using (owner = auth.uid());
    `,
  });
  const t24 = r.find((x) => x.id === 'T24');
  assert('T24: dropped FOR ALL policy no longer reported', t24 && !/primary can manage docs/.test(t24.detail));
  assert('T24: review-only outcome is NOT gating', t24 && t24.ciGating === false);
  assert('T24: review-only outcome is tier review', t24 && t24.tier === 'review');
  assert('T24: surviving UPDATE-USING-only flagged as review', t24 && /update docs/.test(t24.detail));
}
{
  // A genuine INSERT-without-WITH-CHECK gap must still gate.
  const r = await migReport({
    '20260101000000_a.sql': `
      create table public.leak (id uuid);
      alter table public.leak enable row level security;
      create policy "anyone inserts" on public.leak for insert to authenticated;
    `,
  });
  const t24 = r.find((x) => x.id === 'T24');
  assert('T24: real INSERT gap still fails', t24 && t24.status === 'fail');
  assert('T24: real INSERT gap still gates', t24 && t24.ciGating === true);
  assert('T24: real INSERT gap is config tier', t24 && t24.tier === 'config');
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
