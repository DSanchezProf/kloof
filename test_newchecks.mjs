// Tests for the value-add checks (ST-1, PL-1, PL-2, EF-CORS, SEC-LOG).
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzePolicyStorage } from './src/connectors/policy-storage.ts';
import { analyzeEdgeAuthz } from './src/connectors/edge-authz.ts';

let pass = 0, fail = 0;
const assert = (name, cond) => { if (cond) { pass++; console.log('  ok  - ' + name); } else { fail++; console.log('  FAIL- ' + name); } };
const byId = (arr, id) => arr.find((r) => r.id === id);

// ---- fixture repo -------------------------------------------------------------------
const dir = mkdtempSync(join(tmpdir(), 'kloof-nc-'));
mkdirSync(join(dir, 'supabase', 'migrations'), { recursive: true });
writeFileSync(join(dir, 'supabase', 'migrations', '0001.sql'), `
create table public.app_rows (id uuid primary key, owner_id uuid);
alter table public.app_rows enable row level security;
-- PL-1: write policy granted to anon (should FAIL PL-1)
create policy "anon can insert rows" on public.app_rows for insert to anon with check (true);
-- PL-2: an app policy with no identity reference (should FAIL PL-2, review)
create policy "read all rows" on public.app_rows for select to authenticated using (status = 'active');
-- a deny-all policy — must NOT be flagged by PL-1/PL-2
create table public.locked (id uuid);
alter table public.locked enable row level security;
create policy "locked_deny_all" on public.locked for all to authenticated using (false);
-- a properly scoped policy — must NOT be flagged by PL-2
create policy "own rows" on public.app_rows for update to authenticated using (owner_id = auth.uid());
-- ST-1: permissive storage.objects policy (should FAIL ST-1)
create policy "anyone reads files" on storage.objects for select to public using (true);
insert into storage.buckets (id, name, public) values ('docs','docs', false);
`);

// ---- fixture edge functions ---------------------------------------------------------
mkdirSync(join(dir, 'supabase', 'functions', 'corsfn'), { recursive: true });
writeFileSync(join(dir, 'supabase', 'functions', 'corsfn', 'index.ts'), `
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true" };
Deno.serve(async (req) => new Response("ok", { headers: cors }));
`);
mkdirSync(join(dir, 'supabase', 'functions', 'logfn'), { recursive: true });
writeFileSync(join(dir, 'supabase', 'functions', 'logfn', 'index.ts'), `
const SERVICE_ROLE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
Deno.serve(async () => { console.log("using service role key:", SERVICE_ROLE); return new Response("x"); });
`);

// ---- run --------------------------------------------------------------------------
const ps = await analyzePolicyStorage(dir);
const st1 = byId(ps, 'ST-1'), pl1 = byId(ps, 'PL-1'), pl2 = byId(ps, 'PL-2');
assert('ST-1 fails on a permissive storage.objects policy', st1 && st1.status === 'fail');
assert('PL-1 fails on an anon write policy', pl1 && pl1.status === 'fail' && /app_rows/.test(pl1.detail));
assert('PL-1 does NOT flag the deny-all policy', pl1 && !/locked/.test(pl1.detail));
assert('PL-2 fails on the no-identity policy', pl2 && pl2.status === 'fail' && /read all rows|app_rows/.test(pl2.detail));
assert('PL-2 does NOT flag the deny-all (false) policy', pl2 && !/locked/.test(pl2.detail));
assert('PL-2 does NOT flag the auth.uid()-scoped policy', pl2 && !/own rows/.test(pl2.detail));

const ea = await analyzeEdgeAuthz(dir);
const cors = byId(ea, 'EF-CORS'), seclog = byId(ea, 'SEC-LOG');
assert('EF-CORS fails on wildcard + credentials', cors && cors.status === 'fail' && /corsfn/.test(cors.detail));
assert('SEC-LOG fails on console.log of a service-role key', seclog && seclog.status === 'fail' && /logfn/.test(seclog.detail));
assert('SEC-LOG never prints the value (redaction)', seclog && !/Deno\.env/.test(JSON.stringify(seclog)));

console.log(`\n  ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
