// T25 client-bundle secret scan — server-only calibration. Run: node --import tsx test_t25.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { analyzeRepo } from './src/connectors/repo-config.ts';

let pass = 0, fail = 0;
function ok(c, m) { if (c) { pass++; console.log('  ok  - ' + m); } else { fail++; console.log('  FAIL- ' + m); } }

// Build a temp repo with the given files {relpath: content} and return the T25 result.
async function t25(fileMap) {
  const dir = await mkdtemp(join(tmpdir(), 'kloof-t25-'));
  // analyzeRepo only runs T25 when it detects a Supabase project (a migrations dir).
  await mkdir(join(dir, 'supabase', 'migrations'), { recursive: true });
  await writeFile(join(dir, 'supabase', 'migrations', '0001.sql'),
    'create table public.t (id uuid primary key);\nalter table public.t enable row level security;\ncreate policy p on public.t for select using (auth.uid() = id);\n', 'utf8');
  for (const [rel, content] of Object.entries(fileMap)) {
    const full = join(dir, rel);
    await mkdir(dirname(full), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  const results = await analyzeRepo(dir);
  await rm(dir, { recursive: true, force: true });
  return results.find((r) => r.id === 'T25');
}

const SR = 'const k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");';

// server-only conventions → REVIEW (not gating CRITICAL)
{
  const r = await t25({ 'src/integrations/supabase/client.server.ts': SR });
  ok(r.status === 'fail' && r.tier === 'review' && r.ciGating === false, 'service_role in *.server.ts → REVIEW, non-gating (the server-admin case)');
  ok(r.severity === 'medium' && /server-only/.test(r.detail), 'REVIEW detail explains server-only + confirm bundler/import');
}
{
  const r = await t25({ 'src/lib/server/db.ts': SR });
  ok(r.tier === 'review', 'service_role under /lib/server/ → REVIEW (SvelteKit)');
}
{
  const r = await t25({ 'src/app/api/scan/route.ts': SR });
  ok(r.tier === 'review', 'service_role in app/api/**/route.ts → REVIEW (Next)');
}
{
  const r = await t25({ 'src/data/secretstore.ts': "import 'server-only';\n" + SR });
  ok(r.tier === 'review', "explicit import 'server-only' guard → REVIEW");
}

// genuinely client-reachable → CRITICAL, gating
{
  const r = await t25({ 'src/components/AdminPanel.tsx': SR });
  ok(r.status === 'fail' && r.severity === 'critical' && r.ciGating === true, 'service_role in a client component → CRITICAL, gating');
}

// both → client dominates (CRITICAL), server ones mentioned as review tail
{
  const r = await t25({ 'src/components/Foo.tsx': SR, 'src/x.server.ts': SR });
  ok(r.severity === 'critical' && r.ciGating === true, 'client + server hits → CRITICAL (client dominates)');
  ok(/server-only modules/.test(r.detail), 'CRITICAL detail still surfaces the server-only ones');
}

// real secret literals are CRITICAL even in a server-only file
{
  const r = await t25({ 'src/keys.server.ts': 'const s = "sk_live_ABC123def456";' });
  ok(r.severity === 'critical' && r.ciGating === true, 'sk_live_ literal in a *.server.ts is still CRITICAL');
}
{
  const pem = 'const p = `-----BEGIN PRIVATE KEY-----\\nMII...\\n-----END PRIVATE KEY-----`;';
  const r = await t25({ 'src/signing.server.ts': pem });
  ok(r.severity === 'critical', 'PEM private-key literal in a server file is still CRITICAL');
}

// committed .env with service_role is NOT server-exempt (secret-in-repo)
{
  const r = await t25({ '.env': 'SUPABASE_SERVICE_ROLE_KEY=eyJreal\nsrc_placeholder=1', 'src/app.ts': 'export const x = 1;' });
  ok(r.severity === 'critical' && r.ciGating === true, 'service_role in committed .env → CRITICAL (not server-exempt)');
}

// expected-public anon key stays a PASS (existing calibration preserved)
{
  const r = await t25({ 'src/integrations/supabase/client.ts': 'const anon = import.meta.env.VITE_SUPABASE_ANON_KEY;' });
  ok(r.status === 'pass', 'anon/publishable key in client → PASS');
}

// clean repo → pass
{
  const r = await t25({ 'src/app.ts': 'export const hello = () => "hi";' });
  ok(r.status === 'pass', 'no secrets → pass');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
