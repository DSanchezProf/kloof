// Tests for SSRF-1 (DB-layer pg_net/http outbound-URL taint). Run: node --import tsx test_ssrf.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeGrantsRealtime } from './src/connectors/grants-realtime.ts';

let pass = 0, fail = 0;
function ok(c, m) { if (c) { pass++; console.log('  ok  - ' + m); } else { fail++; console.log('  FAIL- ' + m); } }

async function ssrf(migrationSql) {
  const dir = await mkdtemp(join(tmpdir(), 'kloof-ssrf-'));
  await mkdir(join(dir, 'supabase', 'migrations'), { recursive: true });
  await writeFile(join(dir, 'supabase', 'migrations', '0001_test.sql'), migrationSql, 'utf8');
  const r = await analyzeGrantsRealtime(dir);
  await rm(dir, { recursive: true, force: true });
  return r.find(x => x.id === 'SSRF-1');
}

// --- SAFE: constant literal (a constant-literal shape) ---
{
  const s = await ssrf(`
    SELECT net.http_post(
      url := 'https://abc.supabase.co/functions/v1/purge',
      headers := jsonb_build_object('Authorization','Bearer '||(SELECT decrypted_secret FROM vault.decrypted_secrets WHERE name='k' LIMIT 1)),
      body := '{}'::jsonb);
  `);
  ok(s.status === 'pass', 'constant literal URL → pass (vault in headers does not taint the url arg)');
}

// --- SAFE: config-base concatenation ---
{
  const s = await ssrf(`SELECT net.http_post(url := supabase_url || '/functions/v1/foo', body := '{}'::jsonb);`);
  ok(s.status === 'pass', 'supabase_url || literal → pass (known config base)');
}

// --- SAFE: current_setting base ---
{
  const s = await ssrf(`SELECT net.http_get(url := current_setting('app.settings.base_url') || '/ping');`);
  ok(s.status === 'pass', 'current_setting(...) base → pass');
}

// --- SAFE: positional literal (http extension) ---
{
  const s = await ssrf(`SELECT http_post('https://api.example.com/hook', '{}', 'application/json');`);
  ok(s.status === 'pass', 'positional literal first arg → pass');
}

// --- DYNAMIC: URL from a table column (the real webhook-SSRF pattern) ---
{
  const s = await ssrf(`
    CREATE FUNCTION fire_webhook() RETURNS trigger AS $$
    BEGIN
      PERFORM net.http_post(url := NEW.callback_url, body := row_to_json(NEW)::jsonb);
      RETURN NEW;
    END; $$ LANGUAGE plpgsql;
  `);
  ok(s.status === 'fail', 'NEW.callback_url → fail (tenant-controlled destination)');
  ok(/callback_url/.test(s.detail), 'fail detail names the dynamic expression');
  ok(s.tier === 'review' && s.ciGating === false, 'SSRF-1 is review tier, non-CI-gating');
  ok(s.owasp === 'A10', 'mapped to OWASP A10 (SSRF)');
}

// --- DYNAMIC: URL from a subquery column ---
{
  const s = await ssrf(`SELECT net.http_post(url := (SELECT endpoint FROM webhooks WHERE id = w_id), body := '{}'::jsonb);`);
  ok(s.status === 'fail', 'subquery column endpoint → fail');
}

// --- DYNAMIC: positional variable ---
{
  const s = await ssrf(`
    CREATE FUNCTION relay(target text) RETURNS void AS $$
    BEGIN PERFORM net.http_get(target); END; $$ LANGUAGE plpgsql;
  `);
  ok(s.status === 'fail', 'positional bare variable → fail');
}

// --- DYNAMIC: dynamic HOST via concatenation ---
{
  const s = await ssrf(`SELECT net.http_post(url := 'https://' || tenant_host || '/hook', body := '{}'::jsonb);`);
  ok(s.status === 'fail', "'https://' || tenant_host → fail (attacker-controlled host)");
}

// --- MIXED: one constant + one dynamic → fail, lists only the dynamic ---
{
  const s = await ssrf(`
    SELECT net.http_post(url := 'https://abc.supabase.co/functions/v1/a', body := '{}'::jsonb);
    SELECT net.http_post(url := NEW.sink_url, body := '{}'::jsonb);
  `);
  ok(s.status === 'fail', 'mixed constant+dynamic → fail');
  ok(/sink_url/.test(s.detail) && !/functions\/v1\/a/.test(s.detail), 'fail lists only the dynamic call, not the constant one');
}

// --- NONE: no outbound calls → na ---
{
  const s = await ssrf(`CREATE TABLE t (id int); ALTER TABLE t ENABLE ROW LEVEL SECURITY;`);
  ok(s.status === 'na', 'no net.http_* calls → na (no SSRF surface)');
}

// --- comments don't cause false fire ---
{
  const s = await ssrf(`-- calls net.http_post(url := evil.url) someday\nCREATE TABLE t(id int);`);
  ok(s.status === 'na', 'net.http_post only in a comment → na (comments stripped)');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
