// Tests for the Supabase auth-hardening audit (config-audit.ts).
// Run: node --import tsx test_configaudit.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseToml, toSeconds, analyzeConfigAudit } from './src/connectors/config-audit.ts';

let pass = 0, fail = 0;
function ok(cond, msg) { if (cond) { pass++; console.log('  ok  - ' + msg); } else { fail++; console.log('  FAIL- ' + msg); } }

// Build a temp repo with a given config.toml body (or none), run the audit, return by-id map.
async function run(tomlBody) {
  const dir = await mkdtemp(join(tmpdir(), 'kloof-cfg-'));
  if (tomlBody != null) {
    await mkdir(join(dir, 'supabase'), { recursive: true });
    await writeFile(join(dir, 'supabase', 'config.toml'), tomlBody, 'utf8');
  }
  const results = await analyzeConfigAudit(dir);
  await rm(dir, { recursive: true, force: true });
  const by = {};
  for (const r of results) by[r.id] = r;
  return { results, by };
}

// ---- parseToml / toSeconds units ----
{
  const t = parseToml(`
# comment
[auth]
jwt_expiry = 7200
enable_refresh_token_rotation = false
minimum_password_length = 6
site_url = "http://localhost:3000"  # inline comment
[auth.email]
otp_expiry = 86400
`);
  ok(t['auth'].jwt_expiry === 7200, 'parseToml: integer value');
  ok(t['auth'].enable_refresh_token_rotation === false, 'parseToml: boolean false');
  ok(t['auth'].site_url === 'http://localhost:3000', 'parseToml: quoted string, inline comment stripped');
  ok(t['auth.email'].otp_expiry === 86400, 'parseToml: sub-section key');

  ok(toSeconds(3600) === 3600, 'toSeconds: number passthrough');
  ok(toSeconds('3600') === 3600, 'toSeconds: numeric string');
  ok(toSeconds('1h') === 3600, 'toSeconds: 1h');
  ok(toSeconds('1h0m0s') === 3600, 'toSeconds: 1h0m0s');
  ok(toSeconds('90m') === 5400, 'toSeconds: 90m');
  ok(toSeconds(undefined) === null, 'toSeconds: undefined → null');
  ok(toSeconds('nonsense') === null, 'toSeconds: junk → null');
}

// ---- detection marker: no config.toml ----
{
  const { by, results } = await run(null);
  ok(results.length === 1 && by['AUTHCFG'] && by['AUTHCFG'].status === 'na', 'no config.toml → single AUTHCFG na');
}

// ---- detection marker: config.toml present but no [auth] ----
{
  const { by, results } = await run(`[api]\nport = 54321\n`);
  ok(results.length === 1 && by['AUTHCFG'] && by['AUTHCFG'].status === 'na', 'config.toml without [auth] → AUTHCFG na');
}

// ---- all-insecure config: every CFG should fire ----
{
  const { by } = await run(`
[auth]
jwt_expiry = 604800
enable_refresh_token_rotation = false
minimum_password_length = 6
enable_anonymous_sign_ins = true
[auth.email]
otp_expiry = 86400
[auth.sms]
otp_expiry = 90000
`);
  ok(by['CFG-1'].status === 'fail', 'CFG-1 fails on jwt_expiry 604800');
  ok(by['CFG-1'].severity === 'high', 'CFG-1 escalates to high when > 24h');
  ok(by['CFG-2'].status === 'fail', 'CFG-2 fails on rotation=false');
  ok(by['CFG-3'].status === 'fail', 'CFG-3 fails on min length 6');
  ok(by['CFG-4'].status === 'fail' && by['CFG-4'].tier === 'review', 'CFG-4 flags anon sign-ins (review tier)');
  ok(by['CFG-5'].status === 'fail' && /email|sms/.test(by['CFG-5'].detail), 'CFG-5 fails on long OTP (email+sms)');
}

// ---- all-secure explicit config: every CFG should pass ----
{
  const { by } = await run(`
[auth]
jwt_expiry = 3600
enable_refresh_token_rotation = true
minimum_password_length = 12
enable_anonymous_sign_ins = false
[auth.email]
otp_expiry = 3600
`);
  ok(by['CFG-1'].status === 'pass', 'CFG-1 pass on jwt_expiry 3600');
  ok(by['CFG-2'].status === 'pass', 'CFG-2 pass on rotation=true');
  ok(by['CFG-3'].status === 'pass', 'CFG-3 pass on min length 12');
  ok(by['CFG-4'].status === 'na', 'CFG-4 na when anon sign-ins off');
  ok(by['CFG-5'].status === 'pass', 'CFG-5 pass on otp_expiry 3600');
}

// ---- absent keys → na, never a false fail (false-positive discipline) ----
{
  const { by } = await run(`
[auth]
site_url = "http://localhost:3000"
`);
  ok(by['CFG-1'].status === 'na', 'CFG-1 na when jwt_expiry absent');
  ok(by['CFG-2'].status === 'na', 'CFG-2 na when rotation key absent (default enabled)');
  ok(by['CFG-3'].status === 'na', 'CFG-3 na when min length absent');
  ok(by['CFG-4'].status === 'na', 'CFG-4 na when anon key absent');
  ok(by['CFG-5'].status === 'na', 'CFG-5 na when otp_expiry absent');
  ok(!Object.values(by).some(r => r.status === 'fail'), 'no false fails on a minimal [auth] block');
}

// ---- boundary: exactly 3600 passes, 3601 fails ----
{
  const b1 = (await run(`[auth]\njwt_expiry = 3600\n`)).by;
  const b2 = (await run(`[auth]\njwt_expiry = 3601\n`)).by;
  ok(b1['CFG-1'].status === 'pass', 'CFG-1 boundary: 3600 passes');
  ok(b2['CFG-1'].status === 'fail' && b2['CFG-1'].severity === 'medium', 'CFG-1 boundary: 3601 fails (medium)');
}

// ---- duration-string OTP is honored ----
{
  const { by } = await run(`[auth.email]\notp_expiry = "24h"\n`);
  ok(by['CFG-5'].status === 'fail', 'CFG-5 handles duration string "24h"');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
