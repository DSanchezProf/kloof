// Kloof — Supabase auth-hardening audit (CFG-1..CFG-5), read from supabase/config.toml.
//
// Fills a real gap: the base battery reads `verify_jwt` from config.toml (edge-authz) but
// never assesses the [auth] posture that lives there — session lifetime, refresh-token
// rotation, password floor, anonymous sign-ins, OTP lifetime. Several of these mirror
// Supabase's OWN advisories (OTP > 1h, weak password policy) that a repo scan can catch
// before a client ever opens the dashboard.
//
// FALSE-POSITIVE DISCIPLINE (matches the rest of the battery):
//   - We flag ONLY on an explicit insecure VALUE present in config.toml.
//   - An ABSENT key means the project uses Supabase's default (mostly safe) OR manages auth
//     in the dashboard, not in-repo — either way we return 'na', never a false 'fail'.
//   - No config.toml, or no [auth] section → a single 'na' marker. Honest: not assessed.
//
// Tier: 'config' (inferred from declared configuration, not proven live) — except CFG-4
// (anonymous sign-ins), which is a design choice to confirm, so 'review'.
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { CheckResult } from '../checks/types.js';

type TomlValue = string | number | boolean;
type TomlTable = Record<string, TomlValue>;
type Toml = Record<string, TomlTable>;

// Minimal, dependency-free TOML reader sufficient for Supabase's flat [auth*] keys.
// Handles: [section] / [section.sub] headers, `key = value`, #/; comments, quoted strings,
// integers, booleans. Durations like "1h0m0s" or "3600" are normalized to seconds where used.
export function parseToml(text: string): Toml {
  const out: Toml = {};
  let section = '';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+[#;].*$/, '').replace(/^\s*[#;].*$/, '').trim();
    if (!line) continue;
    const h = line.match(/^\[([^\]]+)\]$/);
    if (h) { section = h[1].trim(); out[section] ??= {}; continue; }
    const kv = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const key = kv[1].trim();
    let vraw = kv[2].trim();
    // strip trailing inline comment outside quotes (best-effort)
    if (!/^["']/.test(vraw)) vraw = vraw.replace(/\s+[#;].*$/, '').trim();
    let val: TomlValue;
    if (/^(true|false)$/i.test(vraw)) val = /^true$/i.test(vraw);
    else if (/^["'].*["']$/.test(vraw)) val = vraw.slice(1, -1);
    else if (/^-?\d+$/.test(vraw)) val = parseInt(vraw, 10);
    else val = vraw.replace(/^["']|["']$/g, '');
    (out[section] ??= {})[key] = val;
  }
  return out;
}

// Accept an integer number of seconds, or a Go-style duration string ("1h", "3600s",
// "1h0m0s"). Returns seconds, or null if not parseable.
export function toSeconds(v: TomlValue | undefined): number | null {
  if (v == null) return null;
  if (typeof v === 'number') return v;
  if (typeof v === 'boolean') return null;
  const s = String(v).trim();
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  const m = s.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/i);
  if (!m || (!m[1] && !m[2] && !m[3])) return null;
  return (parseInt(m[1] || '0', 10) * 3600) + (parseInt(m[2] || '0', 10) * 60) + parseInt(m[3] || '0', 10);
}

const ONE_HOUR = 3600;
const A07 = 'A07'; // Identification & Authentication Failures

export async function analyzeConfigAudit(dir: string): Promise<CheckResult[]> {
  let text: string;
  try {
    text = await readFile(join(dir, 'supabase', 'config.toml'), 'utf8');
  } catch {
    return [{
      id: 'AUTHCFG', title: 'Supabase auth config detection', status: 'na', ciGating: false, tier: 'config',
      detail: 'static: no supabase/config.toml in repo — auth posture is dashboard-managed or not in-repo; not assessed statically',
    }];
  }
  const toml = parseToml(text);
  const auth = toml['auth'] ?? {};
  const email = toml['auth.email'] ?? {};
  const sms = toml['auth.sms'] ?? {};
  if (!toml['auth'] && !toml['auth.email'] && !toml['auth.sms']) {
    return [{
      id: 'AUTHCFG', title: 'Supabase auth config detection', status: 'na', ciGating: false, tier: 'config',
      detail: 'static: config.toml present but no [auth] section — auth posture not declared in-repo; not assessed statically',
    }];
  }

  const results: CheckResult[] = [];

  // CFG-1 — session lifetime bounded. Long access-token lifetimes widen the window a stolen
  // JWT stays valid (Supabase can't revoke an unexpired access token). Default 3600 is safe.
  {
    const meta = { id: 'CFG-1', title: 'Access-token (JWT) lifetime is bounded', ciGating: false, tier: 'config' as const, severity: 'medium' as const, owasp: A07, asvs: 'V3.3', soc2: 'CC6.1', hipaa: '164.312(a)(2)(iii)' };
    const exp = toSeconds(auth['jwt_expiry']);
    if (exp == null) results.push({ ...meta, status: 'na', detail: 'static: jwt_expiry not set — Supabase default (3600s) applies' });
    else if (exp > ONE_HOUR) results.push({ ...meta, status: 'fail', severity: exp > 24 * ONE_HOUR ? 'high' : 'medium', detail: `static: jwt_expiry = ${exp}s (> 3600s). A stolen access token stays valid this long — Supabase cannot revoke an unexpired JWT. Keep ≤ 3600s and rely on refresh-token rotation.`, evidence: { jwt_expiry: exp } });
    else results.push({ ...meta, status: 'pass', detail: `static: jwt_expiry = ${exp}s (≤ 3600s)` });
  }

  // CFG-2 — refresh-token rotation enabled. If disabled, a leaked refresh token is a durable
  // credential (no reuse detection). Default is enabled; only an explicit false is a finding.
  {
    const meta = { id: 'CFG-2', title: 'Refresh-token rotation is enabled', ciGating: true, tier: 'config' as const, severity: 'high' as const, owasp: A07, asvs: 'V3.3', soc2: 'CC6.1', hipaa: '164.312(d)' };
    const v = auth['enable_refresh_token_rotation'];
    if (v === false) results.push({ ...meta, status: 'fail', detail: 'static: enable_refresh_token_rotation = false — a leaked refresh token becomes a durable credential with no reuse detection. Enable rotation.', evidence: { enable_refresh_token_rotation: false } });
    else if (v === true) results.push({ ...meta, status: 'pass', detail: 'static: enable_refresh_token_rotation = true' });
    else results.push({ ...meta, status: 'na', detail: 'static: enable_refresh_token_rotation not set — Supabase default (enabled) applies' });
  }

  // CFG-3 — password floor. Supabase default minimum is 6, below common guidance (≥ 8, and
  // NIST/OWASP lean longer). We flag an explicit value < 8; absent → default, not asserted.
  {
    const meta = { id: 'CFG-3', title: 'Minimum password length ≥ 8', ciGating: false, tier: 'config' as const, severity: 'medium' as const, owasp: A07, asvs: 'V2.1', soc2: 'CC6.1' };
    const n = typeof auth['minimum_password_length'] === 'number' ? auth['minimum_password_length'] as number : null;
    if (n == null) results.push({ ...meta, status: 'na', detail: 'static: minimum_password_length not set — Supabase default (6) applies; consider setting ≥ 8 explicitly' });
    else if (n < 8) results.push({ ...meta, status: 'fail', detail: `static: minimum_password_length = ${n} (< 8). Raise the floor to ≥ 8; pair with password_requirements for complexity.`, evidence: { minimum_password_length: n } });
    else results.push({ ...meta, status: 'pass', detail: `static: minimum_password_length = ${n} (≥ 8)` });
  }

  // CFG-4 — anonymous sign-ins are a deliberate choice, not a bug. When ON, every RLS policy
  // must be written to treat the anon-authenticated role correctly (they get a real JWT with
  // role=authenticated). Surfaced as 'review' so a human confirms RLS accounts for it.
  {
    const meta = { id: 'CFG-4', title: 'Anonymous sign-ins are intended and RLS-aware', ciGating: false, tier: 'review' as const, severity: 'medium' as const, owasp: 'A01', asvs: 'V4.1', soc2: 'CC6.1' };
    const v = auth['enable_anonymous_sign_ins'];
    if (v === true) results.push({ ...meta, status: 'fail', detail: 'static: enable_anonymous_sign_ins = true — anonymous users receive a real authenticated JWT. Confirm every RLS policy scopes to a real identity (not merely role=authenticated) and that abuse/rate limits account for frictionless account creation.', evidence: { enable_anonymous_sign_ins: true } });
    else results.push({ ...meta, status: 'na', detail: 'static: anonymous sign-ins not enabled (default off)' });
  }

  // CFG-5 — OTP lifetime bounded. Mirrors Supabase's own advisory: an email/SMS OTP valid for
  // more than an hour is a weak second factor. Flag any configured otp_expiry > 3600s.
  {
    const meta = { id: 'CFG-5', title: 'One-time-password (OTP) lifetime is bounded', ciGating: false, tier: 'config' as const, severity: 'medium' as const, owasp: A07, asvs: 'V2.8', soc2: 'CC6.1' };
    const offenders: string[] = [];
    for (const [label, tbl] of [['email', email], ['sms', sms]] as const) {
      const exp = toSeconds((tbl as TomlTable)['otp_expiry']);
      if (exp != null && exp > ONE_HOUR) offenders.push(`${label} otp_expiry = ${exp}s`);
    }
    const anySet = toSeconds(email['otp_expiry']) != null || toSeconds(sms['otp_expiry']) != null;
    if (offenders.length) results.push({ ...meta, status: 'fail', detail: `static: OTP valid longer than recommended: ${offenders.join(', ')} (> 3600s). Shorten to ≤ 1h — Supabase flags this too.`, evidence: offenders });
    else if (anySet) results.push({ ...meta, status: 'pass', detail: 'static: configured OTP expiry ≤ 3600s' });
    else results.push({ ...meta, status: 'na', detail: 'static: otp_expiry not set — Supabase default applies' });
  }

  return results;
}
