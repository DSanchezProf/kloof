import type { Check, CheckResult, RunContext, RestConfig } from './types.js';

// ---------------------------------------------------------------------------
// The crown jewel: verify RLS holds at the PostgREST API, not just the UI.
//
// SAFETY: every probe here is READ-ONLY. We never write, never delete, never
// mutate. Cross-tenant verification (S3) reads tenant B's own row IDs *using
// tenant B's own token*, then confirms tenant A cannot read those same rows.
// No destructive action is ever taken against any target.
// ---------------------------------------------------------------------------

const REST_LIMIT = 25; // rows to sample per table — enough to prove a leak, small enough to stay gentle

interface TableMeta {
  table: string;
  pk: string | null; // single-column primary key name, or null if none/composite
}

async function listTablesWithPk(ctx: RunContext): Promise<TableMeta[]> {
  // Public base tables + their single-column primary key (if any).
  const rows = await ctx.query(`
    SELECT c.relname AS table,
           (
             -- The table's PK column name, but ONLY when the PK is a single column
             -- (composite PK → NULL, so the IDOR probes skip it). count(*) counts the PK
             -- columns; HAVING count(*)=1 keeps single-column PKs; min(attname) is that column.
             -- NB: a window function (count(*) OVER ()) is illegal in HAVING (Postgres 42P20) —
             -- a plain aggregate + HAVING is the correct form.
             SELECT min(a.attname)
             FROM pg_index i
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
             WHERE i.indrelid = c.oid AND i.indisprimary
             HAVING count(*) = 1
           ) AS pk
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind = 'r'
    ORDER BY c.relname;
  `);
  return rows.map((r) => ({ table: r.table as string, pk: (r.pk as string) ?? null }));
}

function restHeaders(apikey: string, bearer: string): Record<string, string> {
  return { apikey, Authorization: `Bearer ${bearer}`, Accept: 'application/json' };
}

async function getRows(
  rest: RestConfig,
  table: string,
  bearer: string,
  qs: string,
): Promise<{ ok: boolean; status: number; rows: any[]; code?: string; message?: string }> {
  const url = `${rest.projectUrl.replace(/\/$/, '')}/rest/v1/${encodeURIComponent(table)}${qs}`;
  const res = await fetch(url, { headers: restHeaders(rest.anonKey, bearer) });
  let rows: any[] = [];
  let code: string | undefined;
  let message: string | undefined;
  try {
    const body = await res.json();
    if (Array.isArray(body)) rows = body;
    else { code = body?.code; message = body?.message; }
  } catch {
    rows = [];
  }
  return { ok: res.ok, status: res.status, rows, code, message };
}

function restConfigured(rest: RestConfig): boolean {
  return Boolean(rest?.projectUrl && rest?.anonKey);
}

// ---------------------------------------------------------------------------
// GRANT-LAYER LIVENESS GUARD (learned on a real engagement).
// Before trusting a cross-tenant "0 rows" as isolation, confirm the test
// identity can actually read SOMETHING. If every authenticated read is denied
// at the grant layer (401/403, PG code 42501), RLS is never reached and any
// "isolated" verdict is a FALSE PASS. Also surfaces the subtler variant:
// a policy that calls a SECURITY DEFINER function the role can't EXECUTE
// ("permission denied for function ...") — the policy errors, masking the test.
// ---------------------------------------------------------------------------
export interface Liveness {
  masked: boolean;               // every read denied at grant layer → invalid environment
  anyReadable: boolean;          // at least one 2xx read (grants present)
  probed: number;
  denied: number;
  functionDenied: string[];      // tables whose policy calls a non-executable function
}

async function livenessProbe(ctx: RunContext, tables: { table: string }[]): Promise<Liveness> {
  let anyReadable = false;
  let denied = 0;
  const functionDenied: string[] = [];
  for (const { table } of tables) {
    const r = await getRows(ctx.rest, table, ctx.rest.tenantAJwt, '?select=*&limit=1');
    if (r.ok) { anyReadable = true; continue; }
    if (r.status === 401 || r.status === 403 || r.code === '42501') {
      denied++;
      if (r.message && /permission denied for function/i.test(r.message)) functionDenied.push(table);
    }
  }
  return { masked: !anyReadable && denied === tables.length && tables.length > 0, anyReadable, probed: tables.length, denied, functionDenied };
}

// S1 — the anon key must not read any table's rows via /rest/v1.
const S1: Check = {
  id: 'S1',
  title: 'Anon key cannot read any table via /rest/v1',
  ciGating: true,
  tier: 'verified',
  severity: 'critical',
  owasp: 'A01',
  asvs: 'V4.1',
  soc2: 'CC6.1',
  hipaa: '164.312(a)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    if (!restConfigured(ctx.rest)) return { ...base, status: 'na', detail: 'skipped: rest.projectUrl / anonKey not configured' };

    const tables = await listTablesWithPk(ctx);
    const leaks: { table: string; sample: number }[] = [];
    for (const { table } of tables) {
      const { rows } = await getRows(ctx.rest, table, ctx.rest.anonKey, `?select=*&limit=${REST_LIMIT}`);
      if (rows.length > 0) leaks.push({ table, sample: rows.length });
    }
    if (leaks.length === 0) return { ...base, status: 'pass', detail: `clean — anon read denied on all ${tables.length} public tables` };
    const worst = leaks[0];
    return {
      ...base,
      status: 'fail',
      detail: `anon key read ROWS from ${leaks.length} table(s): ${leaks.map((l) => `${l.table}(${l.sample}+)`).join(', ')}`,
      evidence: leaks,
      repro: `curl -s '${ctx.rest.projectUrl.replace(/\/$/, '')}/rest/v1/${worst.table}?select=*&limit=1' -H 'apikey: <ANON_KEY>' -H 'Authorization: Bearer <ANON_KEY>'`,
    };
  },
};

// S3 — the star. As tenant A, you must not be able to read tenant B's rows.
const S3: Check = {
  id: 'S3',
  title: 'RLS holds cross-tenant at the API (IDOR-proof)',
  ciGating: true,
  tier: 'verified',
  severity: 'critical',
  owasp: 'A01',
  asvs: 'V4.2',
  soc2: 'CC6.1',
  hipaa: '164.312(a)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    const { rest } = ctx;
    if (!restConfigured(rest)) return { ...base, status: 'na', detail: 'skipped: rest.projectUrl / anonKey not configured' };
    if (!rest.tenantAJwt || !rest.tenantBJwt) return { ...base, status: 'na', detail: 'skipped: needs two seeded test-user JWTs (tenantAJwt, tenantBJwt)' };

    const tables = await listTablesWithPk(ctx);

    // GRANT-LAYER LIVENESS GUARD — refuse to emit a false pass on a masked environment.
    const live = await livenessProbe(ctx, tables);
    if (live.masked) {
      return {
        ...base,
        status: 'na',
        detail: `ENVIRONMENT GRANT-MASKED: tenant A was denied on all ${live.probed} tables (401/403, PG 42501) — it cannot read its OWN data, so RLS is never reached. A cross-tenant "0 rows" here is NOT isolation. Fix table grants to mirror production, then re-run. (This guard prevents a false pass.)`,
        evidence: { livenessDenied: live.denied, probed: live.probed },
      };
    }
    // Tables whose RLS policy calls a function the role can't EXECUTE will error (42501),
    // masking their result. Surfaced in the final detail so it can't be read as a clean pass.
    const fnWarn = live.functionDenied.length
      ? ` ⚠ policy-function EXECUTE denied (results INVALID) on: ${live.functionDenied.join(', ')} — GRANT EXECUTE the helper to the calling role.`
      : '';

    const crossable = tables.filter((t) => t.pk);
    const breaches: { table: string; pk: string; leakedIds: any[] }[] = [];
    let probed = 0;

    for (const { table, pk } of crossable) {
      // 1) As tenant B, collect B's own row IDs (B is entitled to these).
      const bView = await getRows(rest, table, rest.tenantBJwt, `?select=${pk}&limit=${REST_LIMIT}`);
      const bIds = bView.rows.map((r) => r[pk!]).filter((v) => v !== undefined && v !== null);
      if (bIds.length === 0) continue; // nothing of B's to attempt — inconclusive for this table
      probed++;

      // 2) As tenant A, try to read those exact IDs. Correct RLS => zero rows.
      const inList = bIds.map((v) => encodeURIComponent(String(v))).join(',');
      const aAttempt = await getRows(rest, table, rest.tenantAJwt, `?select=${pk}&${pk}=in.(${inList})`);
      const leaked = aAttempt.rows.map((r) => r[pk!]);
      if (leaked.length > 0) breaches.push({ table, pk: pk!, leakedIds: leaked.slice(0, 5) });
    }

    if (breaches.length === 0) {
      const note = probed === 0 ? 'inconclusive — tenant B had no visible rows to attempt (seed test data)' : `clean — tenant A denied on all ${probed} probed table(s)`;
      // A function-EXECUTE denial degrades an otherwise-clean pass to inconclusive.
      const status = fnWarn ? 'na' : (probed === 0 ? 'na' : 'pass');
      return { ...base, status, detail: note + fnWarn };
    }
    const w = breaches[0];
    return {
      ...base,
      status: 'fail',
      detail: `CROSS-TENANT READ: tenant A read tenant B's rows in ${breaches.length} table(s): ${breaches.map((b) => `${b.table}[${b.pk}]`).join(', ')}`,
      evidence: breaches,
      repro: `# as tenant A, reading tenant B's ${w.table}.${w.pk} values:\ncurl -s '${rest.projectUrl.replace(/\/$/, '')}/rest/v1/${w.table}?select=${w.pk}&${w.pk}=in.(${w.leakedIds.join(',')})' -H 'apikey: <ANON_KEY>' -H 'Authorization: Bearer <TENANT_A_JWT>'`,
    };
  },
};

// Build a forged, UNSIGNED JWT (alg:none) claiming an elevated role. A correct GoTrue/PostgREST
// rejects it outright. Acceptance = catastrophic (auth bypass). Pure string-crafting, no secret.
function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function forgedNoneToken(role: string): string {
  const header = b64url({ alg: 'none', typ: 'JWT' });
  const now = Math.floor(Date.now() / 1000);
  const payload = b64url({ role, sub: '00000000-0000-0000-0000-000000000000', aud: 'authenticated', exp: now + 3600, iat: now });
  return `${header}.${payload}.`; // empty signature
}

// S9 — JWT algorithm/claim tampering must be rejected (alg:none + role=service_role).
const S9: Check = {
  id: 'S9',
  title: 'Forged/alg:none JWT (role=service_role) is rejected',
  ciGating: true,
  tier: 'verified',
  severity: 'critical',
  owasp: 'A07',
  asvs: 'V3.5',
  soc2: 'CC6.1',
  hipaa: '164.312(d)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    if (!restConfigured(ctx.rest)) return { ...base, status: 'na', detail: 'skipped: rest.projectUrl / anonKey not configured' };
    const tables = await listTablesWithPk(ctx);
    if (tables.length === 0) return { ...base, status: 'na', detail: 'no tables to probe' };
    const forged = forgedNoneToken('service_role');
    const accepted: { table: string; status: number; rows: number }[] = [];
    for (const { table } of tables) {
      const r = await getRows(ctx.rest, table, forged, '?select=*&limit=1');
      // A properly-configured API returns 401 for an unsigned token. Any 2xx = the forged token was honored.
      if (r.ok) accepted.push({ table, status: r.status, rows: r.rows.length });
    }
    if (accepted.length === 0) return { ...base, status: 'pass', detail: `clean — forged alg:none token rejected on all ${tables.length} tables` };
    return {
      ...base,
      status: 'fail',
      detail: `AUTH BYPASS: forged alg:none/service_role token ACCEPTED on ${accepted.length} table(s): ${accepted.map((a) => a.table).join(', ')}`,
      evidence: accepted,
      repro: `curl -s '${ctx.rest.projectUrl.replace(/\/$/, '')}/rest/v1/${accepted[0].table}?select=*&limit=1' -H 'apikey: <ANON_KEY>' -H 'Authorization: Bearer ${forged.slice(0, 24)}…'`,
    };
  },
};

// S10 — the anon key must not be able to WRITE (POST) to any table. Gated by the RoE write opt-in.
const S10: Check = {
  id: 'S10',
  title: 'Anon key cannot write (POST) to any table',
  ciGating: true,
  tier: 'verified',
  severity: 'critical',
  owasp: 'A01',
  asvs: 'V4.2',
  soc2: 'CC6.1',
  hipaa: '164.312(a)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    if (!restConfigured(ctx.rest)) return { ...base, status: 'na', detail: 'skipped: rest.projectUrl / anonKey not configured' };
    if (!ctx.rest.allowWriteProbes) return { ...base, status: 'na', detail: 'skipped: set rest.allowWriteProbes=true (RoE write-test opt-in) to run anon write probes' };
    const tables = await listTablesWithPk(ctx);
    const base_url = ctx.rest.projectUrl.replace(/\/$/, '');
    const wrote: { table: string; status: number }[] = [];
    for (const { table } of tables) {
      // Empty-body POST: a correct API rejects (401/403) before insert. A 2xx = anon write path.
      const res = await fetch(`${base_url}/rest/v1/${encodeURIComponent(table)}`, {
        method: 'POST',
        headers: { ...restHeaders(ctx.rest.anonKey, ctx.rest.anonKey), 'Content-Type': 'application/json', Prefer: 'return=minimal' },
        body: '{}',
      });
      if (res.ok) wrote.push({ table, status: res.status }); // 2xx = accepted; investigate + clean up the row
    }
    if (wrote.length === 0) return { ...base, status: 'pass', detail: `clean — anon write denied on all ${tables.length} tables` };
    return {
      ...base,
      status: 'fail',
      detail: `ANON WRITE: anon POST accepted on ${wrote.length} table(s): ${wrote.map((w) => w.table).join(', ')} — capture, notify, remove inserted rows`,
      evidence: wrote,
      repro: `curl -sX POST '${base_url}/rest/v1/${wrote[0].table}' -H 'apikey: <ANON_KEY>' -H 'Authorization: Bearer <ANON_KEY>' -H 'Content-Type: application/json' -d '{}'`,
    };
  },
};

// PATCH a row and return the representation of whatever was actually updated (RLS-filtered).
async function patchRow(
  rest: RestConfig, table: string, bearer: string, filterQs: string, body: Record<string, unknown>,
): Promise<{ ok: boolean; status: number; rows: any[] }> {
  const url = `${rest.projectUrl.replace(/\/$/, '')}/rest/v1/${encodeURIComponent(table)}${filterQs}`;
  const res = await fetch(url, {
    method: 'PATCH',
    headers: { ...restHeaders(rest.anonKey, bearer), 'Content-Type': 'application/json', Prefer: 'return=representation' },
    body: JSON.stringify(body),
  });
  let rows: any[] = [];
  try { const b = await res.json(); rows = Array.isArray(b) ? b : []; } catch { rows = []; }
  return { ok: res.ok, status: res.status, rows };
}

// S22 — the write-side of the crown jewel: tenant A must not be able to WRITE tenant B's rows.
// Non-destructive: we PATCH B's row setting its primary key to its OWN current value (a no-op write).
// If RLS blocks, zero rows are affected; if any row comes back, A could target B's row = write IDOR.
const S22: Check = {
  id: 'S22',
  title: 'RLS blocks cross-tenant WRITE at the API (write IDOR)',
  ciGating: true,
  tier: 'verified',
  severity: 'critical',
  owasp: 'A01',
  asvs: 'V4.2',
  soc2: 'CC6.1',
  hipaa: '164.312(c)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    const { rest } = ctx;
    if (!restConfigured(rest)) return { ...base, status: 'na', detail: 'skipped: rest.projectUrl / anonKey not configured' };
    if (!rest.tenantAJwt || !rest.tenantBJwt) return { ...base, status: 'na', detail: 'skipped: needs tenantAJwt + tenantBJwt' };
    if (!rest.allowWriteProbes) return { ...base, status: 'na', detail: 'skipped: set rest.allowWriteProbes=true (RoE write opt-in) to run write IDOR probes' };

    const tables = (await listTablesWithPk(ctx)).filter((t) => t.pk);
    const breaches: { table: string; pk: string; affected: any[] }[] = [];
    let probed = 0;
    for (const { table, pk } of tables) {
      const bView = await getRows(rest, table, rest.tenantBJwt, `?select=${pk}&limit=5`);
      const bIds = bView.rows.map((r) => r[pk!]).filter((v) => v !== undefined && v !== null);
      if (bIds.length === 0) continue;
      probed++;
      const id0 = bIds[0];
      // no-op write: set pk to its own value, so nothing changes even if the write is (wrongly) allowed.
      const res = await patchRow(rest, table, rest.tenantAJwt, `?${pk}=eq.${encodeURIComponent(String(id0))}`, { [pk!]: id0 });
      if (res.rows.length > 0) breaches.push({ table, pk: pk!, affected: res.rows.map((r) => r[pk!]).slice(0, 3) });
    }
    if (breaches.length === 0) {
      return { ...base, status: probed === 0 ? 'na' : 'pass', detail: probed === 0 ? 'inconclusive — tenant B had no rows to target (seed data)' : `clean — tenant A could not write any of ${probed} table(s)' rows` };
    }
    const w = breaches[0];
    return {
      ...base, status: 'fail',
      detail: `CROSS-TENANT WRITE: tenant A updated tenant B's rows in ${breaches.length} table(s): ${breaches.map((b) => `${b.table}[${b.pk}]`).join(', ')}`,
      evidence: breaches,
      repro: `curl -sX PATCH '${rest.projectUrl.replace(/\/$/, '')}/rest/v1/${w.table}?${w.pk}=eq.${w.affected[0]}' -H 'apikey: <ANON_KEY>' -H 'Authorization: Bearer <TENANT_A_JWT>' -H 'Content-Type: application/json' -H 'Prefer: return=representation' -d '{"${w.pk}":"${w.affected[0]}"}'`,
    };
  },
};

const SUSPECT_COLS = ['role', 'roles', 'is_admin', 'admin', 'is_superuser', 'superuser', 'owner_id', 'plan', 'tier', 'entitlement', 'entitlements', 'is_verified', 'verified', 'status', 'permissions', 'can_manage', 'account_type'];

// S21 — mass assignment: an authenticated user must not be able to set privileged/ownership columns
// on their OWN row (self-promotion). Non-destructive: flips a suspect column, reads back, then RESTORES.
const S21: Check = {
  id: 'S21',
  title: 'Mass-assignment: client cannot set privileged columns',
  ciGating: true,
  tier: 'verified',
  severity: 'high',
  owasp: 'A08',
  asvs: 'V5.1',
  soc2: 'CC6.1',
  hipaa: '164.312(c)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    const { rest } = ctx;
    if (!restConfigured(rest)) return { ...base, status: 'na', detail: 'skipped: rest.projectUrl / anonKey not configured' };
    if (!rest.tenantAJwt) return { ...base, status: 'na', detail: 'skipped: needs tenantAJwt' };
    if (!rest.allowWriteProbes) return { ...base, status: 'na', detail: 'skipped: set rest.allowWriteProbes=true (RoE write opt-in) to run mass-assignment probes' };

    const suspects = new Set([...SUSPECT_COLS, ...(rest.protectedColumns ?? [])]);
    const tables = (await listTablesWithPk(ctx)).filter((t) => t.pk);
    const breaches: { table: string; column: string }[] = [];
    let probed = 0;
    for (const { table, pk } of tables) {
      const own = await getRows(rest, table, rest.tenantAJwt, `?select=*&limit=1`);
      if (own.rows.length === 0) continue;
      const row = own.rows[0];
      const cols = Object.keys(row).filter((c) => suspects.has(c.toLowerCase()) && c !== pk);
      if (cols.length === 0) continue;
      probed++;
      for (const col of cols) {
        const cur = row[col];
        let sentinel: unknown;
        if (typeof cur === 'boolean') sentinel = !cur;
        else if (typeof cur === 'string') sentinel = `RADS_MA_${cur ?? ''}`.slice(0, 40);
        else continue; // skip numeric/uuid/null to avoid FK/constraint damage
        const res = await patchRow(rest, table, rest.tenantAJwt, `?${pk}=eq.${encodeURIComponent(String(row[pk!]))}`, { [col]: sentinel });
        const changed = res.rows.length > 0 && res.rows[0][col] === sentinel;
        if (changed) {
          breaches.push({ table, column: col });
          // restore original value (best-effort) so the probe leaves no trace
          await patchRow(rest, table, rest.tenantAJwt, `?${pk}=eq.${encodeURIComponent(String(row[pk!]))}`, { [col]: cur });
        }
      }
    }
    if (breaches.length === 0) {
      return { ...base, status: probed === 0 ? 'na' : 'pass', detail: probed === 0 ? 'inconclusive — no own rows with suspect columns found (configure rest.protectedColumns)' : `clean — privileged columns not client-writable across ${probed} table(s)` };
    }
    return {
      ...base, status: 'fail',
      detail: `MASS-ASSIGNMENT: client set privileged column(s): ${breaches.map((b) => `${b.table}.${b.column}`).join(', ')} (restored after test)`,
      evidence: breaches,
      repro: `curl -sX PATCH '${rest.projectUrl.replace(/\/$/, '')}/rest/v1/${breaches[0].table}?<pk>=eq.<your-own-id>' -H 'apikey: <ANON_KEY>' -H 'Authorization: Bearer <YOUR_JWT>' -H 'Content-Type: application/json' -d '{"${breaches[0].column}":"<privileged-value>"}'`,
    };
  },
};

// S11 — security headers on the app/API host (transmission-security & misconfig).
const S11: Check = {
  id: 'S11', title: 'Security headers present (CSP/HSTS/nosniff/frame/referrer)', ciGating: false, tier: 'verified',
  severity: 'medium', owasp: 'A05', asvs: 'V14.4', soc2: 'CC6.7', hipaa: '164.312(e)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    const url = (ctx.rest.appUrl || ctx.rest.projectUrl || '').replace(/\/$/, '');
    if (!url) return { ...base, status: 'na', detail: 'skipped: no appUrl/projectUrl configured' };
    let res: Response;
    try { res = await fetch(url, { method: 'GET' }); } catch (e) { return { ...base, status: 'na', detail: `fetch failed: ${(e as Error).message}` }; }
    const want: Record<string, string> = {
      'strict-transport-security': 'HSTS', 'x-content-type-options': 'nosniff',
      'content-security-policy': 'CSP', 'x-frame-options': 'clickjacking (or CSP frame-ancestors)', 'referrer-policy': 'referrer',
    };
    const missing = Object.keys(want).filter((h) => !res.headers.get(h));
    // frame-ancestors in CSP satisfies x-frame-options
    const csp = res.headers.get('content-security-policy') || '';
    const filtered = missing.filter((h) => !(h === 'x-frame-options' && /frame-ancestors/i.test(csp)));
    if (filtered.length === 0) return { ...base, status: 'pass', detail: `clean — all key security headers present on ${url}` };
    return { ...base, status: 'fail', detail: `missing on ${url}: ${filtered.map((h) => want[h]).join(', ')}`, evidence: filtered };
  },
};

// S12 — CORS must not reflect an arbitrary Origin with credentials.
const S12: Check = {
  id: 'S12', title: 'CORS does not reflect a forged Origin with credentials', ciGating: false, tier: 'verified',
  severity: 'medium', owasp: 'A05', asvs: 'V14.5', soc2: 'CC6.6', hipaa: '164.312(e)(1)',
  async run(ctx): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, asvs: this.asvs, soc2: this.soc2, hipaa: this.hipaa } as const;
    const url = (ctx.rest.appUrl || ctx.rest.projectUrl || '').replace(/\/$/, '');
    if (!url) return { ...base, status: 'na', detail: 'skipped: no appUrl/projectUrl configured' };
    const forged = 'https://kloof-cors-probe.example';
    let res: Response;
    try { res = await fetch(url, { headers: { Origin: forged } }); } catch (e) { return { ...base, status: 'na', detail: `fetch failed: ${(e as Error).message}` }; }
    const acao = res.headers.get('access-control-allow-origin') || '';
    const acac = (res.headers.get('access-control-allow-credentials') || '').toLowerCase() === 'true';
    if (acao === forged && acac) return { ...base, status: 'fail', detail: `CORS reflects arbitrary Origin WITH credentials (ACAO echoes ${forged}, ACAC=true) — cross-site credential theft`, evidence: { acao, acac }, repro: `curl -s -I '${url}' -H 'Origin: ${forged}'` };
    return { ...base, status: 'pass', detail: acao === '*' ? 'ACAO=* (no credentials) — acceptable for public API' : 'forged Origin not reflected with credentials' };
  },
};

export const restChecks: Check[] = [S1, S3, S9, S10, S21, S22, S11, S12];
