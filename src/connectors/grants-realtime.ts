// Kloof — static grant / realtime / cron / billing analyzer.
//
// Extends the migration-corpus static analysis (see repo-config.ts) with coverage for
// direct GRANTs to anon/public, default-privilege grants, realtime-published tables that
// lack RLS, scheduled jobs that invoke functions, and quota/entitlement enforcement gaps.
// Reads supabase/migrations/** concatenated in ascending filename order (cumulative corpus).
//
// AST UPGRADE: GR-1 / GR-2 / RT-1 (the object-grant, default-privilege, and realtime-RLS
// checks) now consume SqlFacts (see sql-ast.ts) — a per-statement parse that binds each
// grantee to the actual object and each ENABLE to the actual table, instead of whole-
// corpus regexes that mis-bind across statement boundaries. CR-1 / BILL-1 remain review-
// tier textual heuristics over the (comment-stripped) corpus: they look for cross-cutting
// patterns (cron bodies, shadow-mode seeds) that are not single-statement facts, so they
// keep their regex form and say 'heuristic' honestly. A repo with no migrations → 'na'.
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { CheckResult } from '../checks/types.js';
import { buildSqlFacts, buildSqlFactsFromSql, type SqlFacts } from './sql-ast.js';

// ---- SQL helpers (kept local; used only by the CR-1/BILL-1 textual heuristics) --------

function stripSqlComments(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ');
}
function bareName(raw: string): string {
  const cleaned = raw.trim().replace(/["`]/g, '');
  const parts = cleaned.split('.');
  return (parts[parts.length - 1] || cleaned).toLowerCase();
}

function coverage(f: SqlFacts): string {
  return `parsed ${f.parsedCount}/${f.statementCount} statements via AST, ${f.fallbackCount} via per-statement regex fallback`;
}

// ---- GR-1: no table/sequence GRANTs to anon/public ----------------------------------

function checkGrantsToAnon(f: SqlFacts): CheckResult {
  const meta = {
    id: 'GR-1', title: 'No table/sequence GRANTs to anon',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  // Direct object grants to anon/public on a table or sequence. A GRANT EXECUTE ON
  // FUNCTION to anon is a distinct concern (function executability), excluded here.
  const offending: string[] = [];
  for (const g of f.grants) {
    if (g.grantee !== 'anon' && g.grantee !== 'public') continue;
    if (g.objectType !== 'table' && g.objectType !== 'sequence') continue;
    offending.push(`GRANT on ${g.objectDisplay} TO ${g.grantee}`);
  }
  const uniq = [...new Set(offending)];
  if (uniq.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): no table/sequence GRANTs to anon/public (grants to authenticated are normal) — ${coverage(f)}` };
  }
  return {
    ...meta, status: 'fail',
    location: 'supabase/migrations',
    detail: `static (parsed): direct grant(s) to anon/public — RLS does NOT excuse a direct grant: ${uniq.join(', ')} — ${coverage(f)}`,
    evidence: uniq,
  };
}

// ---- GR-1b: no EXECUTE to anon/public on a SECURITY DEFINER function ----------------
//
// High-signal finding: "new GRANT EXECUTE to anon on DEFINER". A SECURITY DEFINER
// function runs with the definer's (owner's) privileges; granting EXECUTE on it to anon or
// public turns it into an unauthenticated privileged entrypoint. From SqlFacts.grants: any
// grant whose privileges include EXECUTE (or whose objectType is 'function') to anon/public,
// intersected with SqlFacts.functions where securityDefiner === true (matched by bare name).

function checkGrantExecuteAnonDefiner(f: SqlFacts): CheckResult {
  const meta = {
    id: 'GR-1b', title: 'No EXECUTE granted to anon on a SECURITY DEFINER function',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  // Bare names of SECURITY DEFINER functions.
  const definer = new Map<string, string>(); // bare -> display name
  for (const fn of f.functions) {
    if (fn.securityDefiner) definer.set(bareName(fn.name), fn.name.replace(/["`]/g, ''));
  }
  if (definer.size === 0) {
    return { ...meta, status: 'na', detail: `static (parsed): no SECURITY DEFINER functions found — ${coverage(f)}` };
  }
  const offending: string[] = [];
  for (const g of f.grants) {
    if (g.grantee !== 'anon' && g.grantee !== 'public') continue;
    const isExecuteGrant = g.objectType === 'function' || /\bexecute\b/i.test(g.privileges) || /\ball\b/i.test(g.privileges);
    if (!isExecuteGrant) continue;
    // Bind the grant to a SECURITY DEFINER function by bare name (or a schema-wide ALL FUNCTIONS grant).
    if (g.objectName === '*') {
      for (const [, disp] of definer) offending.push(`GRANT EXECUTE on ${disp} TO ${g.grantee} (via ${g.objectDisplay})`);
    } else if (definer.has(g.objectName)) {
      offending.push(`GRANT EXECUTE on ${definer.get(g.objectName)} TO ${g.grantee}`);
    }
  }
  const uniq = [...new Set(offending)];
  if (uniq.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): no EXECUTE grants to anon/public on any of the ${definer.size} SECURITY DEFINER function(s) — ${coverage(f)}` };
  }
  return {
    ...meta, status: 'fail',
    location: 'supabase/migrations',
    detail: `static (parsed): EXECUTE granted to anon/public on SECURITY DEFINER function(s) — an unauthenticated privileged entrypoint: ${uniq.join(', ')} — ${coverage(f)}`,
    evidence: uniq,
  };
}

// ---- GR-2: no default privileges to anon/public -------------------------------------

function checkDefaultPrivs(f: SqlFacts): CheckResult {
  const meta = {
    id: 'GR-2', title: 'No default privileges to anon',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  if (!f.sawDefaultPrivileges) {
    return { ...meta, status: 'na', detail: `static (parsed): no ALTER DEFAULT PRIVILEGES statements found — ${coverage(f)}` };
  }
  const offending: string[] = [];
  for (const d of f.defaultPrivileges) {
    if (d.grantee === 'anon' || d.grantee === 'public') {
      offending.push(`ALTER DEFAULT PRIVILEGES ... GRANT ... TO ${d.grantee}`);
    }
  }
  const uniq = [...new Set(offending)];
  if (uniq.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): ALTER DEFAULT PRIVILEGES statement(s) present, none GRANT to anon/public — ${coverage(f)}` };
  }
  return { ...meta, status: 'fail', detail: `static (parsed): ${uniq.join(', ')} — ${coverage(f)}`, evidence: uniq };
}

// ---- RT-1: realtime-published tables have RLS ---------------------------------------

function checkRealtimeRls(f: SqlFacts): CheckResult {
  const meta = {
    id: 'RT-1', title: 'Realtime tables have RLS',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  if (f.publicationTables.size === 0) {
    return { ...meta, status: 'na', detail: `static (parsed): no tables added to a realtime publication — ${coverage(f)}` };
  }
  const offending: string[] = [];
  for (const bare of f.publicationTables) {
    if (!f.rlsEnabled.has(bare)) offending.push(f.publicationDisplay.get(bare) ?? bare);
  }
  if (offending.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): all ${f.publicationTables.size} realtime-published table(s) have RLS enabled — ${coverage(f)}` };
  }
  return {
    ...meta, status: 'fail',
    detail: `static (parsed): realtime-published table(s) without ENABLE ROW LEVEL SECURITY — realtime streams every row: ${offending.join(', ')} — ${coverage(f)}`,
    evidence: offending,
  };
}

// ---- CR-1: scheduled jobs invoking (possibly world-open) functions ------------------

function checkCronTargets(sql: string, rawSql: string): CheckResult {
  const meta = {
    id: 'CR-1', title: "Scheduled jobs don't invoke world-open functions",
    ciGating: false, tier: 'review' as const, severity: 'medium' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  const jobs: string[] = [];
  // cron.schedule('name', 'sched', $$ ... $$) — capture the job name and any invoked target.
  for (const m of sql.matchAll(/cron\.schedule\s*\(\s*'([^']+)'([\s\S]*?)\)\s*;/gi)) {
    const name = m[1];
    const bodyText = m[2];
    const target = bodyText.match(/(?:perform|select)\s+([A-Za-z0-9_."]+)\s*\(/i)?.[1]
      || bodyText.match(/net\.http_post\s*\([\s\S]*?url\s*=>\s*'([^']+)'/i)?.[1]
      || bodyText.match(/\/functions\/v1\/([A-Za-z0-9_-]+)/i)?.[1]
      || '(target unresolved)';
    jobs.push(`${name} → ${target}`);
  }
  // Standalone net.http_post(...) to an edge function (outside a captured cron body).
  for (const m of sql.matchAll(/net\.http_post\s*\([\s\S]*?\/functions\/v1\/([A-Za-z0-9_-]+)/gi)) {
    const entry = `net.http_post → ${m[1]}`;
    if (!jobs.some((j) => j.includes(m[1]))) jobs.push(entry);
  }

  if (jobs.length === 0) {
    return { ...meta, status: 'na', detail: 'static/heuristic — NOT OBSERVED IN SCOPE: no cron.schedule()/net.http_post() invocations in the scanned migrations. Scheduled jobs configured via the Supabase dashboard, or an external scheduler (Vercel/GitHub Actions/queue worker) hitting a function on a timer, are outside static scope — confirm none exist. Absence of evidence, not proof of safety.' };
  }
  return {
    ...meta, status: 'fail',
    detail: `static/heuristic — REVIEW: scheduled job(s) invoke function/RPC target(s): ${jobs.join(', ')}. ` +
      `Confirm each target is NOT world-executable/anon-callable (a scheduled call should not double as an open endpoint).`,
    evidence: jobs,
  };
}

// ---- SSRF-1: outbound DB HTTP (pg_net / http ext) with a data-controlled URL --------
// The real Supabase SSRF shape: a trigger/function/cron POSTs to a URL that comes from a
// column or variable (e.g. a `webhooks.callback_url` a tenant supplied) rather than a
// constant. We classify each net.http_*/http_* call's URL argument:
//   - constant literal, or built only from known config bases (vault / current_setting /
//     *_url settings) → SAFE (a good signal; reported as PASS, never a finding)
//   - references a column/record/bare variable → DYNAMIC → REVIEW (confirm it can't be
//     attacker- or tenant-controlled). Static SQL can't prove the source, so this is a
//     review item, not an auto-High — and it stays SILENT on all-constant repos.
//
// Deliberately DB-layer only. Edge-function `fetch()` SSRF needs TS taint analysis to avoid
// false positives on self-signed URLs (e.g. aws.sign(...) → fetch(signed)); out of scope here.

// Tokens that may appear UNQUOTED in a safe URL expression: SQL glue + known constant bases.
// If, after removing string literals and these, any alphabetic identifier remains, the URL is
// drawn from data → dynamic.
const SSRF_SAFE_TOKENS = /\b(select|from|where|and|or|as|limit|order|by|desc|asc|null|true|false|coalesce|format|concat|concat_ws|vault|decrypted_secret|decrypted_secrets|secrets|name|current_setting|set_config|supabase_url|project_url|base_url|edge_url|functions_url|api_url|app_settings|settings|jsonb_build_object|text|jsonb)\b/gi;

// Extract the argument substring inside the first balanced (...) starting at `openIdx`.
function balancedArgs(s: string, openIdx: number): string {
  let depth = 0;
  for (let i = openIdx; i < s.length; i++) {
    if (s[i] === '(') depth++;
    else if (s[i] === ')') { depth--; if (depth === 0) return s.slice(openIdx + 1, i); }
  }
  return s.slice(openIdx + 1);
}

// From a call's argument list, isolate the URL expression: prefer `url := X` / `url => X`,
// else the first positional argument. Returns the expression up to the next top-level comma.
function extractUrlExpr(args: string): string | null {
  const named = args.match(/\burl\s*(?::=|=>)\s*/i);
  const start = named ? (named.index! + named[0].length) : 0;
  if (!named) {
    // positional: only trust the FIRST arg as the url (pg_net & http ext both put url first)
  }
  let depth = 0;
  for (let i = start; i < args.length; i++) {
    const c = args[i];
    if (c === '(' || c === '[') depth++;
    else if (c === ')' || c === ']') depth--;
    else if (c === ',' && depth === 0) return args.slice(start, i).trim();
  }
  return args.slice(start).trim();
}

// Is the URL expression built only from literals + known safe bases (no data reference)?
function urlIsConstant(expr: string): boolean {
  // strip single-quoted string literals (incl. escaped '')
  let e = expr.replace(/'(?:[^']|'')*'/g, ' ');
  // strip dollar-quoted literals if any leaked in
  e = e.replace(/\$[a-zA-Z0-9_]*\$[\s\S]*?\$[a-zA-Z0-9_]*\$/g, ' ');
  e = e.replace(SSRF_SAFE_TOKENS, ' ');
  // remove operators / punctuation / digits — what remains alphabetic = a data identifier
  e = e.replace(/::[a-z_]+/gi, ' ');       // casts
  e = e.replace(/[^A-Za-z_]/g, ' ');       // keep only identifier chars
  return e.trim().length === 0;
}

function checkSsrf(sql: string): CheckResult {
  const meta = {
    id: 'SSRF-1', title: 'Outbound DB HTTP uses a constant, not a data-controlled URL',
    ciGating: false, tier: 'review' as const, severity: 'high' as const,
    owasp: 'A10', asvs: 'V12.6', soc2: 'CC6.1',
  };
  const callRe = /(?:net\.)?http_(?:post|get|delete)\s*\(/gi;
  let nConst = 0;
  const dynamic: string[] = [];
  let total = 0;
  for (const m of sql.matchAll(callRe)) {
    total++;
    const open = m.index! + m[0].length - 1; // index of '('
    const args = balancedArgs(sql, open);
    const urlExpr = extractUrlExpr(args);
    if (!urlExpr) { dynamic.push('(unparsed url argument)'); continue; }
    if (urlIsConstant(urlExpr)) nConst++;
    else dynamic.push(urlExpr.replace(/\s+/g, ' ').slice(0, 120));
  }
  if (total === 0) {
    return { ...meta, status: 'na', detail: 'static/parsed — NOT OBSERVED IN SCOPE: no net.http_*/http_* outbound calls in the scanned migrations. This is absence of evidence, not proof of safety — a dashboard-configured database webhook, an extension-loaded function, or a pg_net call outside the migrations folder is outside static scope. Confirm those before treating DB-layer SSRF as closed.' };
  }
  if (dynamic.length === 0) {
    return { ...meta, status: 'pass', detail: `static/parsed: ${nConst} outbound DB HTTP call(s), all to constant/config-derived URLs (no tenant/column-controlled destination)` };
  }
  return {
    ...meta, status: 'fail',
    detail: `static/parsed — REVIEW: ${dynamic.length} outbound DB HTTP call(s) build the URL from a variable/column, not a constant: ${dynamic.join(' | ')}. ` +
      `Confirm the destination cannot be set by a tenant or attacker (SSRF via pg_net/database webhook). Pin to an allowlist of constant hosts.`,
    evidence: dynamic,
  };
}

// ---- BILL-1: quota enforced transactionally, not count-then-insert ------------------

function checkQuotaEnforcement(sql: string): CheckResult {
  const meta = {
    id: 'BILL-1', title: 'Quota enforced transactionally, not count-then-insert',
    ciGating: false, tier: 'review' as const, severity: 'medium' as const,
    owasp: 'A04', soc2: 'CC6.1',
  };
  const findings: string[] = [];

  // (a) Entitlement/quota system running in shadow/warn (non-enforcing) mode.
  const shadowSignals: string[] = [];
  if (/mode\s+text[\s\S]{0,80}default\s+'shadow'/i.test(sql)) shadowSignals.push("enforcement mode column DEFAULT 'shadow'");
  for (const m of sql.matchAll(/insert\s+into\s+([A-Za-z0-9_."]*entitlement[A-Za-z0-9_."]*)[\s\S]*?values[\s\S]*?'(shadow|warn)'/gi)) {
    shadowSignals.push(`${bareName(m[1])} seeded in '${m[2].toLowerCase()}' mode`);
  }
  if (/would_block/i.test(sql) && /(shadow|warn)[\s\S]{0,120}(never\s+block|always\s+allow|return[\s\S]{0,20}allowed[\s\S]{0,20}true)/i.test(sql)) {
    shadowSignals.push('entitlement check records would_block but shadow/warn modes never deny');
  }
  if (shadowSignals.length) {
    findings.push(`entitlement/quota system NOT enforcing (${[...new Set(shadowSignals)].join('; ')})`);
  }

  // (b) Count-then-check quota with no lock: `count(*) ... <` inside a WITH CHECK policy.
  for (const m of sql.matchAll(/with\s+check\s*\(([\s\S]*?)\)\s*;/gi)) {
    const body = m[1];
    if (/count\s*\(\s*\*?\s*\)[\s\S]{0,40}?[<>]=?/i.test(body) && !/for\s+update|advisory_lock/i.test(body)) {
      findings.push('policy WITH CHECK enforces a quota via count(*) comparison with no FOR UPDATE/advisory lock (count-then-insert race)');
    }
  }

  if (findings.length === 0) {
    return { ...meta, status: 'na', detail: 'static/heuristic — NOT OBSERVED IN SCOPE: no shadow-mode or count-then-insert quota pattern in the scanned migrations. Quota logic living in an edge function, a plpgsql trigger body the parser did not walk, or application code outside migrations is outside static scope — not a confirmation of transactional enforcement.' };
  }
  return {
    ...meta, status: 'fail',
    detail: `static/heuristic — REVIEW: ${[...new Set(findings)].join('; ')}. ` +
      `Shadow/warn mode does not block; count-then-insert without a lock is racy — enforce transactionally (unique constraint / SELECT ... FOR UPDATE / advisory lock).`,
    evidence: [...new Set(findings)],
  };
}

// ---- public entrypoint --------------------------------------------------------------

export async function analyzeGrantsRealtime(dir: string): Promise<CheckResult[]> {
  const migrationsDir = join(dir, 'supabase', 'migrations');
  let migFiles: string[];
  try {
    const entries = await readdir(migrationsDir);
    migFiles = entries.filter((f) => f.toLowerCase().endsWith('.sql')).sort();
  } catch {
    return [{
      id: 'GRANTS', title: 'Supabase migrations detection (grants/realtime/cron/billing)',
      status: 'na', ciGating: false, tier: 'config', severity: 'info',
      detail: `no supabase/migrations directory found under ${dir} — grant/realtime/cron/billing analysis skipped`,
    }];
  }

  const parts: string[] = [];
  for (const f of migFiles) {
    try { parts.push(await readFile(join(migrationsDir, f), 'utf8')); } catch { /* skip unreadable */ }
  }
  const rawSql = parts.join('\n;\n');
  const sql = stripSqlComments(rawSql);

  // AST facts drive the object-grant / default-privilege / realtime-RLS checks.
  const facts = await buildSqlFacts(migrationsDir);
  const f = facts ?? await buildSqlFactsFromSql(''); // defensive: never null here

  return [
    checkGrantsToAnon(f),
    checkGrantExecuteAnonDefiner(f),
    checkDefaultPrivs(f),
    checkRealtimeRls(f),
    checkQuotaEnforcement(sql),   // CR/BILL review heuristics stay textual
    checkCronTargets(sql, rawSql),
    checkSsrf(sql),
  ];
}
