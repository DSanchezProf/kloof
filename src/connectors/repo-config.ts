// Kloof — static repo analyzer.
//
// The "connect a repo → get a report" path WITHOUT a live database. Given a cloned
// Supabase project directory, this reads supabase/migrations/*.sql (concatenated in
// ascending filename order — migrations are cumulative, so presence anywhere in the
// corpus is the heuristic) and client source under src/**, and emits config-tier
// CheckResults that mirror the live verified-tier checks.
//
// AST UPGRADE: the SQL-based checks (T2/T19/T23/T24/T1/T3) no longer scan the raw
// concatenated corpus with regexes that mis-bind across statement boundaries. They now
// consume SqlFacts (see sql-ast.ts) — a per-statement parse (pgsql-ast-parser where the
// grammar supports the statement, targeted per-statement regex fallback where it does
// not). This eliminates the whole class of cross-statement false positives (e.g. a table
// wrongly flagged "no RLS" because a lazy regex paired its ALTER with a later table's
// ENABLE, or auth.users wrongly flagged exposed because a function GRANT's "ON" reached a
// downstream auth.users mention). Every result is still tier:'config'; detail states
// whether the fact came from the parser or a fallback where relevant. The live verified
// tier remains the source of truth; a non-Supabase repo returns a single 'na'.
//
// T25 (client-bundle secret scan) reads TS/JS source under src/**, not SQL — kept as-is.
import { readFile, readdir, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import type { CheckResult } from '../checks/types.js';
import { buildSqlFacts, type SqlFacts } from './sql-ast.js';

// Coverage suffix so each SQL check's detail states real parser coverage.
function coverage(f: SqlFacts): string {
  return `parsed ${f.parsedCount}/${f.statementCount} statements via AST, ${f.fallbackCount} via per-statement regex fallback`;
}

// ---- migration-corpus (SQL) checks — now consuming SqlFacts -------------------------

function checkRlsCoverage(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T2', title: 'RLS coverage (every public table has RLS enabled + a policy)',
    ciGating: true, tier: 'config' as const, severity: 'critical' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };

  if (f.tables.size === 0) {
    return { ...meta, status: 'na', detail: `static (parsed): no public tables found in migrations — ${coverage(f)}` };
  }

  const withPolicy = new Set(f.policies.map((p) => p.table));
  const offending: string[] = [];   // RLS OFF = a real gap (client-reachable, unrestricted)
  const denyAll: string[] = [];     // RLS ON + no policy = deny-all to anon/authenticated = SAFE
  for (const bare of f.tables) {
    const display = f.tableDisplay.get(bare) ?? bare;
    if (!f.rlsEnabled.has(bare)) {
      offending.push(`${display} (no ENABLE ROW LEVEL SECURITY)`);
    } else if (!withPolicy.has(bare)) {
      denyAll.push(display);        // secure-by-default: only service_role can reach it
    }
  }

  const note = denyAll.length
    ? ` Note: ${denyAll.length} table(s) have RLS on with no policy (deny-all to clients — service-role only; confirm intended): ${denyAll.slice(0, 12).join(', ')}${denyAll.length > 12 ? ' …' : ''}.`
    : '';
  if (offending.length === 0) {
    // RLS-on-no-policy is deny-all (safe), NOT a coverage gap — do not fail on it (A3 fix).
    return { ...meta, status: 'pass', detail: `static (parsed): all ${f.tables.size} public table(s) have RLS enabled — ${coverage(f)}.${note}` };
  }
  return {
    ...meta, status: 'fail',
    detail: `static (parsed): RLS DISABLED (client-reachable, unrestricted): ${offending.join(', ')} — ${coverage(f)}.${note}`,
    evidence: offending,
  };
}

function checkDefinerSearchPath(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T1', title: 'SECURITY DEFINER functions pin search_path',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  if (f.functions.length === 0) {
    return { ...meta, status: 'na', detail: `static: no functions defined in migrations — ${coverage(f)}` };
  }
  const offending = f.functions.filter((fn) => fn.securityDefiner && !fn.hasSearchPath).map((fn) => fn.name);
  if (offending.length === 0) {
    return { ...meta, status: 'pass', detail: `static: all SECURITY DEFINER functions SET search_path — ${coverage(f)}` };
  }
  return {
    ...meta, status: 'fail',
    detail: `static (function headers parsed heuristically — dollar-quoted bodies use fallback): SECURITY DEFINER functions without SET search_path: ${offending.join(', ')}`,
    evidence: offending,
  };
}

function checkStorageBucketsPrivate(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T3', title: 'Storage buckets private (no public buckets)',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  // publicBuckets is derived from storage.buckets INSERT/UPDATE with public=true.
  if (!f.sawStorageBuckets) {
    return { ...meta, status: 'na', detail: `static: no storage.buckets DDL found — ${coverage(f)}` };
  }
  if (f.publicBuckets.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): storage.buckets defined, none set public=true — ${coverage(f)}` };
  }
  return {
    ...meta, status: 'fail',
    detail: `static (parsed): public storage bucket(s): ${f.publicBuckets.join(', ')} — ${coverage(f)}`,
    evidence: f.publicBuckets,
  };
}

// Catalog/reference tables whose read-open policies are frequently intentional.
function checkUnconditionalPolicy(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T23', title: 'No unconditional tenant-exposing policy (USING/WITH CHECK true)',
    ciGating: false, tier: 'config' as const, severity: 'medium' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  if (f.policies.length === 0) {
    return { ...meta, status: 'na', detail: `static (parsed): no CREATE POLICY statements found — ${coverage(f)}` };
  }
  const isTrue = (e: string | null) => e != null && e.trim().replace(/[()\s]/g, '').toLowerCase() === 'true';
  const offending: string[] = [];
  for (const p of f.policies) {
    const usingTrue = isTrue(p.using);
    const checkTrue = isTrue(p.withCheck);
    if (usingTrue || checkTrue) {
      const which = [usingTrue ? 'USING(true)' : '', checkTrue ? 'WITH CHECK(true)' : ''].filter(Boolean).join('+');
      offending.push(`${p.table}.${p.name} [${which}]`);
    }
  }
  if (offending.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): no unconditional (true) policy predicates found — ${coverage(f)}` };
  }
  return {
    ...meta, status: 'fail',
    detail: `static (parsed) — REVIEW: unconditional policy predicate(s): ${offending.join(', ')}. ` +
      `Some may be intentional (e.g. read-only catalog/reference tables) — confirm each is meant to be world-visible.`,
    evidence: offending,
  };
}

function checkWriteWithCheck(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T24', title: 'Write policies have WITH CHECK',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  if (f.policies.length === 0) {
    return { ...meta, status: 'na', detail: `static (parsed): no CREATE POLICY statements found — ${coverage(f)}` };
  }
  const offending: string[] = [];
  const review: string[] = [];
  for (const p of f.policies) {
    const cmd = p.command; // SELECT/INSERT/UPDATE/DELETE/ALL
    const isWrite = cmd === 'INSERT' || cmd === 'UPDATE' || cmd === 'ALL';
    if (!isWrite) continue;
    if (p.withCheck != null) continue; // has WITH CHECK — fine
    // INSERT/ALL without WITH CHECK is a genuine gap. UPDATE with only USING may be
    // acceptable (the row must satisfy USING both before and after) → review.
    if (cmd === 'UPDATE' && p.using != null) review.push(`${p.table}.${p.name}(UPDATE, USING-only)`);
    else offending.push(`${p.table}.${p.name}(${cmd})`);
  }
  if (offending.length === 0 && review.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): all write policies have a WITH CHECK clause — ${coverage(f)}` };
  }
  // Only UPDATE-with-USING-only items left (no INSERT/ALL gap): Postgres reuses the USING
  // expression as the WITH CHECK for UPDATE, so the new row must satisfy USING too — safe
  // by default. Surface it as a REVIEW-tier, non-gating observation, never a build gate.
  if (offending.length === 0) {
    return {
      ...meta, tier: 'review', ciGating: false, status: 'fail',
      detail: `static (parsed) — REVIEW (UPDATE reuses USING as its check — acceptable by default; confirm intent): ${review.join(', ')}`,
      evidence: { offending, review },
    };
  }
  const parts: string[] = [];
  parts.push(`missing WITH CHECK: ${offending.join(', ')}`);
  if (review.length) parts.push(`REVIEW (UPDATE reusing USING may be acceptable): ${review.join(', ')}`);
  return { ...meta, status: 'fail', detail: `static (parsed): ${parts.join('; ')}`, evidence: { offending, review } };
}

// T32 — dynamic SQL in plpgsql function bodies is parameterized/escaped (no injection).
// Fires on EXECUTE sites that concatenate (||) un-escaped values or use format() with %s.
// Safe sites (literal EXECUTE, %I/%L, quote_ident/quote_literal) PASS; none at all → N/A.
function checkDynamicSql(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T32', title: 'Dynamic SQL in functions is parameterized/escaped',
    ciGating: true, tier: 'config' as const, severity: 'high' as const,
    owasp: 'A03', asvs: 'V5.3', soc2: 'CC6.1',
  };
  if (f.dynamicSql.length === 0) {
    return { ...meta, status: 'na', detail: `static (parsed): no dynamic SQL (EXECUTE) found in function bodies — ${coverage(f)}` };
  }
  const unsafe = f.dynamicSql.filter((d) => !d.safe);
  if (unsafe.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed/heuristic): ${f.dynamicSql.length} dynamic-SQL EXECUTE site(s), all literal or %I/%L/quote_*()-escaped — ${coverage(f)}` };
  }
  const items = unsafe.map((d) => `${d.fn} [${d.reason}]: "${d.snippet}"`);
  return {
    ...meta, status: 'fail',
    detail: `static (parsed/heuristic): un-escaped dynamic SQL — SQL-injection risk in SECURITY DEFINER/plpgsql bodies: ${items.join('; ')}. Fix with a parameterized EXECUTE ... USING, or format() with %I (identifiers) and %L (literals). — ${coverage(f)}`,
    evidence: items,
  };
}

function checkAuthUsersExposed(f: SqlFacts): CheckResult {
  const meta = {
    id: 'T19', title: 'auth.users not exposed',
    ciGating: true, tier: 'config' as const, severity: 'critical' as const,
    owasp: 'A01', soc2: 'CC6.1',
  };
  if (f.authUsersExposed.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): auth.users not exposed via view or grant to client roles — ${coverage(f)}` };
  }
  const items = [...new Set(f.authUsersExposed.map((e) => e.via))];
  return {
    ...meta, status: 'fail',
    detail: `static (parsed): ${items.join(', ')} — ${coverage(f)}`,
    evidence: items,
  };
}

// ---- client-source secret scan (T25) — NOT SQL, kept as-is --------------------------

const TEXT_EXT = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro', '.json', '.env']);
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', '.git', 'coverage', '.next', 'out']);

// Is a file a SERVER-ONLY module by framework convention? A server secret (service_role)
// belongs in these; the browser never receives them. Used to keep T25 from crying
// gating-CRITICAL on the universal server pattern — it downgrades to REVIEW instead, so a
// human still confirms the bundler excludes the module and no client file imports it.
// (A committed .env, a PEM literal, or an sk_live_ literal is a real secret regardless — those
// are never treated as server-exempt.)
function isServerOnlyModule(rel: string, content: string): boolean {
  const p = rel.replace(/\\/g, '/').toLowerCase();
  const base = p.split('/').pop() ?? '';
  if (base === '.env' || base.startsWith('.env.')) return false;   // committed env = real secret-in-repo
  if (/\.server\.[cm]?[jt]sx?$/.test(base)) return true;           // Remix/Vite  *.server.ts(x)/js
  if (base === '+server.ts' || base === '+server.js') return true; // SvelteKit endpoint
  if (/(^|\/)(server|\.server|server-only)\//.test(p)) return true;// a /server/ , /.server/ , /server-only/ dir
  if (/(^|\/)lib\/server\//.test(p)) return true;                  // SvelteKit  $lib/server
  if (/(^|\/)app\/(.*\/)?route\.[cm]?[jt]sx?$/.test(p)) return true;// Next App Router route (server)
  if (/(^|\/)(app|pages)\/api\//.test(p)) return true;             // Next API routes
  if (/import\s+['"]server-only['"]/.test(content)) return true;   // explicit server-only guard
  return false;
}

async function walkFiles(root: string, dir: string, acc: string[]): Promise<void> {
  let entries;
  try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      await walkFiles(root, full, acc);
    } else if (e.isFile()) {
      // committed .env yes; .env.example / .env.sample no.
      if (e.name === '.env' || e.name.startsWith('.env.') && !/\.(example|sample|template)$/i.test(e.name)) {
        acc.push(full);
      } else {
        const dot = e.name.lastIndexOf('.');
        const ext = dot >= 0 ? e.name.slice(dot).toLowerCase() : '';
        if (TEXT_EXT.has(ext)) acc.push(full);
      }
    }
  }
}

async function checkClientSecretExposure(repoDir: string): Promise<CheckResult> {
  const meta = {
    id: 'T25', title: 'No client-bundle secret exposure',
    ciGating: true, tier: 'config' as const, severity: 'critical' as const,
    owasp: 'A05', soc2: 'CC6.1',
  };

  const files: string[] = [];
  await walkFiles(repoDir, join(repoDir, 'src'), files);
  // Committed root .env (NOT .env.example).
  try {
    const s = await stat(join(repoDir, '.env'));
    if (s.isFile()) files.push(join(repoDir, '.env'));
  } catch { /* none */ }

  const offending: string[] = [];      // genuine client-reachable exposure → CRITICAL
  const serverReview: string[] = [];   // service_role in a server-only module → REVIEW
  const seen = new Set<string>();
  // A hit that is a real secret regardless of where it lives (never server-exempt).
  const ALWAYS_SECRET = new Set(['PEM private key literal', 'sk_live_ (Stripe live secret)']);

  for (const file of files) {
    let content: string;
    try { content = await readFile(file, 'utf8'); } catch { continue; }
    const rel = relative(repoDir, file);
    const serverOnly = isServerOnlyModule(rel, content);
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      // Expected-public: anon / publishable / VITE_*ANON* keys are meant to ship to the
      // browser — never flag those.
      const looksPublic = /\b(anon|publishable)\b/i.test(line) || /VITE_[A-Z0-9_]*ANON/i.test(line);

      const hits: string[] = [];
      if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line)) hits.push('PEM private key literal');
      if (/\bsk_live_[A-Za-z0-9]/.test(line)) hits.push('sk_live_ (Stripe live secret)');
      if (/SUPABASE_SERVICE_ROLE_KEY/i.test(line)) hits.push('SUPABASE_SERVICE_ROLE_KEY');
      else if (/service_role/i.test(line) && !looksPublic) hits.push('service_role reference');

      if (!hits.length) continue;
      // Never flag an expected-public key line for the service_role family only.
      // (PEM / sk_live_ are always secrets regardless of anon/publishable wording.)
      const varMatch = line.match(/([A-Za-z_][A-Za-z0-9_]*)\s*[:=]/);
      const varName = varMatch ? varMatch[1] : '(literal)';
      for (const hit of hits) {
        const key = `${rel}:${i + 1}:${hit}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const entry = `${hit}${varName !== '(literal)' ? ` (var ${varName})` : ''} in ${rel}:${i + 1}`;
        // A service_role reference inside a server-only module is expected server usage →
        // REVIEW, not a client-bundle CRITICAL. A real secret literal is CRITICAL anywhere.
        if (serverOnly && !ALWAYS_SECRET.has(hit)) serverReview.push(entry);
        else offending.push(entry);
      }
    }
  }

  // Genuine client-reachable exposure (or a committed secret literal) → CRITICAL, gating.
  if (offending.length) {
    const tail = serverReview.length
      ? ` Also present in server-only modules (review, not client-exposed): ${serverReview.join(', ')}.`
      : '';
    return {
      ...meta, status: 'fail',
      // NOTE: variable name + file:line only; the secret VALUE is never captured or printed.
      detail: `static/heuristic: possible server secret in client-reachable code — ${offending.join(', ')} (values redacted).${tail}`,
      evidence: offending,
    };
  }

  // Only server-only usage → REVIEW (non-gating). Human confirms bundler + import graph.
  if (serverReview.length) {
    return {
      ...meta, tier: 'review', severity: 'medium', ciGating: false, status: 'fail',
      detail: `static/heuristic — REVIEW: service_role referenced only in server-only module(s): ${serverReview.join(', ')}. This is the expected place for a server secret — confirm (1) the build excludes server modules from the client bundle and (2) no client-reachable file imports them. Not a client-bundle exposure on its own (values redacted).`,
      evidence: serverReview,
    };
  }

  return { ...meta, status: 'pass', detail: 'static/heuristic: no server secrets found in client-reachable source (values never read)' };
}

// ---- public entrypoint --------------------------------------------------------------

export async function analyzeRepo(dir: string): Promise<CheckResult[]> {
  const migrationsDir = join(dir, 'supabase', 'migrations');
  const facts = await buildSqlFacts(migrationsDir);
  if (facts === null) {
    return [{
      id: 'REPO', title: 'Supabase project detection',
      status: 'na', ciGating: false, tier: 'config', severity: 'info',
      detail: `no supabase/migrations directory found under ${dir} — not a Supabase project; static config analysis skipped`,
    }];
  }

  const results: CheckResult[] = [];
  // Ordered most-critical-first for readability.
  results.push(checkRlsCoverage(facts));          // T2  critical
  results.push(checkAuthUsersExposed(facts));      // T19 critical
  results.push(await checkClientSecretExposure(dir)); // T25 critical
  results.push(checkDefinerSearchPath(facts));     // T1  high
  results.push(checkDynamicSql(facts));            // T32 high (dynamic-SQL injection)
  results.push(checkStorageBucketsPrivate(facts)); // T3  high
  results.push(checkWriteWithCheck(facts));         // T24 high
  results.push(checkUnconditionalPolicy(facts));    // T23 medium
  return results;
}
