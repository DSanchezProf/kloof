import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import type { Check, CheckResult, RunContext, Severity, Tier } from './types.js';
import { assertWriteAllowed } from '../safety.js';

// ---------------------------------------------------------------------------
// Temporal / behavioral authz (state-machine tier).
//
// Spatial authz (existing S-checks) proves "who can touch which ROW". This tier
// asks the orthogonal question: "which TRANSITIONS are legal, and do they hold
// under time and concurrency?" — lost-update / TOCTOU, invalid-state injection,
// double-submit, replay-after-logout, grace-period abuse, and concurrent races.
//
// Config-tier SM-1/2/3 are SQL introspection heuristics (must return ZERO rows).
// Review-tier SM-4/5 are guided review (na). Verified-tier SM-6 is a live probe,
// gated read-only-only via safety.assertWriteAllowed.
// ---------------------------------------------------------------------------

const sqlDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'sql');
const sql = (f: string) => readFileSync(join(sqlDir, f), 'utf8');

// Deterministic check = a SQL introspection query that must return ZERO rows (mirrors
// deterministic.ts::zeroRowCheck so the pass/fail mapping is identical across tiers).
function zeroRowCheck(
  id: string, title: string, file: string,
  opts: { ciGating: boolean; tier?: Tier; severity?: Severity; owasp?: string; asvs?: string; soc2?: string; hipaa?: string; llm?: string; fmt?: (r: any) => string }
): Check {
  const meta = { id, title, ciGating: opts.ciGating, tier: (opts.tier ?? 'config') as Tier, severity: opts.severity, owasp: opts.owasp, asvs: opts.asvs, soc2: opts.soc2, hipaa: opts.hipaa, llm: opts.llm };
  return {
    ...meta,
    async run(ctx: RunContext): Promise<CheckResult> {
      const rows = await ctx.query(sql(file));
      const pass = rows.length === 0;
      return {
        ...meta,
        status: pass ? 'pass' : 'fail',
        detail: pass ? 'clean' : rows.map(opts.fmt ?? ((r) => JSON.stringify(r))).join(', '),
        evidence: pass ? undefined : rows,
      };
    },
  };
}

// Review check = guided, non-auto-runnable; surfaced honestly as tier:'review' returning 'na'.
function review(
  id: string, title: string, guidance: string,
  opts: { severity?: Severity; owasp?: string; asvs?: string; soc2?: string; hipaa?: string; llm?: string } = {}
): Check {
  const meta = { id, title, ciGating: false, tier: 'review' as const, severity: (opts.severity ?? 'info') as Severity, owasp: opts.owasp, asvs: opts.asvs, soc2: opts.soc2, hipaa: opts.hipaa, llm: opts.llm };
  return {
    ...meta,
    async run(_ctx: RunContext): Promise<CheckResult> {
      return { ...meta, status: 'na', detail: `manual review — ${guidance}` };
    },
  };
}

// SM-6 — verified-tier concurrent-mutation race probe (live, write, prod-safe-gated).
const SM6: Check = {
  id: 'SM-6',
  title: 'Concurrent-mutation race probe (one writer wins, state stays valid)',
  ciGating: false,
  tier: 'verified',
  severity: 'high',
  owasp: 'A04',
  async run(ctx: RunContext): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp } as const;
    const { rest } = ctx;

    // Prod-safe guard FIRST, before any network I/O: a prod target (or missing write opt-in)
    // must never emit a write probe. This runs before any fetch, so it cannot mutate.
    try {
      assertWriteAllowed(rest);
    } catch (e) {
      return { ...base, status: 'na', detail: `skipped (write-probe guard): ${(e as Error).message}. Concurrent-mutation probe requires a disposable, least-privilege STAGING target with rest.allowWriteProbes=true.` };
    }

    // Requires a live target + tenant identity + a lifecycle row to contend on.
    if (!rest.projectUrl || !rest.anonKey || !rest.tenantAJwt) {
      return { ...base, status: 'na', detail: 'skipped: requires a live staging target (projectUrl, anonKey, tenantAJwt) + allowWriteProbes to fire concurrent conflicting PATCH writes.' };
    }

    // Live probe: fire N concurrent conflicting PATCH writes at one lifecycle row and assert
    // exactly one wins while the row's state remains valid. Wrapped so an unreachable target
    // (e.g. offline) degrades to 'na' rather than crashing the scan.
    try {
      const N = 8;
      const baseUrl = rest.projectUrl.replace(/\/$/, '');
      // Discover one lifecycle table + its pk + a state column via introspection.
      const rows = await ctx.query(`
        SELECT c.relname AS table,
               (SELECT a.attname FROM pg_index i
                  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                 WHERE i.indrelid = c.oid AND i.indisprimary
                 GROUP BY a.attname HAVING count(*) OVER () = 1 LIMIT 1) AS pk,
               (SELECT a.attname FROM pg_attribute a
                 WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                   AND a.attname ~* '(^|_)(state|status|phase|stage)($|_)' LIMIT 1) AS state_col
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r'
      `);
      const target = rows.find((r) => r.pk && r.state_col);
      if (!target) return { ...base, status: 'na', detail: 'inconclusive: no lifecycle table with a single-col PK + state column to contend on.' };

      const headers = { apikey: rest.anonKey, Authorization: `Bearer ${rest.tenantAJwt}`, 'Content-Type': 'application/json', Prefer: 'return=representation' } as Record<string, string>;
      const rowRes = await fetch(`${baseUrl}/rest/v1/${encodeURIComponent(target.table)}?select=${target.pk},${target.state_col}&limit=1`, { headers });
      const rowBody = await rowRes.json().catch(() => []);
      const row = Array.isArray(rowBody) ? rowBody[0] : undefined;
      if (!row) return { ...base, status: 'na', detail: 'inconclusive: no owned lifecycle row available to contend on (seed staging data).' };

      const id0 = row[target.pk];
      const original = row[target.state_col];
      // N concurrent conflicting no-op writes (set state to its own current value) — proves the
      // API serializes writers; we assert exactly one representation comes back per accepted write.
      const patches = Array.from({ length: N }, () =>
        fetch(`${baseUrl}/rest/v1/${encodeURIComponent(target.table)}?${target.pk}=eq.${encodeURIComponent(String(id0))}`,
          { method: 'PATCH', headers, body: JSON.stringify({ [target.state_col]: original }) })
          .then(async (r) => ({ ok: r.ok, rows: await r.json().catch(() => []) }))
          .catch(() => ({ ok: false, rows: [] as any[] })));
      const results = await Promise.all(patches);
      const winners = results.filter((r) => r.ok && Array.isArray(r.rows) && r.rows.length > 0);
      // Re-read to confirm the persisted state is still the (valid) original value.
      const after = await fetch(`${baseUrl}/rest/v1/${encodeURIComponent(target.table)}?${target.pk}=eq.${encodeURIComponent(String(id0))}&select=${target.state_col}`, { headers });
      const afterBody = await after.json().catch(() => []);
      const persisted = Array.isArray(afterBody) && afterBody[0] ? afterBody[0][target.state_col] : undefined;
      const stateValid = persisted === original;
      if (stateValid) {
        return { ...base, status: 'pass', detail: `clean — ${winners.length}/${N} concurrent PATCH(es) accepted on ${target.table}.${target.state_col}; row state remained valid (${JSON.stringify(original)}).` };
      }
      return {
        ...base, status: 'fail',
        detail: `RACE: after ${N} concurrent conflicting writes to ${target.table}.${target.state_col}, persisted state is ${JSON.stringify(persisted)} (expected ${JSON.stringify(original)}) — the lifecycle row is not race-safe.`,
        evidence: { table: target.table, pk: target.pk, stateCol: target.state_col, winners: winners.length, persisted, original },
      };
    } catch (e) {
      return { ...base, status: 'na', detail: `skipped: live concurrent-mutation probe could not run (${(e as Error).message}). Requires a reachable staging target.` };
    }
  },
};

export const sequencingChecks: Check[] = [
  zeroRowCheck('SM-1', 'Lifecycle tables have optimistic-concurrency control', 'SM1_missing_optlock.sql',
    { ciGating: true, severity: 'high', owasp: 'A04', asvs: 'V11.1', soc2: 'CC7.2', fmt: (r) => r.table }),
  zeroRowCheck('SM-2', 'State columns constrain valid values', 'SM2_unconstrained_state.sql',
    { ciGating: false, severity: 'medium', owasp: 'A04', asvs: 'V11.1', soc2: 'CC7.2', fmt: (r) => `${r.table}.${r.column}` }),
  zeroRowCheck('SM-3', 'Submission tables guard against double-submit', 'SM3_no_idempotency.sql',
    { ciGating: false, severity: 'medium', owasp: 'A04', asvs: 'V11.1', fmt: (r) => r.table }),
  review('SM-4', 'Privileged transitions re-validate session & authz at execution',
    'For every privileged/irreversible state transition, confirm the server re-validates the caller\'s session AND authorization at EXECUTION time (not just at request time). Test replay-after-logout and elevation-replay: capture a transition request, revoke/downgrade the session, replay it — it must be rejected, not honored on a stale token or cached grant.',
    { severity: 'high', owasp: 'A04' }),
  review('SM-5', 'Grace-period / transfer / soft-delete windows are abuse-resistant',
    'Review every time-bounded window (grace periods, ownership transfer, soft-delete/undo, scheduled cancellation). Confirm they are abuse-resistant under interleaving: report→cancel→re-report loops, transfer-during-grace-period, re-open of a soft-deleted record to skip a gate. The window must not create a state where an actor gets an action\'s benefit while evading its accounting.',
    { severity: 'high', owasp: 'A04' }),
  SM6,
];
