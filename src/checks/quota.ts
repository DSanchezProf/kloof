import type { Check, CheckResult, RunContext, Severity } from './types.js';
import { assertWriteAllowed } from '../safety.js';

// ---------------------------------------------------------------------------
// Abuse-of-quota / rate tier.
//
// Rate and quota controls are authz over TIME and VOLUME. Two common failures:
// (1) the limiter fails OPEN when its backing store errors, and (2) a limit that
// holds sequentially is bypassable under concurrency (check-then-increment race).
// QT-1/QT-3 are guided review; QT-2 is a live burst probe (na without a target).
// ---------------------------------------------------------------------------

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

// QT-2 — verified-tier: rate limits must hold under concurrency, not just sequentially.
const QT2: Check = {
  id: 'QT-2',
  title: 'Rate limits hold under concurrency (not bypassable by parallelism)',
  ciGating: false,
  tier: 'verified',
  severity: 'medium',
  owasp: 'A05',
  soc2: 'CC6.1',
  async run(ctx: RunContext): Promise<CheckResult> {
    const base = { id: this.id, title: this.title, ciGating: this.ciGating, tier: this.tier, severity: this.severity, owasp: this.owasp, soc2: this.soc2 } as const;
    const { rest } = ctx;
    if (!rest.projectUrl || !rest.anonKey) {
      return { ...base, status: 'na', detail: 'skipped: requires a live target (projectUrl, anonKey) and a known rate-limited endpoint to burst against.' };
    }
    // A concurrency burst is a read-heavy but potentially state-changing probe (it consumes quota),
    // so it honors the same prod-safe write guard as the mutation probes.
    try {
      assertWriteAllowed(rest);
    } catch (e) {
      return { ...base, status: 'na', detail: `skipped (probe guard): ${(e as Error).message}. Burst/concurrency probe requires a disposable STAGING target with rest.allowWriteProbes=true.` };
    }
    try {
      const K = 20;
      const baseUrl = rest.projectUrl.replace(/\/$/, '');
      // Intent: burst K parallel requests at a limited endpoint and confirm the limiter is not
      // bypassable by concurrency (a check-then-increment race would let >limit through in one burst).
      const url = `${baseUrl}/rest/v1/`;
      const headers = { apikey: rest.anonKey, Authorization: `Bearer ${rest.anonKey}` } as Record<string, string>;
      const results = await Promise.all(
        Array.from({ length: K }, () => fetch(url, { headers }).then((r) => r.status).catch(() => 0)),
      );
      const limited = results.filter((s) => s === 429).length;
      // Without a documented per-endpoint limit we cannot assert a threshold; report observed shape.
      return { ...base, status: 'na', detail: `inconclusive: burst of ${K} parallel requests observed ${limited} × HTTP 429. Point QT-2 at a KNOWN rate-limited endpoint (with its documented limit) to assert the limiter is not concurrency-bypassable.` };
    } catch (e) {
      return { ...base, status: 'na', detail: `skipped: burst probe could not run (${(e as Error).message}).` };
    }
  },
};

export const quotaChecks: Check[] = [
  review('QT-1', 'Rate limiter fails closed, not open',
    'Confirm the rate limiter DENIES (or degrades safely) when its backing store (Redis/DB/edge KV) errors or is unreachable — it must fail CLOSED, not allow the request through. Review the limiter\'s error path in code: a caught store error that returns "allow" is a fail-open bypass.',
    { severity: 'medium', owasp: 'A05', soc2: 'CC6.1' }),
  QT2,
  review('QT-3', 'Per-resource quotas enforced server-side',
    'For invites, exports, uploads and similar countable resources, confirm the quota is enforced SERVER-SIDE (not a client-supplied count or a hidden UI limit) AND is not concurrency-bypassable (the count is checked-and-incremented atomically). A quota that is only enforced in the client, or that races under parallel requests, is not a quota.',
    { severity: 'medium', owasp: 'A04' }),
];
