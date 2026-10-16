import type { Check, CheckResult, RunContext, Severity } from './types.js';

// AI / agentic tier (OWASP Top 10 for LLM Apps).
// Most of these require knowledge of the app's AI features and are GUIDED REVIEW, not
// auto-runnable from a DB+REST connection. We surface them honestly as tier:'review'
// returning 'na' with concrete guidance — they appear in the report as review items
// (excluded from coverage math) rather than fake passes. Two have automated coverage
// in the Config tier and point to it (AI-6→T29, AI-7→T30).

function review(id: string, title: string, llm: string, guidance: string, owasp = 'A04', severity: Severity = 'info'): Check {
  const meta = { id, title, ciGating: false, tier: 'review' as const, severity, owasp, llm };
  return {
    ...meta,
    async run(_ctx: RunContext): Promise<CheckResult> {
      return { ...meta, status: 'na', detail: `manual review — ${guidance}` };
    },
  };
}

export const aiChecks: Check[] = [
  review('AI-1', 'LLM data scoping & least privilege',            'LLM02', 'Confirm each feature that sends stored/user content to a model sees ONLY the calling tenant\'s rows, holds no privileged/mutating tools, and uses a provider that does not train on inputs.'),
  review('AI-2', 'Indirect prompt-injection resistance',          'LLM01', 'Verify stored content (documents, messages, fields) fed to a model is treated as data, not instructions; no stored-content path reaches an LLM that holds actions.'),
  review('AI-3', 'AI-scaled abuse / bot detection',               'LLM10', 'Confirm rate-limits + non-enumerable responses + bot detection (e.g. Turnstile) on signup/credential/high-value endpoints an automated agent would hammer.'),
  review('AI-4', 'Agent-forged high-stakes flows',                'LLM06', 'For any irreversible, evidence-triggered action, verify it does not rely on a single AI-forgeable signal; owner-notification acts as a circuit-breaker.'),
  review('AI-5', 'AI-crawler / training-data hygiene',            'LLM02', 'robots/noindex on sensitive routes; confirm no route leaks tenant content to a crawler; "no training on customer data" holds per feature & provider.'),
  review('AI-6', 'Agent tool/function-call authorization',        'LLM06', 'AUTOMATED coverage in Config tier T29 (client-executable mutating DEFINER functions). Additionally review: any RPC an agent can call re-checks the caller\'s own gates.'),
  review('AI-7', 'RAG / pgvector tenant scoping & poisoning',     'LLM08', 'AUTOMATED coverage in Config tier T30 (pgvector RLS). Additionally review: retrieval cannot pull another tenant\'s context; shared indexes cannot be poisoned.'),
  review('AI-8', 'System-prompt / secret leakage',                'LLM07', 'Attempt to induce the model to reveal its system prompt, keys, or another tenant\'s data in output; confirm none is disclosed.'),
  review('AI-9', 'Unbounded consumption / cost-DoS',              'LLM10', 'Confirm per-tenant rate and token caps on AI endpoints so an agent loop cannot become a billing-DoS.'),
  review('AI-10','Insecure output handling (stored XSS)',         'LLM05', 'Verify model output rendered as HTML/markdown is sanitized — generated content cannot become stored XSS.'),
  review('AI-11','Stored-content prompt-injection → passing-report forgery', 'LLM01',
    'An attacker writes a payload into their OWN stored content (a field/record they legitimately control); a model later ingests that content while acting FOR ANOTHER TENANT, or while emitting a trust/authority signal (e.g. a "passing" verdict, an approval, a compliance attestation). Confirm no stored-content path reaches a model that holds actions or emits authority signals, and that a model cannot be induced by stored content to forge a passing verdict. This is a self-referential risk for Kloof itself: the tool must not let stored content flip its own verdicts.',
    'A04', 'high'),
];
