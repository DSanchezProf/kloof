import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import type { Check, CheckResult, RunContext, Severity, Tier } from './types.js';

const sqlDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'sql');
const sql = (f: string) => readFileSync(join(sqlDir, f), 'utf8');

// Each deterministic check = a SQL introspection query that must return ZERO rows.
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

export const deterministicChecks: Check[] = [
  zeroRowCheck('T1', 'SECURITY DEFINER functions pin search_path', 'T1_definer_search_path.sql', { ciGating: true,  severity: 'high',     owasp: 'A03', asvs: 'V5.2', soc2: 'CC6.1', hipaa: '164.312(c)(1)', fmt: (r) => r.function }),
  zeroRowCheck('T2', 'Every public table has RLS + a policy',        'T2_rls_coverage.sql',        { ciGating: true,  severity: 'critical', owasp: 'A01', asvs: 'V4.1', soc2: 'CC6.1', hipaa: '164.312(a)(1)', fmt: (r) => r.table }),
  zeroRowCheck('T3', 'No public storage buckets',                    'T3_bucket_privacy.sql',      { ciGating: true,  severity: 'high',     owasp: 'A05', asvs: 'V4.3', soc2: 'CC6.1', hipaa: '164.312(a)(1)', fmt: (r) => r.id }),
  zeroRowCheck('T18','No SECURITY DEFINER views',                    'T18_definer_views.sql',      { ciGating: true,  severity: 'high',     owasp: 'A01', asvs: 'V4.1', soc2: 'CC6.3', hipaa: '164.312(a)(1)', fmt: (r) => r.view }),
  zeroRowCheck('T19','auth.users not exposed to anon/authenticated', 'T19_auth_users_exposed.sql', { ciGating: true,  severity: 'critical', owasp: 'A01', asvs: 'V4.2', soc2: 'CC6.1', hipaa: '164.312(a)(1)', fmt: (r) => `${r.object}->${r.grantee}` }),
  zeroRowCheck('T20','Extensions not in public schema',              'T20_extensions_public.sql',  { ciGating: false, severity: 'medium',   owasp: 'A05', asvs: 'V1.2', soc2: 'CC6.1', fmt: (r) => r.extname }),
  // --- additional checks ---
  zeroRowCheck('T23','No unconditional (USING/CHECK true) policy on client roles', 'T23_unconditional_policy.sql', { ciGating: false, severity: 'high', owasp: 'A01', asvs: 'V4.1', soc2: 'CC6.1', hipaa: '164.312(a)(1)', fmt: (r) => `${r.table}.${r.policy}` }),
  zeroRowCheck('T24','No client write policy without a WITH CHECK',                'T24_write_without_check.sql',  { ciGating: true,  severity: 'high', owasp: 'A01', asvs: 'V4.2', soc2: 'CC6.1', hipaa: '164.312(c)(1)', fmt: (r) => `${r.table}.${r.policy}(${r.cmd})` }),
  zeroRowCheck('T27','Every policy function is EXECUTE-grantable by its roles',     'T27_policy_function_executable.sql', { ciGating: true, severity: 'high', owasp: 'A01', asvs: 'V4.1', soc2: 'CC6.1', hipaa: '164.312(a)(1)', fmt: (r) => `${r.table}.${r.policy} needs EXECUTE ${r.function} for ${r.role}` }),
  zeroRowCheck('T29','No client-executable mutating SECURITY DEFINER function',    'T29_definer_rpc_exposed.sql',  { ciGating: false, severity: 'medium', owasp: 'A04', asvs: 'V4.2', soc2: 'CC6.1', hipaa: '164.312(a)(1)', fmt: (r) => `${r.function}->${r.grantee}` }),
  // --- tower-depth additions ---
  zeroRowCheck('T30','pgvector tables are RLS-scoped (RAG isolation)',              'T30_pgvector_rls.sql',         { ciGating: true,  severity: 'high',   owasp: 'A01', asvs: 'V4.1', soc2: 'CC6.1', hipaa: '164.312(a)(1)', llm: 'LLM08', fmt: (r) => `${r.table}.${r.column}` }),
  zeroRowCheck('T31','Audit/log tables are append-only for client roles',           'T31_audit_immutable.sql',      { ciGating: false, severity: 'medium', owasp: 'A09', asvs: 'V7.1', soc2: 'CC7.2', hipaa: '164.312(b)',     fmt: (r) => `${r.table}.${r.policy}(${r.cmd})` }),
];
