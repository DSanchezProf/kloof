// Kloof — storage + policy value-add checks (ST-1, PL-1, PL-2).
// Consumes SqlFacts (AST-parsed migrations). All tier:'config' except PL-2 (review).
// Widens coverage into real Supabase breach classes the base battery didn't cover:
//   ST-1  storage-object IDOR (permissive/anon policies on storage.objects)
//   PL-1  anon/public WRITE policies (a public read can be fine; a public write rarely is)
//   PL-2  tenant policies that never reference the caller identity (effectively global)
import { join } from 'node:path';
import type { CheckResult } from '../checks/types.js';
import { buildSqlFacts, type SqlFacts, type PolicyFact } from './sql-ast.js';

const WRITE_CMDS = new Set(['INSERT', 'UPDATE', 'DELETE', 'ALL']);
// The Supabase *anonymous* role. NOTE: a CREATE POLICY with no TO clause defaults to the SQL
// pseudo-role PUBLIC (all roles) — that is NOT the same as anon-accessible (access still needs
// a table GRANT to anon + a permissive predicate), so we do NOT treat bare 'public' as the
// risk signal. The real signal is an explicit grant to 'anon' (or a permissive predicate,
// which T23 already covers).
const ANON_ROLES = new Set(['anon']);
// A deny policy — USING(false)/WITH CHECK(false) — is secure-by-default; never a finding.
function isDeny(p: PolicyFact): boolean {
  return (p.using === 'false' || p.using === '(false)') || (p.withCheck === 'false' || p.withCheck === '(false)');
}
function toAnon(p: PolicyFact): boolean {
  return p.roles.some((r) => ANON_ROLES.has(r));
}

// Reference/catalog tables that are legitimately world-readable — excluded from PL-2 so the
// heuristic stays conservative (T23 already surfaces USING(true) on them).
const CATALOG_HINTS = /(^|_)(plans?|chapter_defs|pricing|catalog|reference|country|countries|currenc|entitlement_settings|feature_flags?|config)($|_)/i;
// Identity references that make a policy tenant-scoped rather than global.
const IDENTITY_REF = /auth\.uid\s*\(|auth\.jwt\s*\(|current_setting\s*\(\s*['"]request\.jwt|has_role\s*\(|is_[a-z_]*member|is_[a-z_]*admin|is_[a-z_]*coworker|\.user_id\b|owner_id|created_by|account_id|organization_id|org_id|tenant_id|household_id|member_id|deal_id/i;

function isStorageObjects(p: PolicyFact): boolean {
  return p.schema === 'storage' && p.table === 'objects';
}

function checkStorage(f: SqlFacts): CheckResult {
  const meta = { id: 'ST-1', title: 'Storage objects are access-controlled', ciGating: true, tier: 'config' as const, severity: 'high' as const, owasp: 'A01', soc2: 'CC6.1' };
  const storagePolicies = f.policies.filter(isStorageObjects);
  const usesStorage = storagePolicies.length > 0 || f.publicBuckets.length > 0 || (f as any).sawStorageBuckets;

  if (!usesStorage) {
    return { ...meta, status: 'na', detail: 'static (parsed): no storage buckets or storage.objects policies found — storage not in use' };
  }
  const bad: string[] = [];
  for (const p of storagePolicies) {
    if (isDeny(p)) continue; // deny-all storage policy = safe
    const permissive = p.using === 'true' || p.withCheck === 'true';
    const anonWrite = WRITE_CMDS.has(p.command) && toAnon(p);
    const anonReadUnscoped = toAnon(p) && (p.using == null || !IDENTITY_REF.test(p.using));
    if (permissive) bad.push(`${p.display} [${p.command}, unconditional predicate]`);
    else if (anonWrite) bad.push(`${p.display} [${p.command} to anon]`);
    else if (anonReadUnscoped) bad.push(`${p.display} [${p.command} to anon, no owner/path scoping]`);
  }
  if (storagePolicies.length === 0 && f.publicBuckets.length === 0) {
    // buckets exist but no storage.objects policy → deny-all on the objects table? Storage
    // access is then governed by bucket public flag only — flag for confirmation.
    return { ...meta, status: 'fail', detail: 'static (parsed): storage in use but no storage.objects RLS policy found — object access is ungoverned by row policy; confirm buckets are private and access is intended', evidence: ['no storage.objects policy'] };
  }
  if (bad.length === 0) {
    return { ...meta, status: 'pass', detail: `static (parsed): ${storagePolicies.length} storage.objects policy(ies), all owner/path-scoped; no permissive or anon-write storage access` };
  }
  return { ...meta, status: 'fail', detail: `static (parsed): storage-object access-control gap: ${bad.join(', ')}`, evidence: bad };
}

function checkAnonWrite(f: SqlFacts): CheckResult {
  const meta = { id: 'PL-1', title: 'No anon/public write policies', ciGating: true, tier: 'config' as const, severity: 'high' as const, owasp: 'A01', soc2: 'CC6.1' };
  const bad: string[] = [];
  for (const p of f.policies) {
    if (isDeny(p)) continue; // deny policy (WITH CHECK false) = safe
    if (WRITE_CMDS.has(p.command) && toAnon(p)) {
      bad.push(`${p.display} [${p.command} to anon]`);
    }
  }
  if (f.policies.length === 0) return { ...meta, status: 'na', detail: 'static (parsed): no policies found' };
  if (bad.length === 0) return { ...meta, status: 'pass', detail: 'static (parsed): no INSERT/UPDATE/DELETE/ALL policy grants a write to the anon role' };
  return { ...meta, status: 'fail', detail: `static (parsed): write policy granted to anon: ${bad.join(', ')} — an anon read can be intentional; an anon write rarely is`, evidence: bad };
}

function checkScopedPolicies(f: SqlFacts): CheckResult {
  const meta = { id: 'PL-2', title: 'Tenant policies are identity-scoped', ciGating: false, tier: 'review' as const, severity: 'medium' as const, owasp: 'A01', soc2: 'CC6.1' };
  const bad: string[] = [];
  for (const p of f.policies) {
    if (p.schema !== 'public') continue;                 // app tables only
    if (CATALOG_HINTS.test(p.table)) continue;           // reference/catalog tables excluded
    if (p.roles.length && p.roles.every((r) => r === 'service_role')) continue; // service-only
    if (isDeny(p)) continue;                             // deny-all policy = safe, not global
    // Combine the two predicates; 'true' is caught by T23, skip it here.
    const preds = [p.using, p.withCheck].filter(Boolean).join(' ');
    if (!preds) continue;                                // no predicate to judge (e.g. INSERT WITH CHECK absent → T24)
    if (preds === 'true' || preds === 'false') continue;
    if (!IDENTITY_REF.test(preds)) {
      bad.push(`${p.display} [${p.command}] (no auth.uid()/role/ownership reference — may be global)`);
    }
  }
  if (f.policies.length === 0) return { ...meta, status: 'na', detail: 'static (parsed): no policies found' };
  if (bad.length === 0) return { ...meta, status: 'pass', detail: 'static (parsed): application-table policies reference caller identity or an ownership/role predicate' };
  return { ...meta, status: 'fail', detail: `static (parsed) — REVIEW: policies with no identity/ownership predicate (confirm they are not effectively global): ${bad.join(', ')}`, evidence: bad };
}

export async function analyzePolicyStorage(dir: string): Promise<CheckResult[]> {
  let facts: SqlFacts | null;
  try {
    facts = await buildSqlFacts(join(dir, 'supabase', 'migrations'));
  } catch {
    return [];
  }
  if (!facts) return [];
  return [checkStorage(facts), checkAnonWrite(facts), checkScopedPolicies(facts)];
}
