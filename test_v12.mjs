// Engine test suite (meta-harness, safety, sequencing/quota, module graph) — run with tsx
// Mirrors test_rest.mjs assert style. Imports the TS sources directly via tsx.
import { runMetaTest } from './src/metatest/seed.ts';
import { applyProbeSafety, assertWriteAllowed } from './src/safety.ts';
import { sequencingChecks } from './src/checks/sequencing.ts';
import { quotaChecks } from './src/checks/quota.ts';
import { allChecks } from './src/checks/index.ts';

let passed = 0, failed = 0;
const assert = (n, c) => { if (c) { passed++; console.log('  ok  -', n); } else { failed++; console.log('  FAIL-', n); } };

// ---- metatest: test-the-tester ----
const meta = await runMetaTest();
console.log(`  metatest: caught ${meta.caught}/${meta.total}, falsePositives ${meta.falsePositives}`);
console.log('  metatest details:', JSON.stringify(meta.details));
assert('metatest caught === total', meta.caught === meta.total);
assert('metatest falsePositives === 0', meta.falsePositives === 0);
assert('metatest covers T1,T2,T3,T24,T30,SM-2',
  ['T1', 'T2', 'T3', 'T24', 'T30', 'SM-2'].every((id) => meta.details.some((d) => d.id === id)));

// ---- safety: prod is read-only-only ----
let threw = false;
try { assertWriteAllowed({ projectUrl: 'x', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', target: 'prod', allowWriteProbes: true }); }
catch { threw = true; }
assert('assertWriteAllowed throws when target=prod (even with allowWriteProbes)', threw);

threw = false;
try { assertWriteAllowed({ projectUrl: 'x', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', allowWriteProbes: false }); }
catch { threw = true; }
assert('assertWriteAllowed throws when allowWriteProbes is off', threw);

threw = false;
try { assertWriteAllowed({ projectUrl: 'x', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', target: 'staging', allowWriteProbes: true }); }
catch { threw = true; }
assert('assertWriteAllowed allows staging + opt-in (no throw)', !threw);

const sanitizedProd = applyProbeSafety({ projectUrl: 'x', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', target: 'prod', allowWriteProbes: true });
assert('applyProbeSafety forces allowWriteProbes=false for prod', sanitizedProd.allowWriteProbes === false);
const sanitizedHard = applyProbeSafety({ projectUrl: 'x', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', hardReadOnly: true, allowWriteProbes: true });
assert('applyProbeSafety forces allowWriteProbes=false when hardReadOnly', sanitizedHard.allowWriteProbes === false);
const sanitizedStaging = applyProbeSafety({ projectUrl: 'x', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', target: 'staging', allowWriteProbes: true });
assert('applyProbeSafety preserves allowWriteProbes for staging', sanitizedStaging.allowWriteProbes === true);

// SM-6 must return na (NOT a write) when target=prod even with allowWriteProbes=true.
// Prove no write is attempted by making global.fetch throw if it is ever called.
const SM6 = sequencingChecks.find((c) => c.id === 'SM-6');
let fetchCalled = false;
global.fetch = async () => { fetchCalled = true; throw new Error('fetch must not be called on a prod write probe'); };
const sm6res = await SM6.run({
  query: async () => [{ table: 'orders', pk: 'id', state_col: 'status' }],
  rest: { projectUrl: 'https://prod.example', anonKey: 'a', tenantAJwt: 'A', tenantBJwt: 'B', target: 'prod', allowWriteProbes: true },
});
assert('SM-6 returns na on prod (guarded)', sm6res.status === 'na' && sm6res.tier === 'verified');
assert('SM-6 attempts NO write/fetch on prod', fetchCalled === false);
delete global.fetch;

// ---- sequencing/quota well-formed + run() resolves cleanly ----
const wellFormed = (arr) => arr.every((c) => typeof c.id === 'string' && typeof c.title === 'string' && typeof c.run === 'function');
assert('sequencingChecks well-formed', wellFormed(sequencingChecks));
assert('quotaChecks well-formed', wellFormed(quotaChecks));

const emptyCtx = { query: async () => [], rest: { projectUrl: '', anonKey: '', tenantAJwt: '', tenantBJwt: '' } };
for (const c of [...sequencingChecks, ...quotaChecks]) {
  const r = await c.run(emptyCtx);
  assert(`${c.id} run() resolves to a valid CheckResult`, r && typeof r.status === 'string' && ['pass', 'fail', 'na'].includes(r.status) && r.id === c.id);
}
// Review-tier checks resolve to na tier:'review'; verified-tier (no target) resolve to na tier:'verified'.
const smReview = sequencingChecks.filter((c) => ['SM-4', 'SM-5'].includes(c.id));
for (const c of smReview) { const r = await c.run(emptyCtx); assert(`${c.id} is na/review`, r.status === 'na' && r.tier === 'review'); }
const qtReview = quotaChecks.filter((c) => ['QT-1', 'QT-3'].includes(c.id));
for (const c of qtReview) { const r = await c.run(emptyCtx); assert(`${c.id} is na/review`, r.status === 'na' && r.tier === 'review'); }
{ const r = await quotaChecks.find((c) => c.id === 'QT-2').run(emptyCtx); assert('QT-2 is na/verified without target', r.status === 'na' && r.tier === 'verified'); }

// ---- module graph loads ----
assert('allChecks is a non-empty array', Array.isArray(allChecks) && allChecks.length > 0);
console.log(`  allChecks length = ${allChecks.length}`);

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
