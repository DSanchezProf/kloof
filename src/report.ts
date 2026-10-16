import { writeFileSync } from 'node:fs';
import type { CheckResult, Severity } from './checks/types.js';
import { summarizeExternal } from './external/normalize.js';

const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const sevOf = (r: CheckResult): Severity => r.severity ?? 'info';

// Standing notice carried on every report — printed at the end of the human output and
// embedded in the JSON so it travels with the data wherever the output is rendered. It is a
// constant (no per-run data), so it does not affect determinism.
export const DISCLAIMER =
  'Unreviewed scan output — not a Kloof Report. This is evidence to inform your own review, ' +
  'not a certification, a guarantee, or proof that your application is secure. It is not a ' +
  'penetration test or a SOC 2 / HIPAA / PCI / ISO attestation. Provided AS IS, without warranty ' +
  'of any kind; use at your own risk. Reviewed reports: kloof.dev · see DISCLAIMER.md · ' +
  '© 2026 RADS Enterprises, LLC.';

// External findings are ingested, not Kloof-proven. Native scoring/coverage works only
// on the non-external set so third-party output never moves the Kloof score.
const nativeOnly = (results: CheckResult[]): CheckResult[] => results.filter((r) => r.tier !== 'external');

export function scorecard(results: CheckResult[]) {
  results = nativeOnly(results);
  const pass = results.filter((r) => r.status === 'pass').length;
  const fail = results.filter((r) => r.status === 'fail');
  const na = results.filter((r) => r.status === 'na').length;
  const gatingFails = fail.filter((r) => r.ciGating);
  // Simple 0-100 score: share of applicable checks that pass, critical fails weighted.
  const applicable = pass + fail.length;
  const critFails = fail.filter((r) => sevOf(r) === 'critical').length;
  // No applicable (scored) checks ran → the score is NOT 100, it is "not assessed" (null).
  // A hollow 100 on an all-NA / out-of-scope run (e.g. a non-Supabase repo) would read as
  // "perfect" — the exact overstatement Kloof must never make.
  const score = applicable === 0 ? null : Math.max(0, Math.round((pass / applicable) * 100) - critFails * 10);
  return { pass, fail, na, gatingFails, score };
}

// Roll up checks into the three Towers by which framework field each check maps to.
// Coverage = passed / (passed + failed) among mapped, applicable checks — an evidence
// contribution, NOT a compliance score. NA (not-run) checks are excluded from coverage.
export function towers(results: CheckResult[]) {
  results = nativeOnly(results);
  const defs: { key: string; label: string; has: (r: CheckResult) => boolean }[] = [
    { key: 'security', label: 'Application Security', has: (r) => Boolean(r.owasp || r.asvs || r.llm) },
    { key: 'hipaa',    label: 'HIPAA — Technical Safeguards', has: (r) => Boolean(r.hipaa) },
    { key: 'soc2',     label: 'SOC 2 — Common Criteria', has: (r) => Boolean(r.soc2) },
  ];
  return defs.map((d) => {
    const mapped = results.filter(d.has);
    const pass = mapped.filter((r) => r.status === 'pass').length;
    const fail = mapped.filter((r) => r.status === 'fail').length;
    const na = mapped.filter((r) => r.status === 'na').length;
    const applicable = pass + fail;
    const coverage = applicable === 0 ? null : Math.round((pass / applicable) * 100);
    return { key: d.key, label: d.label, mapped: mapped.length, pass, fail, na, coverage };
  });
}

export function printReport(results: CheckResult[], jsonOut?: string): number {
  const { pass, fail, na, gatingFails, score } = scorecard(results);
  const towerRollup = towers(results);

  const external = results.filter((r) => r.tier === 'external');
  const externalSummary = summarizeExternal(results);

  // Human report — failures first, ranked by severity. Native results only; external
  // findings get their own clearly-labeled section below (never mixed into the Kloof list).
  const ordered = nativeOnly(results).sort((a, b) => {
    const s = (r: CheckResult) => (r.status === 'fail' ? 0 : r.status === 'na' ? 2 : 1);
    if (s(a) !== s(b)) return s(a) - s(b);
    return SEV_RANK[sevOf(a)] - SEV_RANK[sevOf(b)];
  });

  console.log('\nKloof scan — results\n' + '='.repeat(60));
  for (const r of ordered) {
    const mark = r.status === 'pass' ? 'PASS' : r.status === 'fail' ? 'FAIL' : ' NA ';
    const gate = r.ciGating ? ' [ci]' : '';
    const sev = r.status === 'fail' ? ` (${sevOf(r).toUpperCase()})` : '';
    const tier = r.tier === 'verified' ? ' ✓VERIFIED' : r.tier === 'review' ? ' ~REVIEW' : '';
    const map = [r.owasp, r.asvs, r.soc2, r.llm].filter(Boolean).join(' · ');
    console.log(`  ${mark}  ${r.id}${gate}${tier}${sev}  ${r.title}${map ? `   [${map}]` : ''}`);
    if (r.status === 'fail') {
      console.log(`        ↳ ${r.detail}`);
      if (r.repro) console.log(`        ↳ repro: ${r.repro.replace(/\n/g, '\n        ↳        ')}`);
    } else if (r.status === 'na') {
      console.log(`        ↳ ${r.detail}`);
    }
  }
  console.log('='.repeat(60));
  console.log('  TOWERS (coverage = mapped checks passed; evidence, not a compliance score)');
  for (const t of towerRollup) {
    const cov = t.coverage === null ? ' n/a' : `${t.coverage}%`.padStart(4);
    console.log(`    ${cov}  ${t.label}  (${t.pass}/${t.pass + t.fail} pass, ${t.na} n/a)`);
  }
  console.log('-'.repeat(60));
  console.log(`  Score: ${score === null ? 'n/a (no applicable checks assessed)' : `${score}/100`}   ${pass} pass · ${fail.length} fail · ${na} n/a`);
  if (gatingFails.length) console.log(`  CI-GATING FAILURES: ${gatingFails.map((r) => r.id).join(', ')} → build should fail`);
  console.log('');

  // External tool findings — ingested, NOT independently verified by Kloof. Kept in a
  // distinct section so third-party output never masquerades as Kloof-proven results.
  if (external.length) {
    console.log('='.repeat(60));
    console.log('  EXTERNAL TOOL FINDINGS (ingested — not independently verified by Kloof)');
    for (const [src, c] of Object.entries(externalSummary.bySource)) {
      console.log(`    [${src}]  ${c.total} findings  (crit ${c.critical} · high ${c.high} · med ${c.medium} · low ${c.low} · info ${c.info})`);
    }
    console.log('-'.repeat(60));
    const extOrdered = [...external].sort((a, b) => SEV_RANK[sevOf(a)] - SEV_RANK[sevOf(b)]);
    for (const r of extOrdered) {
      const badge = `[${(r.source ?? 'external').toUpperCase()}]`;
      const loc = r.location ? `  ${r.location}` : '';
      console.log(`    ${badge} ${sevOf(r).toUpperCase().padEnd(8)} ${r.id}${loc}`);
      console.log(`        ↳ ${r.title}`);
    }
    console.log('-'.repeat(60));
    console.log('  Third-party tool output. Kloof normalizes and reports it; it is not part of');
    console.log('  the verified/config evidence and does not affect the Kloof score.');
    console.log('');
  }

  // Standing notice — the last thing a human reader sees.
  console.log('='.repeat(60));
  console.log('  NOTICE — unreviewed scan output, not a Kloof Report.');
  console.log('  Evidence to inform your own review; not a certification, guarantee, or');
  console.log('  proof of security. Not a penetration test or SOC 2 / HIPAA / PCI / ISO');
  console.log('  attestation. Provided AS IS, without warranty — use at your own risk.');
  console.log('  Reviewed reports: kloof.dev · see DISCLAIMER.md · © 2026 RADS Enterprises, LLC.');
  console.log('='.repeat(60));
  console.log('');

  // Machine output for CI / trust-center ingestion.
  const machine = {
    schema: 'kloof.report/v1',
    disclaimer: DISCLAIMER,
    generatedAt: new Date().toISOString(),
    score,
    summary: { pass, fail: fail.length, na, gating: gatingFails.map((r) => r.id) },
    towers: towerRollup,
    external: externalSummary,
    results,
  };
  if (jsonOut) {
    writeFileSync(jsonOut, JSON.stringify(machine, null, 2));
    console.log(`  JSON report → ${jsonOut}\n`);
  } else {
    console.log(JSON.stringify(machine, null, 0));
  }

  // Exit non-zero if any CI-gating check failed.
  return gatingFails.length > 0 ? 1 : 0;
}
