// Kloof external-tool tier test suite — run with: node --import tsx test_external.mjs
// Mirrors test_v12.mjs assert style. Imports the TS sources directly via the tsx loader.
import { writeFileSync, rmSync, readFileSync } from 'node:fs';
import {
  mapSarifLevel,
  sarifToResults,
  gitleaksToResults,
  summarizeExternal,
} from './src/external/normalize.ts';
import { ingestExternalFiles } from './src/external/ingest.ts';
import { semgrepCmd, gitleaksCmd, zapBaselineCmd, EXTERNAL_TOOLS } from './src/external/run.ts';
import { printReport, scorecard, towers } from './src/report.ts';

let passed = 0, failed = 0;
const assert = (n, c) => { if (c) { passed++; console.log('  ok  -', n); } else { failed++; console.log('  FAIL-', n); } };

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------
const FAKE_SECRET = 'AKIA_FAKE_SECRET_VALUE_ZZZ_9988';

// Semgrep SARIF: one error w/ security-severity 8.5 (→high), one warning (→medium),
// the error rule carries an owasp tag.
const semgrepSarif = {
  runs: [{
    tool: { driver: { rules: [
      { id: 'sql-injection', properties: { 'security-severity': '8.5', tags: ['security', 'owasp', 'A03:2021'] } },
      { id: 'weak-hash', properties: {} },
    ] } },
    results: [
      { ruleId: 'sql-injection', level: 'error', message: { text: 'Tainted input reaches SQL sink\nmore detail' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db.ts' }, region: { startLine: 42 } } }] },
      { ruleId: 'weak-hash', level: 'warning', message: { text: 'MD5 is a weak hash' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/hash.ts' }, region: { startLine: 7 } } }] },
      // duplicate of sql-injection at same location → should be deduped away
      { ruleId: 'sql-injection', level: 'error', message: { text: 'Tainted input reaches SQL sink' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'src/db.ts' }, region: { startLine: 42 } } }] },
    ],
  }],
};

// ZAP SARIF: one note-level result, URL location (no region).
const zapSarif = {
  runs: [{
    tool: { driver: { rules: [{ id: 'X-Content-Type-Options', properties: {} }] } },
    results: [
      { ruleId: 'X-Content-Type-Options', level: 'note', message: { text: 'Missing anti-MIME-sniffing header' },
        locations: [{ physicalLocation: { artifactLocation: { uri: 'https://app.example.com/login' } } }] },
    ],
  }],
};

// gitleaks JSON: 2 leaks, WITH fake secret values in Secret/Match/Line (must be redacted).
const gitleaksJson = [
  { RuleID: 'aws-access-key', Description: 'AWS Access Key', File: 'config/prod.env', StartLine: 12,
    Secret: FAKE_SECRET, Match: `AWS_KEY=${FAKE_SECRET}`, Line: `AWS_KEY=${FAKE_SECRET}` },
  { RuleID: 'generic-api-key', Description: 'Generic API Key', File: 'src/client.ts', StartLine: 88,
    Secret: 'sk_test_fake_other', Match: 'apiKey = "sk_test_fake_other"', Line: 'const apiKey = "sk_test_fake_other"' },
  // duplicate of the first leak → should be deduped away
  { RuleID: 'aws-access-key', Description: 'AWS Access Key', File: 'config/prod.env', StartLine: 12,
    Secret: FAKE_SECRET, Match: `AWS_KEY=${FAKE_SECRET}`, Line: `AWS_KEY=${FAKE_SECRET}` },
];

// ---------------------------------------------------------------------------
// mapSarifLevel
// ---------------------------------------------------------------------------
assert('mapSarifLevel error→high', mapSarifLevel('error') === 'high');
assert('mapSarifLevel warning→medium', mapSarifLevel('warning') === 'medium');
assert('mapSarifLevel note→low', mapSarifLevel('note') === 'low');
assert('mapSarifLevel none→info', mapSarifLevel('none') === 'info');
assert('mapSarifLevel security-severity 9.5→critical', mapSarifLevel('warning', '9.5') === 'critical');
assert('mapSarifLevel security-severity 8.5→high (overrides warning)', mapSarifLevel('warning', '8.5') === 'high');
assert('mapSarifLevel security-severity 5→medium', mapSarifLevel('note', 5) === 'medium');
assert('mapSarifLevel security-severity 0.5→low', mapSarifLevel('error', '0.5') === 'low');
assert('mapSarifLevel security-severity 0→info', mapSarifLevel('error', '0') === 'info');

// ---------------------------------------------------------------------------
// sarifToResults — Semgrep
// ---------------------------------------------------------------------------
const semRes = sarifToResults(semgrepSarif, 'semgrep');
const sqlInj = semRes.find((r) => r.id === 'SEMGREP:sql-injection');
const weakHash = semRes.find((r) => r.id === 'SEMGREP:weak-hash');
assert('semgrep dedupe: 2 results (dup removed)', semRes.length === 2);
assert('semgrep id is SOURCE:rule', sqlInj && sqlInj.id === 'SEMGREP:sql-injection');
assert('semgrep security-severity 8.5 → high', sqlInj && sqlInj.severity === 'high');
assert('semgrep warning → medium', weakHash && weakHash.severity === 'medium');
assert('semgrep owasp tag extracted → A03', sqlInj && sqlInj.owasp === 'A03');
assert('semgrep tier === external', semRes.every((r) => r.tier === 'external'));
assert('semgrep source set', semRes.every((r) => r.source === 'semgrep'));
assert('semgrep status fail', semRes.every((r) => r.status === 'fail'));
assert('semgrep location file:line', sqlInj && sqlInj.location === 'src/db.ts:42');
assert('semgrep title first-line + trimmed', sqlInj && sqlInj.title === 'Tainted input reaches SQL sink');
assert('semgrep higher severity sorts first', semRes[0].severity === 'high');
assert('semgrep external findings are not ciGating', semRes.every((r) => r.ciGating === false));

// ---------------------------------------------------------------------------
// sarifToResults — ZAP
// ---------------------------------------------------------------------------
const zapRes = sarifToResults(zapSarif, 'zap');
assert('zap 1 result', zapRes.length === 1);
assert('zap note → low', zapRes[0].severity === 'low');
assert('zap URL location', zapRes[0].location === 'https://app.example.com/login');
assert('zap id is ZAP:rule', zapRes[0].id === 'ZAP:X-Content-Type-Options');
assert('zap source zap', zapRes[0].source === 'zap');

// ---------------------------------------------------------------------------
// gitleaksToResults — REDACTION is the most important property
// ---------------------------------------------------------------------------
const gitRes = gitleaksToResults(gitleaksJson);
const awsLeak = gitRes.find((r) => r.location === 'config/prod.env:12');
assert('gitleaks dedupe: 2 results (dup removed)', gitRes.length === 2);
assert('gitleaks id GITLEAKS:rule', awsLeak && awsLeak.id === 'GITLEAKS:aws-access-key');
assert('gitleaks severity high', gitRes.every((r) => r.severity === 'high'));
assert('gitleaks ciGating true', gitRes.every((r) => r.ciGating === true));
assert('gitleaks tier external + source', gitRes.every((r) => r.tier === 'external' && r.source === 'gitleaks'));
assert('gitleaks location File:StartLine', awsLeak && awsLeak.location === 'config/prod.env:12');
assert('gitleaks title mentions Description', awsLeak && awsLeak.title.includes('AWS Access Key'));

// *** The critical redaction assertion: the secret value must NOT appear anywhere. ***
const gitStr = JSON.stringify(gitRes);
assert('REDACTION: fake secret value absent from gitleaks results', !gitStr.includes(FAKE_SECRET));
assert('REDACTION: 2nd secret value absent from gitleaks results', !gitStr.includes('sk_test_fake_other'));
assert('REDACTION: no Match/Line substring leaked', !gitStr.includes('AWS_KEY='));

// ---------------------------------------------------------------------------
// cap behavior — floods of lows get capped per severity per source
// ---------------------------------------------------------------------------
const flood = {
  runs: [{
    tool: { driver: { rules: [] } },
    results: Array.from({ length: 30 }, (_, i) => ({
      ruleId: `low-rule-${i}`, level: 'note', message: { text: `low finding ${i}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: `f${i}.ts` }, region: { startLine: i } } }],
    })),
  }],
};
const capped = sarifToResults(flood, 'semgrep', { maxPerSeverity: 25 });
const lows = capped.filter((r) => r.severity === 'low');
const capMarker = capped.find((r) => r.id === 'SEMGREP:__capped__');
assert('cap: 25 lows kept', lows.length === 25);
assert('cap: synthetic capped marker present (info)', capMarker && capMarker.severity === 'info');
assert('cap: marker notes 5 additional', capMarker && capMarker.title.includes('5 additional'));

// ---------------------------------------------------------------------------
// summarizeExternal
// ---------------------------------------------------------------------------
const mixed = [...semRes, ...zapRes, ...gitRes];
const sum = summarizeExternal(mixed);
assert('summarize total = 5', sum.total === 5);
assert('summarize bySeverity high = 3 (sqlInj + 2 gitleaks)', sum.bySeverity.high === 3);
assert('summarize bySeverity medium = 1', sum.bySeverity.medium === 1);
assert('summarize bySeverity low = 1', sum.bySeverity.low === 1);
assert('summarize bySource semgrep total 2', sum.bySource.semgrep.total === 2);
assert('summarize bySource gitleaks total 2', sum.bySource.gitleaks.total === 2);
assert('summarize bySource zap total 1', sum.bySource.zap.total === 1);
// native results should not be counted
const withNative = [...mixed, { id: 'T2', title: 'x', status: 'fail', detail: '', ciGating: true, tier: 'config', severity: 'critical' }];
assert('summarize ignores non-external', summarizeExternal(withNative).total === 5);

// ---------------------------------------------------------------------------
// ingestExternalFiles — IO layer, missing file is skipped (not thrown)
// ---------------------------------------------------------------------------
const tmp = './__ext_test_tmp';
writeFileSync(`${tmp}_semgrep.sarif`, JSON.stringify(semgrepSarif));
writeFileSync(`${tmp}_zap.sarif`, JSON.stringify(zapSarif));
writeFileSync(`${tmp}_gitleaks.json`, JSON.stringify(gitleaksJson));
const ingested = ingestExternalFiles([
  { path: `${tmp}_semgrep.sarif`, kind: 'semgrep' },
  { path: `${tmp}_zap.sarif`, kind: 'zap' },
  { path: `${tmp}_gitleaks.json`, kind: 'gitleaks' },
  { path: `${tmp}_MISSING.json`, kind: 'gitleaks' }, // missing → skipped
]);
assert('ingest concatenates 5 findings, skips missing', ingested.length === 5);
assert('ingest: secret still absent', !JSON.stringify(ingested).includes(FAKE_SECRET));

// ---------------------------------------------------------------------------
// report integration — external must NOT change the Kloof score / coverage
// ---------------------------------------------------------------------------
// One native failing check mapped to a tower + all external findings.
const nativeFail = { id: 'T2', title: 'RLS coverage', status: 'fail', detail: 'orders', ciGating: true, tier: 'config', severity: 'critical', owasp: 'A01', soc2: 'CC6.1' };
const nativePass = { id: 'T1', title: 'search_path', status: 'pass', detail: 'clean', ciGating: true, tier: 'config', severity: 'high', owasp: 'A03', soc2: 'CC6.1' };
const nativeSet = [nativeFail, nativePass];
const mixedSet = [nativeFail, nativePass, ...mixed];

const scNative = scorecard(nativeSet);
const scMixed = scorecard(mixedSet);
assert('scorecard: score identical with/without external', scNative.score === scMixed.score);
assert('scorecard: fail count identical (external excluded)', scNative.fail.length === scMixed.fail.length);
assert('scorecard: pass count identical', scNative.pass === scMixed.pass);

const twNative = JSON.stringify(towers(nativeSet));
const twMixed = JSON.stringify(towers(mixedSet));
assert('towers: coverage identical with/without external', twNative === twMixed);

// printReport → JSON: external populated, summary counts only native fails.
const jsonPath = `${tmp}_report.json`;
const origLog = console.log; console.log = () => {}; // silence report during test
try { printReport(mixedSet, jsonPath); } finally { console.log = origLog; }
const machine = JSON.parse(readFileSync(jsonPath, 'utf8'));
assert('report JSON: external summary populated (total 5)', machine.external && machine.external.total === 5);
assert('report JSON: summary.fail counts native only (1)', machine.summary.fail === 1);
assert('report JSON: results[] retains external findings', machine.results.some((r) => r.tier === 'external'));
assert('report JSON: schema kloof.report/v1', machine.schema === 'kloof.report/v1');
assert('report JSON: secret absent from full machine report', !JSON.stringify(machine).includes(FAKE_SECRET));

// ---------------------------------------------------------------------------
// run.ts command builders
// ---------------------------------------------------------------------------
assert('semgrepCmd argv', JSON.stringify(semgrepCmd('./src', 'out.sarif')) ===
  JSON.stringify(['semgrep', '--config', 'auto', '--sarif', '--output', 'out.sarif', './src']));
assert('gitleaksCmd argv', JSON.stringify(gitleaksCmd('./src', 'out.json')) ===
  JSON.stringify(['gitleaks', 'detect', '--source', './src', '--report-format', 'json', '--report-path', 'out.json', '--no-banner']));
assert('zapBaselineCmd argv', JSON.stringify(zapBaselineCmd('https://app.example.com', 'zap.json')) ===
  JSON.stringify(['zap-baseline.py', '-t', 'https://app.example.com', '-J', 'zap.json']));
assert('EXTERNAL_TOOLS lists 3 tools', EXTERNAL_TOOLS.length === 3 && EXTERNAL_TOOLS[0].name === 'semgrep');

// cleanup
for (const f of ['_semgrep.sarif', '_zap.sarif', '_gitleaks.json', '_report.json']) {
  try { rmSync(`${tmp}${f}`); } catch {}
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
