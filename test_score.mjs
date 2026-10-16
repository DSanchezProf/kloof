// scorecard: an all-NA / out-of-scope run must score null ("not assessed"), never 100.
// Run: node --import tsx test_score.mjs
import { scorecard } from './src/report.ts';

let pass = 0, fail = 0;
function ok(c, m) { if (c) { pass++; console.log('  ok  - ' + m); } else { fail++; console.log('  FAIL- ' + m); } }

const na = (id) => ({ id, title: id, status: 'na', ciGating: false, tier: 'config' });
const passc = (id) => ({ id, title: id, status: 'pass', ciGating: true, tier: 'config', severity: 'high' });
const failc = (id, sev = 'high') => ({ id, title: id, status: 'fail', ciGating: true, tier: 'config', severity: sev });

// all-NA / out-of-scope (e.g. a non-Supabase repo) → score null, NOT 100
{
  const s = scorecard([na('REPO'), na('EDGE'), na('GRANTS'), na('AUTHCFG')]);
  ok(s.score === null, 'all-NA run → score null (not a hollow 100)');
}
// a normal run with pass+fail → a real number
{
  const s = scorecard([passc('T2'), passc('T19'), failc('T1'), na('RT-1')]);
  ok(typeof s.score === 'number', 'run with applicable checks → numeric score');
  ok(s.score === 67, '2 pass / 3 applicable = 67');
}
// critical fail still weighted
{
  const s = scorecard([passc('T2'), failc('T19', 'critical')]);
  ok(typeof s.score === 'number' && s.score === 40, 'critical fail: 50 raw − 10 = 40');
}
// external-only never scores (nativeOnly filter) → null
{
  const s = scorecard([{ id: 'X', title: 'x', status: 'fail', ciGating: false, tier: 'external', severity: 'high', source: 'semgrep' }]);
  ok(s.score === null, 'external-only run → score null (external never scored)');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
