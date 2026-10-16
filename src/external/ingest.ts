// External-tool tier: thin IO layer. Reads scanner output files and routes them to
// the pure normalizers in normalize.ts. Missing/unparseable files are skipped with a
// warning — never thrown — so Kloof degrades gracefully when a tool wasn't run.
//
// Intended call site (external is NOT wired into allChecks — it is runtime-ingested,
// not run()-based). A CLI flow concatenates native + ingested results:
//
//   import { printReport } from './report.js';
//   import { ingestExternalFiles } from './external/ingest.js';
//   const external = ingestExternalFiles([
//     { path: 'semgrep.sarif', kind: 'semgrep' },
//     { path: 'gitleaks.json', kind: 'gitleaks' },
//     { path: 'zap.sarif',     kind: 'zap' },
//   ]);
//   printReport([...nativeResults, ...external]);
import { readFileSync } from 'node:fs';
import type { CheckResult } from '../checks/types.js';
import { sarifToResults, gitleaksToResults, type ExternalOpts } from './normalize.js';

export interface ExternalSpec {
  path: string;
  kind: 'semgrep' | 'zap' | 'gitleaks';
}

export function ingestExternalFiles(specs: ExternalSpec[], opts?: ExternalOpts): CheckResult[] {
  const out: CheckResult[] = [];
  for (const spec of specs) {
    let parsed: any;
    try {
      parsed = JSON.parse(readFileSync(spec.path, 'utf8'));
    } catch (err) {
      console.warn(`  [external] skipping ${spec.kind} file "${spec.path}": ${(err as Error).message}`);
      continue;
    }
    try {
      if (spec.kind === 'gitleaks') {
        out.push(...gitleaksToResults(parsed, opts));
      } else {
        // semgrep + zap both emit SARIF; source label = kind.
        out.push(...sarifToResults(parsed, spec.kind, opts));
      }
    } catch (err) {
      console.warn(`  [external] failed to normalize ${spec.kind} file "${spec.path}": ${(err as Error).message}`);
    }
  }
  return out;
}
