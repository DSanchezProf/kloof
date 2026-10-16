// Kloof — repo scan orchestration.
//
// Ties the pieces together: analyzeRepo (native config-tier static analysis) plus,
// when the commodity binaries are present, gitleaks (secret scan) and optionally
// semgrep (SAST), ingested via the external tier. Missing/failing tools warn to stderr
// and are skipped — a scan NEVER throws because a tool is absent.
//
// One entrypoint:
//   - scanRepoDir : an already-cloned / extracted directory (the open-engine path).
//
// The open engine scans a local checkout you already have on disk. Remote ingest
// (cloning a repo on your behalf) is not part of this package. In CI, run against the
// checked-out tree with `--dir .` under the runner's own repo-scoped token — Kloof
// never holds a standing token.
//
// SECURITY: external-tool argv is passed to execFile (never a shell) so repo paths
// can't be shell-injected.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CheckResult } from '../checks/types.js';
import { ingestExternalFiles } from '../external/ingest.js';
import { analyzeRepo } from './repo-config.js';
import { analyzeEdgeAuthz } from './edge-authz.js';
import { analyzeGrantsRealtime } from './grants-realtime.js';
import { analyzePolicyStorage } from './policy-storage.js';
import { analyzeConfigAudit } from './config-audit.js';

const execFileAsync = promisify(execFile);

export interface ScanOpts {
  gitleaks?: boolean; // default true when the binary is present
  semgrep?: boolean;  // default false; only runs when explicitly requested AND present
}

// Is a binary present? Probe it cheaply via execFile (no shell — the name/args are fixed
// literals). ENOENT means the binary isn't on PATH → absent. ANY other outcome (including
// a non-zero exit or unknown-flag error) means it exists → present.
async function hasBinary(name: string, probe: string[]): Promise<boolean> {
  try {
    await execFileAsync(name, probe);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code !== 'ENOENT';
  }
}

async function runGitleaks(dir: string): Promise<CheckResult[]> {
  if (!(await hasBinary('gitleaks', ['version']))) {
    console.warn('  [scan-repo] gitleaks not found on PATH — skipping secret scan');
    return [];
  }
  const report = join(await mkdtemp(join(tmpdir(), 'kloof-gitleaks-')), 'gitleaks.json');
  try {
    // `detect --no-git` scans the working tree; --redact keeps secret values out of the
    // report (we also redact again in the normalizer). gitleaks exits non-zero when it
    // finds leaks, so a non-zero exit is NOT an error here — the report is what matters.
    await execFileAsync('gitleaks', [
      'detect', '--no-git', '--source', dir,
      '--report-format', 'json', '--report-path', report, '--redact',
    ]).catch(() => { /* leaks found → non-zero exit; report still written */ });
    return ingestExternalFiles([{ path: report, kind: 'gitleaks' }]);
  } catch (e) {
    console.warn(`  [scan-repo] gitleaks failed, continuing: ${(e as Error).message}`);
    return [];
  } finally {
    await rm(join(report, '..'), { recursive: true, force: true }).catch(() => {});
  }
}

async function runSemgrep(dir: string): Promise<CheckResult[]> {
  if (!(await hasBinary('semgrep', ['--version']))) {
    console.warn('  [scan-repo] semgrep not found on PATH — skipping SAST');
    return [];
  }
  const report = join(await mkdtemp(join(tmpdir(), 'kloof-semgrep-')), 'semgrep.sarif');
  try {
    await execFileAsync('semgrep', ['--config', 'auto', '--sarif', '--output', report, dir], {
      maxBuffer: 64 * 1024 * 1024,
    });
    return ingestExternalFiles([{ path: report, kind: 'semgrep' }]);
  } catch (e) {
    // semgrep may exit non-zero on findings; if the report exists, still ingest it.
    try {
      await access(report);
      return ingestExternalFiles([{ path: report, kind: 'semgrep' }]);
    } catch {
      console.warn(`  [scan-repo] semgrep failed, continuing: ${(e as Error).message}`);
      return [];
    }
  } finally {
    await rm(join(report, '..'), { recursive: true, force: true }).catch(() => {});
  }
}

export async function scanRepoDir(dir: string, opts?: ScanOpts): Promise<CheckResult[]> {
  const results: CheckResult[] = [];
  results.push(...(await analyzeRepo(dir)));
  // Edge-function authz + grant/realtime/cron/billing coverage (config/review tiers).
  results.push(...(await analyzeEdgeAuthz(dir)));
  results.push(...(await analyzeGrantsRealtime(dir)));
  results.push(...(await analyzePolicyStorage(dir)));
  // Supabase auth-hardening from config.toml (session/OTP lifetime, password floor,
  // refresh-token rotation, anonymous sign-ins). 'na' when auth is dashboard-managed.
  results.push(...(await analyzeConfigAudit(dir)));

  if (opts?.gitleaks !== false) {
    results.push(...(await runGitleaks(dir)));
  }
  if (opts?.semgrep) {
    results.push(...(await runSemgrep(dir)));
  }
  return results;
}
