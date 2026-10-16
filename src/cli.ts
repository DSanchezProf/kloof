#!/usr/bin/env node
import { Client } from 'pg';
import { loadConfig } from './config.js';
import { allChecks } from './checks/index.js';
import { printReport } from './report.js';
import type { CheckResult, RunContext } from './checks/types.js';
import { scanRepoDir, type ScanOpts } from './connectors/scan-repo.js';

function argVal(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}
function hasFlag(flag: string): boolean {
  return process.argv.includes(flag);
}

// ---- connect-scan: static repo scan (config tier) + optional external tools ---------
// Secrets come from ENV, never argv, so they don't land in shell history / process list.
async function connectScan(): Promise<never> {
  const jsonOut = argVal('--json');
  const dir = argVal('--dir');
  const repoFull = argVal('--repo');
  const ref = argVal('--ref');
  const opts: ScanOpts = { gitleaks: !hasFlag('--no-gitleaks'), semgrep: hasFlag('--semgrep') };

  let results: CheckResult[];
  let provenance: string;

  if (dir) {
    provenance = `scanned local dir ${dir}`;
    results = await scanRepoDir(dir, opts);
  } else if (repoFull) {
    console.error(
      'connect-scan --repo (remote ingest) is not available in the open engine.\n' +
      'Scan a local checkout: clone or extract the repo, then run with --dir <path>.',
    );
    process.exit(2);
  } else {
    console.error('connect-scan: provide --dir <path>');
    process.exit(2);
  }

  console.log(`Kloof connect-scan → ${provenance}`); // provenance note; never prints the token
  process.exit(printReport(results, jsonOut));
}

// ---- live DB + REST probe — staging only. Never the default command.
// Requires an explicit `probe --staging` and a config with authorized:true, isProduction:false.
// (Design rule: `kloof` with no subcommand must NOT open a database.)
async function liveProbe(): Promise<never> {
  if (!hasFlag('--staging')) {
    console.error(
      'kloof probe runs LIVE probes against a database + REST API — staging only.\n' +
      'Re-run with --staging to confirm the target is a non-production staging project you are authorized to test.\n' +
      'For the standard (static, no-network) Report, use: kloof connect-scan --dir <path>',
    );
    process.exit(2);
  }
  const configPath = argVal('--config') ?? 'kloof.config.json';
  const jsonOut = argVal('--json'); // optional path to write machine report

  const cfg = loadConfig(configPath); // throws unless authorized:true and isProduction:false
  console.log(`Kloof probe → ${cfg.targetLabel} (staging)`);

  const pg = new Client({ connectionString: cfg.database.connectionString });
  await pg.connect();

  const ctx: RunContext = {
    query: async (sql) => (await pg.query(sql)).rows,
    rest: cfg.rest,
  };

  const results: CheckResult[] = [];
  for (const check of allChecks) {
    try {
      results.push(await check.run(ctx));
    } catch (e) {
      results.push({ id: check.id, title: check.title, ciGating: check.ciGating, severity: check.severity, owasp: check.owasp, asvs: check.asvs, soc2: check.soc2, status: 'fail', detail: `error: ${(e as Error).message}` });
    }
  }

  await pg.end();
  process.exit(printReport(results, jsonOut));
}

const USAGE = `Kloof — security evidence battery for Supabase.

Usage:
  kloof connect-scan --dir <path>            static Report battery on a local repo/checkout
                     [--json <out>] [--no-gitleaks] [--semgrep]
                     exits non-zero on a gating-check failure (use it as a point-in-time CI gate)
  kloof probe --staging                      LIVE probes — STAGING ONLY, gated
                     [--config <file>] [--json <out>]

Default is intentionally a no-op: kloof never opens a database or network without an explicit
subcommand. The standard Report is 'connect-scan' (static, no production access).`;

async function main() {
  const sub = process.argv[2];
  if (sub === 'connect-scan') {
    await connectScan();
  } else if (sub === 'probe') {
    await liveProbe();
  } else {
    // Design rule: no subcommand must NOT default to a live database scan.
    console.error(USAGE);
    process.exit(2);
  }
}

main().catch((e) => { console.error(e); process.exit(2); });
