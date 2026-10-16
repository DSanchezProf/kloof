// External-tool tier: SAFE invocation wrappers.
//
// These functions only CONSTRUCT the argv arrays for the commodity scanners — they do
// NOT spawn anything here. Actual execution is optional and left to a guarded CLI flow.
// The tools are optional: they run only when installed, and Kloof degrades gracefully
// when absent (ingest.ts skips missing output files with a warning, never throwing).
//
// Division of labor / honesty note:
//   - Semgrep  = SAST (static analysis of source)
//   - gitleaks = secret-scanning
//   - ZAP      = DAST, and ONLY for the FRONTEND surface. The Kloof verified tier
//     remains the source of truth for API / authz / multi-tenant isolation; ZAP's
//     black-box crawl does not prove those and must not be treated as if it did.

export function semgrepCmd(srcDir: string, outPath: string): string[] {
  return ['semgrep', '--config', 'auto', '--sarif', '--output', outPath, srcDir];
}

export function gitleaksCmd(srcDir: string, outPath: string): string[] {
  return ['gitleaks', 'detect', '--source', srcDir, '--report-format', 'json', '--report-path', outPath, '--no-banner'];
}

// ZAP DAST is for the FRONTEND surface only; the Kloof verified tier remains the
// source of truth for API/authz.
export function zapBaselineCmd(targetUrl: string, outPath: string): string[] {
  return ['zap-baseline.py', '-t', targetUrl, '-J', outPath];
}

export const EXTERNAL_TOOLS = [
  { name: 'semgrep', category: 'SAST' },
  { name: 'gitleaks', category: 'secret-scan' },
  { name: 'zap', category: 'DAST (frontend)' },
] as const;
