#!/usr/bin/env node
/**
 * Determinism — the load-bearing property.
 *
 * A security control that returns a different answer on the same input is not a
 * control; it's a vibe. Kloof's whole claim over "just ask an LLM" is that the
 * same repo yields the same report, every run. This test runs connect-scan
 * against the bundled example twice and asserts the reports are byte-identical
 * once the only intentionally-volatile field (generatedAt) is removed.
 *
 * Run with: node --import tsx test_determinism.mjs
 */
import { execFileSync } from "node:child_process";
import { readFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = join(here, "examples", "northwind");

function canon(x) {
  if (Array.isArray(x)) return x.map(canon);
  if (x && typeof x === "object") {
    return Object.keys(x).sort().reduce((o, k) => ((o[k] = canon(x[k])), o), {});
  }
  return x;
}

// connect-scan exits non-zero when CI-gating checks fail (by design). That is a
// valid run — the report is still written — so we must NOT treat a non-zero exit
// as a failure to execute. Read the JSON regardless of exit code.
function runScan() {
  const out = join(mkdtempSync(join(tmpdir(), "kloof-det-")), "report.json");
  try {
    execFileSync("node", ["--import", "tsx", "src/cli.ts", "connect-scan", "--dir", fixture, "--json", out], {
      cwd: here,
      stdio: "ignore",
    });
  } catch {
    /* non-zero exit = gating failures present; report is still written */
  }
  return JSON.parse(readFileSync(out, "utf8"));
}

function scanOnce() {
  const j = runScan();
  delete j.generatedAt; // the one field that is intentionally per-run
  return JSON.stringify(canon(j));
}

let passed = 0, failed = 0;
const assert = (n, c) => { c ? (passed++, console.log("  ok  -", n)) : (failed++, console.log("  FAIL-", n)); };

const runs = [scanOnce(), scanOnce(), scanOnce()];
assert("run 1 === run 2 (byte-identical sans generatedAt)", runs[0] === runs[1]);
assert("run 2 === run 3 (stable across 3 runs)", runs[1] === runs[2]);

// A report with zero results would make the above trivially true — guard against it.
const sample = runScan();
assert("report is non-trivial (>= 10 results)", Array.isArray(sample.results) && sample.results.length >= 10);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
