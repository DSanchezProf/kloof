# Kloof (engine) by Danny Sanchez
_Engine v0.1.0 · October 2026_

An evidence battery for **Supabase** stacks: Postgres, RLS, Storage, and Edge Functions.

It tests the things that actually break these apps. The one that matters most: does RLS hold at the PostgREST API, not just in the UI? Kloof separates what it **proves live** from what it **infers from source**, and it never dresses one up as the other.

> **Boundary.** This is generic tooling. No client's confidential findings live here, only the method. Kloof produces evidence. It is not a penetration test, and not a SOC 2, HIPAA, or ISO certification. See `DISCLAIMER.md`.

## Confidence tiers
- **verified** — a probe fired against your live staging API and confirmed the finding. Proof, not inference. (S1/S3/S9/S10/S21/S22, SM-6, QT-2)
- **config** — read from source: AST-parsed migrations plus `config.toml`. A strong signal to confirm. (the T, EF, GR, PL, ST, CFG families)
- **review** — a guided human-judgment item. Surfaced honestly, excluded from the score. (parts of the SM / QT / AI tiers)
- **external** — ingested from a commodity scanner (gitleaks / Semgrep). Reported, never counted in the Kloof score.

## Quickstart (try it on the bundled example)
```bash
npm install
# scan the fictional example app (no credentials needed, static tier):
node --import tsx src/cli.ts connect-scan --dir examples/northwind --json report.json
```
`examples/northwind` is a deliberately flawed, **fictional** Supabase app (no real data). It produces a mixed report: passes, gating fails (public bucket, exposed `auth.users`, unpinned `search_path`, anon-executable definer, ungated edge functions), and review items. You see every tier without pointing it at anything real.

## What's in the battery
- **Live / introspection battery** (`src/checks/`): Postgres and RLS (T1 to T31), REST probes (S1/S3/S9/S10/S11/S12/S21/S22), lifecycle and concurrency (SM-1 to SM-6), quota (QT-1 to QT-3), and the AI / agentic tier (AI-1 to AI-11, mapped to the OWASP LLM Top 10).
- **Repo / config tier** (`src/connectors/`): AST SQL facts (`sql-ast.ts`, `pgsql-ast-parser`), RLS / DEFINER / dynamic-SQL injection / bucket config (`repo-config.ts`: T2, T19, T25, T1, T32, T3, T24, T23 — T32 flags `EXECUTE` dynamic SQL built by `||` concatenation or `format()` with `%s` instead of `%I`/`%L`), edge-function authorization (`edge-authz.ts`: EF-5 to EF-9, AUTH-2, EF-CORS, SEC-LOG, EF-SIG, and AI-INJ-1, an automated precondition check for indirect prompt injection: a model fed untrusted content inside a function that also holds mutating authority — EF-SIG flags a webhook receiver whose signature is compared with `===`/`==` or read-then-ignored instead of a constant-time / library verify), grants / realtime / cron / billing plus DB-layer SSRF (`grants-realtime.ts`: GR-1/1b/2, RT-1, CR-1, BILL-1, SSRF-1), storage and policy IDOR (`policy-storage.ts`: ST-1, ST-2, PL-1, PL-2 — ST-2 flags buckets that accept `image/svg+xml` or set no `file_size_limit`), and auth hardening from `config.toml` (`config-audit.ts`: CFG-1 to CFG-5, covering session and JWT lifetime, refresh-token rotation, password floor, anonymous sign-ins, OTP lifetime).

`connect-scan` returns a CI-gating exit code, so you can wire it into CI as a point-in-time gate (fail the build on a gating-check failure). Continuous monitoring — baseline diffing and alert-only-on-new-findings over time — is not part of the open engine.

## Determinism (the load-bearing property)
Same input, same report, every run. That is the whole claim over "just ask an LLM."
```bash
node --import tsx test_determinism.mjs   # runs the scan 3x, asserts byte-identical (minus the timestamp)
```
Any nondeterminism is a P0 bug.

## Run (full)
```bash
# Static Report battery over a local checkout (no network):
node --import tsx src/cli.ts connect-scan --dir /path/to/repo --json report.json
#   flags: --no-gitleaks  --semgrep
#   (remote ingest is not part of the open engine; clone/extract the repo first)
# Live probes, STAGING ONLY, gated:
node --import tsx src/cli.ts probe --staging
# In CI (point-in-time gate — connect-scan exits non-zero on a gating-check failure):
node --import tsx src/cli.ts connect-scan --dir . --json report.json
```

## Test
```bash
for f in test_*.mjs; do node --import tsx "$f"; done   # 320 passing
npx tsc --noEmit                                        # clean
```

## Safety, the one rule
**Staging only. Never production.** `src/safety.ts` and `src/config.ts` refuse to run without an authorized target and force read-only against anything flagged production. REST probes are read-only by default; any write probe is opt-in per the Rules of Engagement (`allowWriteProbes`). Kloof never holds a `service_role` key or a standing token. It runs entirely locally — no telemetry, no phone-home. Secret values are redacted in output, and that redaction is enforced by tests.

## Layout
- `src/cli.ts` — subcommands: `connect-scan`, `probe --staging`.
- `src/checks/` — the live / introspection battery (`index.ts` exports `allChecks`).
- `src/connectors/` — repo / config tier (AST SQL facts, edge-authz, grants/realtime, policy/storage, config-audit).
- `src/external/` — gitleaks / Semgrep ingest and normalize (external tier).
- `src/report.ts` — scored `kloof.report/v1` JSON, human table, CI-gating exit code.
- `sql/` — runnable Postgres introspection queries (one per deterministic T-check).
- `examples/` — fictional fixtures (no real data).
- `test_*.mjs` — the test suite (run with `--import tsx`).

## Links
- Hosted, reviewed reports: **kloof.dev**
- The 5-minute RLS proof (sister repo): **github.com/DSanchezProf/two-tenant-test**
- Method write-ups: **@DSanchezProf**

## License
**AGPL-3.0-or-later.** Full text in `LICENSE`; plain-English summary in `COPYING.md`. Read every check. If you run it as a network service, release your changes. A commercial / dual license is available. Provided with no warranty, see `DISCLAIMER.md`.

## Trademark
**Kloof** (name and logo) is a trademark of RADS Enterprises, LLC. The license covers the software, not the name — modified forks must rename. See `TRADEMARK.md`.

## Contributing
See `CONTRIBUTING.md`. One rule above all: **no client data, synthetic fixtures only.**

## Changelog
- **v0.1.0** (October 2026) — first public cut. The scan/evidence engine, open-sourced under AGPL-3.0-or-later: all checks (T / S / SM / QT / EF / GR / PL / ST / CFG / AI families), scoring, the `kloof.report/v1` schema, and the CLI (`connect-scan`, `probe --staging`). Adds **AI-INJ-1**, an automated precondition check for indirect prompt injection (a model fed untrusted content inside a function that also holds mutating authority). `connect-scan` returns a CI-gating exit code for point-in-time gating. The engine scans a local checkout (`--dir`); remote ingest and continuous monitoring are not included. Determinism green.
