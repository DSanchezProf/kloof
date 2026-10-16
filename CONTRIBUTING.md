# Contributing to Kloof

Thanks for helping make Supabase apps harder to breach.

## The one rule that matters
**No client data, ever.** Findings belong to the client; only the generic *method* lives here.
Never commit a real `.env`, DSN, JWT, service_role key, `kloof.config.json`, a customer's
migrations, or a real scan report. Fixtures must be synthetic (see `examples/`).

## What makes a good check
- **Deterministic.** Same input → same output. `node --import tsx test_determinism.mjs` must stay green.
- **Honest about tier.** `config` = inferred from source; `verified` = a live probe fired; `review` = needs
  human judgment (excluded from score); `external` = a third-party tool, never counted as ours.
- **No false "pass."** Add a planted-positive and a clean-negative to the meta-test. A scanner that can't
  prove it detects a hole is a green light, not a control.

## Before a PR
- `npx tsc --noEmit` clean, and the full `test_*.mjs` suite green.
- New check → add tests + an `examples/` fixture row that exercises it.
- By opening a PR you agree to the CLA (`CLA.md`).
