# Security policy

Kloof is a security tool; we hold ourselves to the standard we test for.

## Reporting a vulnerability
Email **security@kloof.dev** (or hello@kloof.dev). Please don't open a public issue for
a vulnerability. We'll acknowledge within 3 business days.

## Scope
- The engine's own code (a check that can be made to leak data, run arbitrary code, or
  log a secret it read).
- **Out of scope:** findings about *your* Supabase app — that's what the tool is *for*; run it.

## Non-negotiable invariant
Kloof reads secrets' *locations*, never their *values*, and never transmits them. If you can
make it echo, store, or send a secret value, that's a real bug — report it.
