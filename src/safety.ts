// ---------------------------------------------------------------------------
// PRODUCTION PROBE SAFETY (read-only production probe mode).
//
// Production probing is READ-ONLY-ONLY and must use a disposable, least-privilege
// account. A prod target (or an explicit hardReadOnly flag) can NEVER emit a write
// probe, even if allowWriteProbes was set upstream by mistake.
//
//   applyProbeSafety(rest)  -> returns a sanitized COPY with allowWriteProbes forced
//                              false whenever target==='prod' or hardReadOnly===true.
//   assertWriteAllowed(rest) -> runtime guard every write probe MUST call before it
//                              mutates anything; throws on prod or when the RoE write
//                              opt-in (allowWriteProbes) is absent. Write probes catch
//                              the throw and degrade to a 'na' result with the reason,
//                              so a prod target can never turn into a real write.
// ---------------------------------------------------------------------------
import type { RestConfig } from './checks/types.js';

// ---------------------------------------------------------------------------
// STAGING-ONLY PROBES.
//
// Certain probes are intrusive beyond a read: they cause an observable side effect in the
// outside world or write spatial/state data. These are STAGING-ONLY and must NEVER run
// against a production target, even read-only-prod runs:
//
//   - EF-1 send-proof     : proves an unauthorized email/notification actually SENDS
//                           (a real message leaves the system) — staging only.
//   - S3  / S22 write/spatial probes : exercise a write/geometry path to prove a mutation
//                           or spatial-injection is reachable — staging only.
//
// These are documented here (and gated by assertStagingOnly below) so the staging-only
// contract is explicit and greppable, in addition to the read-only-on-prod gates that
// applyProbeSafety / assertWriteAllowed already enforce.
export const STAGING_ONLY_PROBES = ['EF-1', 'S3', 'S22'] as const;

// Guard for any send-proof / spatial-or-state write probe. Throws when the target is prod
// so a staging-only probe can never fire against production. Probes catch the throw and
// degrade to a 'na' result with the reason. Does NOT weaken any existing gate.
export function assertStagingOnly(target: RestConfig['target']): void {
  if (target === 'prod') {
    throw new Error('probe refused: send-proof / spatial-or-state write probes (EF-1, S3, S22) are STAGING-ONLY and must not run against target=prod');
  }
}

// Returns a sanitized copy of `rest`. Never mutates the input.
export function applyProbeSafety(rest: RestConfig): RestConfig {
  const forceReadOnly = rest.target === 'prod' || rest.hardReadOnly === true;
  return {
    ...rest,
    allowWriteProbes: forceReadOnly ? false : rest.allowWriteProbes,
  };
}

// Throws unless a write probe is permitted. Call this at the top of any probe that
// performs a non-GET request. The message is safe to surface in a 'na' detail.
export function assertWriteAllowed(rest: RestConfig): void {
  if (rest.target === 'prod') {
    throw new Error('write probe refused: target=prod is read-only-only — use a disposable, least-privilege staging target');
  }
  if (rest.hardReadOnly === true) {
    throw new Error('write probe refused: hardReadOnly is set — read-only mode forbids any mutation');
  }
  if (!rest.allowWriteProbes) {
    throw new Error('write probe refused: rest.allowWriteProbes is not enabled (RoE write opt-in required)');
  }
}
