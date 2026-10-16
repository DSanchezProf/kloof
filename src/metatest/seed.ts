import type { Check, RunContext } from '../checks/types.js';
import { deterministicChecks } from '../checks/deterministic.js';
import { sequencingChecks } from '../checks/sequencing.js';

// ---------------------------------------------------------------------------
// "Test the tester" meta-harness.
//
// Same instinct as the grant-layer liveness guard, but aimed at the CHECKS
// themselves: a security scanner that never proves it can DETECT a vulnerability
// is just a green light. runMetaTest plants, for each covered check, the exact
// offending row(s) its SQL would return, and asserts the check maps them to
// status:'fail'. It then feeds an EMPTY result and asserts status:'pass' (no
// false positive).
//
// HOW IT WORKS / WHAT IT PROVES: deterministic checks call ctx.query(sql(file)).
// The mock ctx.query IGNORES the SQL string and returns the planted rows. We are
// therefore NOT testing the SQL text (that needs a live Postgres); we ARE testing
// the pass/fail LOGIC and the row->result mapping/wiring — the layer that turns
// "N rows" into a fail and "0 rows" into a pass, per check id. That mapping is the
// part most likely to silently break when checks are added/refactored, so it is
// exactly what this harness locks down.
// ---------------------------------------------------------------------------

interface Planted {
  id: string;
  rows: any[]; // rows shaped like what the check's SQL + fmt expect (only length drives pass/fail)
}

// Each planted case = the offending row(s) the check's zero-row SQL would return on a vulnerable DB.
const PLANTED: Planted[] = [
  { id: 'T1',   rows: [{ function: 'public.do_thing' }] },                          // definer w/o search_path
  { id: 'T2',   rows: [{ table: 'notes' }] },                                       // table w/o RLS
  { id: 'T3',   rows: [{ id: 'public-avatars' }] },                                 // public bucket
  { id: 'T24',  rows: [{ table: 'notes', policy: 'ins_all', cmd: 'INSERT' }] },     // write policy w/o WITH CHECK
  { id: 'T30',  rows: [{ table: 'documents', column: 'embedding' }] },              // pgvector w/o RLS
  { id: 'SM-2', rows: [{ table: 'orders', column: 'status' }] },                    // unconstrained state col
];

const ALL: Check[] = [...deterministicChecks, ...sequencingChecks];
const byId = (id: string): Check | undefined => ALL.find((c) => c.id === id);

function mockCtx(rows: any[]): RunContext {
  return {
    // Ignores the SQL string on purpose — see header comment. Returns planted rows verbatim.
    query: async (_sql: string) => rows,
    rest: { projectUrl: '', anonKey: '', tenantAJwt: '', tenantBJwt: '' },
  };
}

export interface MetaDetail {
  id: string;
  plantedCaught: boolean; // planted rows -> status 'fail'
  cleanPasses: boolean;   // empty rows   -> status 'pass'
}

export interface MetaResult {
  total: number;
  caught: number;
  falsePositives: number;
  details: MetaDetail[];
}

export async function runMetaTest(): Promise<MetaResult> {
  const details: MetaDetail[] = [];

  for (const planted of PLANTED) {
    const check = byId(planted.id);
    if (!check) {
      // A covered id that no longer exists is itself a wiring failure — record it as un-caught.
      details.push({ id: planted.id, plantedCaught: false, cleanPasses: false });
      continue;
    }
    const vulnRes = await check.run(mockCtx(planted.rows));
    const cleanRes = await check.run(mockCtx([]));
    details.push({
      id: planted.id,
      plantedCaught: vulnRes.status === 'fail',
      cleanPasses: cleanRes.status === 'pass',
    });
  }

  const total = details.length;
  const caught = details.filter((d) => d.plantedCaught).length;
  const falsePositives = details.filter((d) => !d.cleanPasses).length;
  return { total, caught, falsePositives, details };
}

export default runMetaTest;
