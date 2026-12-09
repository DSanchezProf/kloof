// Kloof — static edge-function authorization analyzer.
//
// The "connect a repo → get a report" path for Supabase Edge Functions, WITHOUT a live
// deployment. Given a cloned Supabase project directory, this reads each function under
// supabase/functions/** (skipping _shared) plus the [functions.<name>] blocks in
// supabase/config.toml (the verify_jwt gateway flag; default true when unset), and emits
// config-tier CheckResults about in-function authorization.
//
// HONESTY: this is regex-based static analysis, NOT a TypeScript parser or a taint engine.
// It can miss dynamic dispatch, unusual quoting, or auth performed in an imported helper it
// cannot resolve; and EF-7 (caller-controlled link/redirect) is an intentionally-broad
// heuristic surfaced for human review, not a proof. Every result is tier 'config' (or
// 'review' for the heuristic ones) and its detail says the finding is static/heuristic.
// Secret VALUES are never read or printed — only file:line locations and object names.
//
// A repo with no supabase/functions directory returns a single 'na' (degrades gracefully).
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { CheckResult } from '../checks/types.js';

// ---- function-corpus model ----------------------------------------------------------

interface FnFile { rel: string; text: string; }
interface FnInfo {
  name: string;
  files: FnFile[];   // all .ts/.tsx directly in the function dir (index.ts first)
  src: string;       // concatenated source for keyword heuristics
  verifyJwt: boolean; // from config.toml; default true when the fn has no explicit setting
}

// Locate the first file:line in a function whose source matches `re`. Returns '' if none.
function locate(fn: FnInfo, re: RegExp): string {
  for (const f of fn.files) {
    const lines = f.text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      // Fresh regex per line (avoid lastIndex state on global regexes).
      if (new RegExp(re.source, re.flags.replace('g', '')).test(lines[i])) {
        return `${f.rel}:${i + 1}`;
      }
    }
  }
  return '';
}

// Parse `verify_jwt` per function from config.toml. Handles the block layout Supabase
// emits: `[functions.<name>]` followed (on later lines) by `verify_jwt = true|false`.
function parseVerifyJwt(toml: string): Map<string, boolean> {
  const out = new Map<string, boolean>();
  const lines = toml.split(/\r?\n/);
  let current: string | null = null;
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, ''); // strip TOML comments
    const hdr = line.match(/^\s*\[functions\.([A-Za-z0-9_-]+)\]\s*$/);
    if (hdr) { current = hdr[1]; if (!out.has(current)) out.set(current, true); continue; }
    if (/^\s*\[/.test(line)) { current = null; continue; } // left the [functions.x] table
    if (current) {
      const vj = line.match(/^\s*verify_jwt\s*=\s*(true|false)\b/i);
      if (vj) out.set(current, vj[1].toLowerCase() === 'true');
    }
  }
  return out;
}

async function loadFunctions(dir: string): Promise<{ fns: FnInfo[]; templates: FnFile[] } | null> {
  const fnRoot = join(dir, 'supabase', 'functions');
  let entries;
  try { entries = await readdir(fnRoot, { withFileTypes: true }); } catch { return null; }

  // config.toml → verify_jwt map (best-effort; missing file ⇒ all default true).
  let verifyMap = new Map<string, boolean>();
  try { verifyMap = parseVerifyJwt(await readFile(join(dir, 'supabase', 'config.toml'), 'utf8')); } catch { /* none */ }

  const fns: FnInfo[] = [];
  const templates: FnFile[] = []; // every .tsx/.ts under functions (incl. _shared) for EF-7 href scan

  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const dirName = e.name;
    const fnDir = join(fnRoot, dirName);
    let inner;
    try { inner = await readdir(fnDir, { withFileTypes: true }); } catch { continue; }

    // Collect template files from _shared (and anywhere) for the EF-7 corpus.
    const collectTemplates = async (base: string, depth: number): Promise<void> => {
      if (depth > 3) return;
      let items;
      try { items = await readdir(base, { withFileTypes: true }); } catch { return; }
      for (const it of items) {
        const full = join(base, it.name);
        if (it.isDirectory()) { await collectTemplates(full, depth + 1); }
        else if (it.isFile() && /\.(tsx|ts)$/.test(it.name)) {
          try { templates.push({ rel: relFromRepo(dir, full), text: await readFile(full, 'utf8') }); } catch { /* skip */ }
        }
      }
    };

    if (dirName === '_shared') { await collectTemplates(fnDir, 0); continue; } // shared code isn't a function

    const files: FnFile[] = [];
    for (const it of inner) {
      if (it.isFile() && /\.(ts|tsx)$/.test(it.name)) {
        const full = join(fnDir, it.name);
        let text = '';
        try { text = await readFile(full, 'utf8'); } catch { continue; }
        const rel = relFromRepo(dir, full);
        files.push({ rel, text });
        templates.push({ rel, text }); // function-local .tsx can hold inline href templates too
      }
    }
    if (files.length === 0) continue;
    // index.ts first (primary entrypoint) for stable locations.
    files.sort((a, b) => (a.rel.endsWith('index.ts') ? -1 : 0) - (b.rel.endsWith('index.ts') ? -1 : 0));
    fns.push({
      name: dirName,
      files,
      src: files.map((f) => f.text).join('\n'),
      verifyJwt: verifyMap.has(dirName) ? verifyMap.get(dirName)! : true,
    });
  }
  return { fns, templates };
}

function relFromRepo(repoDir: string, full: string): string {
  const norm = full.startsWith(repoDir) ? full.slice(repoDir.length).replace(/^[/\\]/, '') : full;
  return norm.replace(/\\/g, '/');
}

// ---- shared source predicates -------------------------------------------------------

const URL_FIELD = /url|redirect|cta|link|host|callback/i;

// Does the function perform a side effect? (email send/enqueue, delete, admin.createUser,
// storage write, or a service-role DB mutation.)
function sideEffects(src: string): string[] {
  const kinds: string[] = [];
  if (/\bresend\b|sendemail|\.emails\.send|new\s+resend|enqueue|transactional/i.test(src)) kinds.push('email/enqueue');
  if (/\.delete\s*\(|\bdelete\s+from\b/i.test(src)) kinds.push('delete');
  if (/(?:auth\.)?admin\.createuser|createuser\s*\(|\.mint\w*\s*\(/i.test(src)) kinds.push('admin.createUser/mint');
  if (/storage[\s\S]{0,80}?\.(upload|remove|move|copy)\s*\(/i.test(src)) kinds.push('storage-write');
  if (/service_role|SERVICE_ROLE_KEY/i.test(src) && /\.(insert|update|upsert)\s*\(/i.test(src)) kinds.push('service-role DB mutation');
  return kinds;
}

// ---- the shared "in-function authorization present" notion (A2) ----------------------
//
// A function HAS a real gate if ANY of these appear in its source:
//   (a) getUser( / auth.getUser(          — a verified user roundtrip to the auth server
//   (b) a service-role KEY compare         — references SERVICE_ROLE / SUPABASE_SERVICE_ROLE_KEY
//                                            AND a comparison (constEq / timingSafeEqual / === / !==)
//                                            against the bearer/token
//   (c) a signature verification           — constructEvent(Async) (Stripe), X-Hub-Signature,
//                                            verifyWebhook, or an HMAC (createHmac) + compare
//   (d) auth.getClaims(                     — verifying in current supabase-js (JWKS/asymmetric,
//                                            or a verifying network call), NOT a local decode
//
// This is the loophole-free replacement for the old hasInFunctionAuthz: a bare, unverified
// role-claim check (`claims.role === ...` off a locally-decoded JWT) is deliberately NOT a
// gate — that is the very thing EF-6 / AUTH-2 are meant to catch.

// (b): a constant-/direct-time comparison of the bearer token against the service-role key.
function hasServiceRoleCompare(src: string): boolean {
  const svc = /service_role_key|service_role/i; // matches SERVICE_ROLE, SUPABASE_SERVICE_ROLE_KEY, etc.
  if (!svc.test(src)) return false;
  // constEq(...service_role...) / timingSafeEqual(...service_role...)
  if (/(?:consteq|timingsafeequal)\s*\([^)]*service_role[^)]*\)/i.test(src)) return true;
  // constEq(token, ...) / timingSafeEqual(token, ...) — bearer-derived first arg, svc present in fn
  if (/(?:consteq|timingsafeequal)\s*\(\s*[A-Za-z0-9_.]*token\b/i.test(src)) return true;
  // token === SERVICE_ROLE / SERVICE_ROLE !== token style direct compares
  if (/(===|!==)\s*[A-Za-z0-9_.]*service_role/i.test(src)) return true;
  if (/service_role[A-Za-z0-9_.]*\s*(===|!==)/i.test(src)) return true;
  return false;
}

// (c): a webhook signature / HMAC verification.
function hasSignatureVerify(src: string): boolean {
  if (/constructevent(async)?\s*\(|x-hub-signature|verifywebhook/i.test(src)) return true;
  if (/createhmac/i.test(src) && /(===|!==|timingsafeequal|equals\s*\()/i.test(src)) return true;
  return false;
}

// A locally-computed, UNVERIFIED decode of a JWT (used by EF-6 detail and AUTH-2):
//   jwt_decode / jwtDecode / parseJwtClaims, or atob() applied to a `.split('.')` of the token.
function hasLocalJwtDecode(src: string): boolean {
  if (/jwt_?decode\s*\(/i.test(src)) return true;
  if (/parsejwtclaims/i.test(src)) return true;
  if (/atob\s*\(/i.test(src) && /\.split\(\s*['"]\.['"]\s*\)/.test(src)) return true;
  return false;
}

// The shared gate predicate. `kind` lists which of (a)-(d) matched.
function hasAuthGate(src: string): { gate: boolean; kind: string } {
  const kinds: string[] = [];
  if (/(?:auth\.)?getuser\s*\(/i.test(src)) kinds.push('getUser');            // (a)
  if (hasServiceRoleCompare(src)) kinds.push('service-role-compare');          // (b)
  if (hasSignatureVerify(src)) kinds.push('signature');                        // (c)
  if (/(?:auth\.)?getclaims\s*\(/i.test(src)) kinds.push('getClaims');         // (d)
  return { gate: kinds.length > 0, kind: kinds.join('+') };
}

// STRONG gate: sufficient to AUTHORIZE a side-effect / privileged action. Excludes getClaims:
// supabase-js getClaims() can be a local, network-less JWT read depending on version/config,
// so it proves at most that a token is *present*, not that it was verified server-side. A
// side-effect function must be gated by a network-verified getUser(), a constant-time
// service-role compare, or a signature verification — never by getClaims alone.
function hasStrongGate(src: string): boolean {
  if (/(?:auth\.)?getuser\s*\(/i.test(src)) return true;   // network-verified user
  if (hasServiceRoleCompare(src)) return true;             // constant-time service-role secret
  if (hasSignatureVerify(src)) return true;                // webhook signature
  return false;
}

// A shared-secret gate that is NOT one of the four hasAuthGate kinds but is still a genuine
// (if weak / non-RBAC) authentication gate: a custom shared-secret header compared with
// ===/!==, or a constant-time compare of the bearer/API token against a secret
// (timingSafeEqual / constEq — e.g. a PREVIEW_API_KEY check). EF-8 accepts this as a
// secondary pass so a shared-secret-gated verify_jwt=false function is not mislabeled
// "no gate at all". (EF-5 deliberately does NOT use this — it requires a real (a)-(d) gate.)
function hasSharedSecretGate(src: string): boolean {
  if (/headers\.get\(\s*['"][^'"]*(token|secret|api-?key|signature)['"]\s*\)/i.test(src) && /(===|!==)/.test(src)) return true;
  if (/timingsafeequal|consteq/i.test(src)) return true; // constant-time token-vs-secret compare
  return false;
}

// ---- checks -------------------------------------------------------------------------

const META = {
  EF5: { id: 'EF-5', title: 'Side-effect functions require in-function authorization', severity: 'high' as const, owasp: 'A01', ciGating: true },
  EF6: { id: 'EF-6', title: 'No authorization by string-prefix only', severity: 'high' as const, owasp: 'A01', ciGating: true },
  EF7: { id: 'EF-7', title: 'No caller-controlled link/redirect/webhook host', severity: 'medium' as const, owasp: 'A01/A03', ciGating: false },
  EF8: { id: 'EF-8', title: 'verify_jwt=false requires a webhook signature', severity: 'high' as const, owasp: 'A01', ciGating: true },
  EF9: { id: 'EF-9', title: 'No user-supplied createUser/password', severity: 'high' as const, owasp: 'A07', ciGating: true },
  AUTH2: { id: 'AUTH-2', title: 'No local unverified JWT decode as authorization', severity: 'high' as const, owasp: 'A01', ciGating: true },
  AIINJ1: { id: 'AI-INJ-1', title: 'LLM in the data path with mutating authority (indirect prompt-injection exposure)', severity: 'high' as const, owasp: 'A04', ciGating: false },
  EFSIG: { id: 'EF-SIG', title: 'Webhook signatures verified with a constant-time / library check', severity: 'high' as const, owasp: 'A08', ciGating: true },
};

// A function is a webhook receiver if it reads a provider signature header or uses an HMAC.
const SIG_HEADER = /headers\.get\(\s*['"][^'"]*(signature|x-hub-signature|svix-signature|svix-id|webhook-signature|x-webhook-signature|x-signature|stripe-signature)[^'"]*['"]\s*\)/i;
// Constant-time / library verification primitives — the SAFE ways to check a signature.
function hasSafeSigVerify(src: string): boolean {
  if (/constructevent(async)?\s*\(/i.test(src)) return true;               // Stripe
  if (/verifywebhook\b|new\s+Webhook\s*\(|\.verify\s*\(/i.test(src)) return true; // svix / provider SDK
  if (/\btimingsafeequal\b|\bconsteq\b/i.test(src)) return true;           // constant-time compare
  if (/subtle\.verify\s*\(/i.test(src)) return true;                       // WebCrypto verify
  return false;
}
// A naive, timing-UNSAFE equality compare of the signature value.
function hasNaiveSigCompare(src: string): boolean {
  // sig === expected  /  expected !== sig  /  sig.localeCompare / sig == expected
  if (/[A-Za-z0-9_.]*(sig|signature|hmac|digest)[A-Za-z0-9_.]*\s*(===|!==|==|!=)/i.test(src)) return true;
  if (/(===|!==|==|!=)\s*[A-Za-z0-9_.]*(sig|signature|hmac|digest)/i.test(src)) return true;
  if (/\.localeCompare\s*\(/i.test(src) && SIG_HEADER.test(src)) return true;
  return false;
}

// ---- AI-INJ-1 detectors: model + untrusted content + mutating authority in one function.
// The precondition for indirect prompt injection with real impact: a function feeds content
// (stored rows or request input) to an LLM AND can itself mutate/escalate. Co-location is the
// deterministic signal; exploitability (is the content attacker-controllable?) is the review step.
function hasLlmCall(src: string): boolean {
  return /\bopenai\b|@anthropic-ai|\banthropic\b|generativelanguage|api\.openai\.com|api\.anthropic\.com|chat\.completions|messages\.create|\.responses\.create|\.generatecontent\b|new\s+OpenAI\b|\bgroq\b|\bmistral\b|bedrock|InvokeModel/i.test(src);
}
function readsContent(src: string): boolean {
  // stored content (a DB read) or request-supplied input the model could consume
  return /\.select\s*\(|\.from\s*\(/i.test(src)
    || /req\.json\s*\(|await\s+req\.text\s*\(|\bbody\b|searchParams\.get/i.test(src);
}
function mutatingAuthority(src: string): string {
  if (/service_role|SERVICE_ROLE_KEY/i.test(src)) return 'service_role';
  if (/\.(insert|update|upsert|delete|rpc)\s*\(/i.test(src)) return 'db-mutation';
  if (/(?:auth\.)?admin\.(createuser|deleteuser|updateuserbyid|generatelink)/i.test(src)) return 'auth-admin';
  if (/storage[\s\S]{0,80}?\.(upload|remove|move|copy)\s*\(/i.test(src)) return 'storage-write';
  return '';
}

function checkEf5(fns: FnInfo[]): CheckResult {
  const m = META.EF5;
  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of fns) {
    const kinds = sideEffects(fn.src);
    if (kinds.length === 0) continue;
    if (hasStrongGate(fn.src)) continue; // needs a STRONG gate (getUser/service-role/signature) — getClaims alone is NOT enough
    if (!firstLoc) firstLoc = locate(fn, /resend|enqueue|transactional|\.delete\s*\(|createuser|\.insert\s*\(/i) || `supabase/functions/${fn.name}/index.ts`;
    const weak = /(?:auth\.)?getclaims\s*\(/i.test(fn.src) ? '; only getClaims() (may be a local decode) — not a server-verified gate' : '';
    offending.push(`${fn.name} [${kinds.join(',')}; gateway verify_jwt=${fn.verifyJwt} only${weak}]`);
  }
  return finalize(m, 'config', fns.length, offending, firstLoc,
    'a side-effect function must be authorized by a server-verified gate (getUser/service-role compare/signature) — getClaims alone is insufficient');
}

function checkEf6(fns: FnInfo[]): CheckResult {
  const m = META.EF6;
  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of fns) {
    if (!/\.startsWith\(\s*['"]bearer/i.test(fn.src)) continue;
    // A Bearer-prefix check is fine when a real gate follows it: (a) getUser, (b) a
    // service-role compare, or (d) getClaims (all verifying). Only the prefix-then-nothing
    // (or prefix-then-local-decode) case is the finding.
    // A Bearer-prefix check is cleared only by a STRONG gate — a network-verified getUser or a
    // service-role compare. getClaims does NOT clear it (it can be a local decode).
    if (hasStrongGate(fn.src)) continue;
    if (!firstLoc) firstLoc = locate(fn, /\.startsWith\(\s*['"]bearer/i);
    const local = hasLocalJwtDecode(fn.src) ? '; token then locally base64-decoded (unverified)' : '';
    const weak = !hasLocalJwtDecode(fn.src) && /(?:auth\.)?getclaims\s*\(/i.test(fn.src) ? '; only getClaims() (verify-dependent)' : '';
    offending.push(`${fn.name} [.startsWith("Bearer") with no server-verified getUser/service-role compare${local}${weak}]`);
  }
  return finalize(m, 'config', fns.length, offending, firstLoc,
    'authorization by Bearer-prefix string check without a real token verification');
}

function checkEf7(fns: FnInfo[], templates: FnFile[]): CheckResult {
  const m = META.EF7;
  // href={<ident>} / href={`...${ident}...`} where the identifier name is url-ish.
  const hrefIdents = new Set<string>();
  const hrefLoc = new Map<string, string>();
  for (const t of templates) {
    const lines = t.text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      for (const mm of lines[i].matchAll(/href=\{`?([^}`]*)`?\}/g)) {
        for (const idm of mm[1].matchAll(/([A-Za-z_][A-Za-z0-9_.]*)/g)) {
          const id = idm[1].split('.').pop()!;
          if (URL_FIELD.test(id)) { hrefIdents.add(id); if (!hrefLoc.has(id)) hrefLoc.set(id, `${t.rel}:${i + 1}`); }
        }
      }
    }
  }

  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of fns) {
    const hits: string[] = [];
    // Direct: a caller body url-ish field flowing to href / redirect / fetch.
    const bodyUrlFields = new Set<string>();
    // member access on the caller body — `.` and optional-chaining `?.`
    for (const mm of fn.src.matchAll(/\bbody\??\.([A-Za-z_][A-Za-z0-9_]*)/g)) if (URL_FIELD.test(mm[1])) bodyUrlFields.add(mm[1]);
    // destructured from body / req.json()
    for (const mm of fn.src.matchAll(/const\s*\{([^}]*)\}\s*=\s*(?:await\s+req\.json\(\)|body)/gi)) {
      for (const nm of mm[1].split(',')) { const n = nm.trim().split(':')[0].trim(); if (n && URL_FIELD.test(n)) bodyUrlFields.add(n); }
    }
    // url-ish field pulled from the query string
    for (const mm of fn.src.matchAll(/searchParams\.get\(\s*['"]([^'"]+)['"]\s*\)/g)) if (URL_FIELD.test(mm[1])) bodyUrlFields.add(mm[1]);
    // Sinks now include redirect-style targets (return_url/success_url/cancel_url/redirect_uri/
    // redirectTo) and a Location header — not just href/redirect()/fetch(). A caller URL reaching
    // any of these needs a canonical-origin allowlist, not a `startsWith("http")` prefix check.
    const sinks = /href|Response\.redirect\s*\(|\bredirect\s*\(|\bfetch\s*\(|return_url|success_url|cancel_url|redirect_uri|redirectTo|['"]Location['"]/i.test(fn.src);
    if (bodyUrlFields.size && sinks) hits.push(`caller field(s) ${[...bodyUrlFields].join('/')} → redirect/return_url/fetch sink`);

    // Indirect email: caller object forwarded into an email template render, and the
    // template corpus binds a url-ish identifier into an href.
    const forwardsCaller = /createelement\([^,]+,\s*(templatedata|body|payload|data)\b/i.test(fn.src)
      || /render(async)?\s*\([\s\S]{0,120}?(templatedata|body|payload)\b/i.test(fn.src);
    if (forwardsCaller && hrefIdents.size) hits.push(`caller templateData → email href: ${[...hrefIdents].join('/')}`);

    if (hits.length) {
      if (!firstLoc) firstLoc = locate(fn, /href|redirect|fetch\s*\(|createelement/i) || (hrefLoc.get([...hrefIdents][0] ?? '') ?? '');
      offending.push(`${fn.name} [${hits.join('; ')}]`);
    }
  }
  return finalizeReview(m, fns.length, offending, firstLoc,
    'caller-supplied URL/redirect/host reaching an email link, redirect, or outbound call without a canonical-origin allowlist');
}

function checkEf8(fns: FnInfo[]): CheckResult {
  const m = META.EF8;
  const noVerify = fns.filter((f) => f.verifyJwt === false);
  if (noVerify.length === 0) {
    return { ...m, tier: 'config', status: 'na', detail: 'static/heuristic: no functions declare verify_jwt = false in config.toml' };
  }
  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of noVerify) {
    // A verify_jwt=false function is safe if it has ANY in-function gate: (a) getUser,
    // (b) a service-role compare, (c) a signature verification, or (d) getClaims — plus a
    // shared-secret header compare (a genuine, if weak, gate). Only a truly-open one FAILs.
    if (hasAuthGate(fn.src).gate) continue;
    if (hasSharedSecretGate(fn.src)) continue;
    if (!firstLoc) firstLoc = `supabase/functions/${fn.name}/index.ts`;
    offending.push(fn.name);
  }
  const gated = noVerify.length - offending.length;
  if (offending.length === 0) {
    return { ...m, tier: 'config', status: 'pass',
      detail: `static/heuristic: all ${noVerify.length} verify_jwt=false function(s) have an in-function gate (getUser/service-role compare/signature/getClaims/shared-secret)` };
  }
  return {
    ...m, tier: 'config', status: 'fail', location: firstLoc || undefined,
    detail: `static/heuristic: verify_jwt=false AND no in-function gate (no signature, no getUser, no service-role compare): ${offending.join(', ')}` +
      ` (${gated}/${noVerify.length} verify_jwt=false function(s) DO have an in-function gate)`,
    evidence: offending,
  };
}

function checkEf9(fns: FnInfo[]): CheckResult {
  const m = META.EF9;
  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of fns) {
    if (!/(?:auth\.)?admin\.createuser|\.signup\s*\(/i.test(fn.src)) continue;
    // caller-supplied password (body.password or destructured `password` from req.json/body)
    const callerPw = /body\.password/i.test(fn.src)
      || /const\s*\{[^}]*\bpassword\b[^}]*\}\s*=\s*(?:await\s+req\.json\(\)|body)/i.test(fn.src);
    // caller-chosen email surfaced into the create call
    const callerEmail = /body\.email/i.test(fn.src)
      || /const\s*\{[^}]*\bemail\b[^}]*\}\s*=\s*(?:await\s+req\.json\(\)|body)/i.test(fn.src);
    if (!callerPw && !callerEmail) continue;
    const gate = /headers\.get\(\s*['"][^'"]*(token|secret|api-?key)['"]/i.test(fn.src) ? '; note: gated by a plaintext shared-secret header (not admin RBAC)' : '';
    const what = [callerPw ? 'caller-supplied password' : '', callerEmail ? 'caller-chosen email' : ''].filter(Boolean).join(' + ');
    if (!firstLoc) firstLoc = locate(fn, /createuser|\.signup/i);
    offending.push(`${fn.name} [${what}${gate}]`);
  }
  return finalize(m, 'config', fns.length, offending, firstLoc,
    'admin.createUser/signUp with a caller-supplied password or caller-chosen email');
}

function checkAuth2(fns: FnInfo[]): CheckResult {
  const m = META.AUTH2;
  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of fns) {
    // FAIL only a LOCAL, UNVERIFIED token decode used as authz — atob(token.split('.')) /
    // jwt_decode / jwtDecode / parseJwtClaims — WITHOUT a subsequent verifying call. A
    // getUser() or getClaims() anywhere in the function is a real verification, so those
    // functions are NOT flagged (getClaims verifies in current supabase-js; it is not a
    // hand-rolled decode).
    if (!hasLocalJwtDecode(fn.src)) continue;
    if (/(?:auth\.)?getuser\s*\(/i.test(fn.src)) continue;   // (a) verified afterward
    if (/(?:auth\.)?getclaims\s*\(/i.test(fn.src)) continue; // (d) verified afterward
    if (!firstLoc) firstLoc = locate(fn, /jwt_?decode\s*\(|parsejwtclaims|atob\s*\(/i);
    const kinds = sideEffects(fn.src);
    const gates = kinds.length ? ` gates: ${kinds.join(',')}` : '';
    offending.push(`${fn.name} [local unverified JWT decode (atob/jwt_decode) used for authz, no getUser/getClaims verify${gates}]`);
  }
  return finalize(m, 'config', fns.length, offending, firstLoc,
    'a local, unverified JWT decode (atob/jwt_decode) used as the authorization gate without a getUser/getClaims verification');
}

function checkAiInjection(fns: FnInfo[]): CheckResult {
  const m = META.AIINJ1;
  const base = { ...m, tier: 'review' as const, llm: 'LLM01' };
  if (fns.length === 0) return { ...base, status: 'na', detail: 'static/heuristic: no edge functions found under supabase/functions' };
  const llmFns = fns.filter((f) => hasLlmCall(f.src));
  if (llmFns.length === 0) return { ...base, status: 'na', detail: 'static/heuristic: no LLM/model calls found in edge functions' };

  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of llmFns) {
    if (!readsContent(fn.src)) continue;
    const teeth = mutatingAuthority(fn.src);
    if (!teeth) continue;
    const content = /\.select\s*\(|\.from\s*\(/i.test(fn.src) ? 'DB-read' : 'request-input';
    if (!firstLoc) firstLoc = locate(fn, /openai|anthropic|generatecontent|messages\.create|chat\.completions|\.rpc\s*\(|\.insert\s*\(|service_role/i) || `supabase/functions/${fn.name}/index.ts`;
    offending.push(`${fn.name} [LLM call + ${content} + ${teeth}]`);
  }
  if (offending.length === 0) {
    return { ...base, status: 'pass', detail: `static/heuristic: ${llmFns.length} function(s) call a model; none combine untrusted content with mutating authority in the same function` };
  }
  return {
    ...base, status: 'fail', location: firstLoc || undefined,
    detail: `static/heuristic — REVIEW: a model is fed content AND the same function holds mutating authority (indirect prompt-injection exposure): ${offending.join(', ')}. Treat stored/user content as data, not instructions; keep the mutating tool behind a separate authorization the model cannot satisfy on a caller's behalf.`,
    evidence: offending,
  };
}

// EF-SIG: a webhook receiver must verify the provider signature with a constant-time or
// library check (Stripe constructEvent, svix verify, timingSafeEqual, WebCrypto subtle.verify)
// — never a plain ===/== on the signature (timing side-channel) and never read-then-ignore.
// This is the comparison-QUALITY lens; EF-8 only checks that a verify_jwt=false function has
// SOME gate. N/A when no webhook receiver is present.
function checkEfSig(fns: FnInfo[]): CheckResult {
  const m = META.EFSIG;
  const base = { ...m, tier: 'config' as const };
  if (fns.length === 0) return { ...base, status: 'na', detail: 'static/heuristic: no edge functions found under supabase/functions' };
  const webhookFns = fns.filter((f) => SIG_HEADER.test(f.src) || /createhmac|constructevent|verifywebhook/i.test(f.src));
  if (webhookFns.length === 0) {
    return { ...base, status: 'na', detail: 'static/heuristic: no webhook receiver (no signature header read / HMAC / constructEvent) found in edge functions' };
  }
  const offending: string[] = [];
  let firstLoc = '';
  for (const fn of webhookFns) {
    if (hasSafeSigVerify(fn.src)) continue; // verified with a constant-time / library method
    if (!firstLoc) firstLoc = locate(fn, SIG_HEADER) || locate(fn, /createhmac|constructevent/i) || `supabase/functions/${fn.name}/index.ts`;
    const why = hasNaiveSigCompare(fn.src)
      ? 'signature compared with ===/== (timing-unsafe; use timingSafeEqual or the provider verify())'
      : 'signature header read but no constant-time / library verification found (read-then-ignore, or hand-rolled compare)';
    offending.push(`${fn.name} [${why}]`);
  }
  if (offending.length === 0) {
    return { ...base, status: 'pass', detail: `static/heuristic: all ${webhookFns.length} webhook receiver(s) verify the signature with a constant-time / library check (constructEvent/svix verify/timingSafeEqual/subtle.verify)` };
  }
  return { ...base, status: 'fail', location: firstLoc || undefined, detail: `static/heuristic: forgeable webhook — ${offending.join(', ')}`, evidence: offending };
}

// ---- result helpers -----------------------------------------------------------------

function finalize(
  meta: { id: string; title: string; severity: 'high' | 'medium'; owasp: string; ciGating: boolean },
  tier: 'config', total: number, offending: string[], loc: string, cleanNote: string,
): CheckResult {
  const base = { ...meta, tier } as const;
  if (total === 0) return { ...base, status: 'na', detail: 'static/heuristic: no edge functions found under supabase/functions' };
  if (offending.length === 0) return { ...base, status: 'pass', detail: `static/heuristic: no functions with ${cleanNote}` };
  return { ...base, status: 'fail', location: loc || undefined, detail: `static/heuristic: ${offending.join(', ')}`, evidence: offending };
}

// Review checks are surfaced as fail-medium (review-as-fail) with the ~REVIEW tier badge.
function finalizeReview(
  meta: { id: string; title: string; severity: 'medium'; owasp: string; ciGating: boolean },
  total: number, offending: string[], loc: string, cleanNote: string,
): CheckResult {
  const base = { ...meta, tier: 'review' as const };
  if (total === 0) return { ...base, status: 'na', detail: 'static/heuristic: no edge functions found under supabase/functions' };
  if (offending.length === 0) return { ...base, status: 'pass', detail: `static/heuristic: no functions with ${cleanNote}` };
  return {
    ...base, status: 'fail', location: loc || undefined,
    detail: `static/heuristic — REVIEW: ${offending.join(', ')}. Heuristic: confirm the target is an allowlisted/canonical origin, not attacker-chosen.`,
    evidence: offending,
  };
}

// ---- public entrypoint --------------------------------------------------------------

export async function analyzeEdgeAuthz(dir: string): Promise<CheckResult[]> {
  const loaded = await loadFunctions(dir);
  if (!loaded) {
    return [{
      id: 'EDGE', title: 'Supabase edge-function detection',
      status: 'na', ciGating: false, tier: 'config', severity: 'info',
      detail: `no supabase/functions directory found under ${dir} — edge-authz analysis skipped`,
    }];
  }
  const { fns, templates } = loaded;
  return [
    checkEf5(fns),
    checkEf6(fns),
    checkEf8(fns),
    checkEf9(fns),
    checkAuth2(fns),
    checkEf7(fns, templates),
    checkEfCors(fns, templates),
    checkSecLog(fns),
    checkEfSig(fns),
    checkAiInjection(fns),
  ];
}

// EF-CORS: wildcard Access-Control-Allow-Origin together with credentials:true leaks
// authenticated responses to any origin. Scan function source + shared cors helpers.
function checkEfCors(fns: FnInfo[], templates: FnFile[]): CheckResult {
  const m = { id: 'EF-CORS', title: 'No wildcard CORS with credentials', severity: 'medium' as const, owasp: 'A05', ciGating: false };
  const offending: string[] = [];
  let loc = '';
  const scan = (label: string, text: string) => {
    const wildcard = /access-control-allow-origin['"]?\s*[:=]\s*['"]\*['"]/i.test(text);
    const creds = /access-control-allow-credentials['"]?\s*[:=]\s*['"]?true/i.test(text);
    if (wildcard && creds) { offending.push(label); if (!loc) loc = label; }
  };
  for (const fn of fns) scan(fn.name, fn.src);
  for (const t of templates) if (/cors/i.test(t.rel)) scan(t.rel, t.text);
  const uniq = [...new Set(offending)];
  return finalize(m, 'config', fns.length, uniq, loc, 'wildcard Access-Control-Allow-Origin plus credentials:true');
}

// SEC-LOG: a secret-ish identifier passed to console.log/error/info — secrets should never
// reach logs. Review-tier heuristic; reports file/function, never the value.
function checkSecLog(fns: FnInfo[]): CheckResult {
  const base = { id: 'SEC-LOG', title: 'No secrets in logs', severity: 'medium' as const, owasp: 'A09', ciGating: false, tier: 'review' as const };
  const SECRET = /(service_role|service_role_key|servicerolekey|api_?key|authheader|auth_header|\btoken\b|password|secret)/i;
  const offending: string[] = [];
  let loc = '';
  for (const fn of fns) {
    for (const mm of fn.src.matchAll(/console\.(log|error|warn|info)\s*\(([^;]{0,300}?)\)/gi)) {
      if (SECRET.test(mm[2])) {
        offending.push(`${fn.name} [console.${mm[1]}() references a secret-like value]`);
        if (!loc) loc = `supabase/functions/${fn.name}/index.ts`;
        break;
      }
    }
  }
  if (fns.length === 0) return { ...base, status: 'na', detail: 'static/heuristic: no edge functions found under supabase/functions' };
  if (offending.length === 0) return { ...base, status: 'pass', detail: 'static/heuristic: no secret-like value passed to console.* (values never read)' };
  return { ...base, status: 'fail', location: loc || undefined, detail: `static/heuristic — REVIEW: ${offending.join(', ')}. Confirm no secret/token/key is written to logs (redact before logging).`, evidence: offending };
}
