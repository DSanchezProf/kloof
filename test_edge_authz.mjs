// Kloof edge-authz + grants/realtime test suite — run with:
//   node --import tsx test_edge_authz.mjs
// Mirrors test_connectors.mjs assert style. NO live calls. Imports TS via tsx.
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { analyzeEdgeAuthz } from './src/connectors/edge-authz.ts';
import { analyzeGrantsRealtime } from './src/connectors/grants-realtime.ts';

let passed = 0, failed = 0;
const assert = (n, c) => { if (c) { passed++; console.log('  ok  -', n); } else { failed++; console.log('  FAIL-', n); } };

// ---------------------------------------------------------------------------
// Build an inline fixture Supabase repo.
// ---------------------------------------------------------------------------
const fx = mkdtempSync(join(tmpdir(), 'kloof-edge-'));
const fnDir = (name) => { const d = join(fx, 'supabase', 'functions', name); mkdirSync(d, { recursive: true }); return d; };
mkdirSync(join(fx, 'supabase', 'migrations'), { recursive: true });

// config.toml — verify_jwt=false: hook (no gate), stripe (constructEvent), svcdel
// (constant-time service-role compare), checkout (getUser).
writeFileSync(join(fx, 'supabase', 'config.toml'), [
  'project_id = "test"',
  '',
  '[functions]',
  '  [functions.hook]',
  '    verify_jwt = false',
  '  [functions.stripe]',
  '    verify_jwt = false',
  '  [functions.svcdel]',
  '    verify_jwt = false',
  '  [functions.checkout]',
  '    verify_jwt = false',
].join('\n'));

// mailer — sends email, no gate (EF-5); startsWith('Bearer') only (EF-6); body.ctaUrl → href (EF-7)
writeFileSync(join(fnDir('mailer'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const authHeader = req.headers.get("Authorization");',
  '  if (!authHeader?.startsWith("Bearer ")) {',
  '    return new Response("Unauthorized", { status: 401 });',
  '  }',
  '  const body = await req.json();',
  '  const supabase = createClient(Deno.env.get("SUPABASE_URL"), Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));',
  '  const html = `<a href="${body.ctaUrl}">Open</a>`;',
  '  await supabase.from("email_send_log").insert({ status: "pending", html });',
  '  await resend.emails.send({ to: body.to, html });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// prov — admin.createUser({password: body.password}) (EF-9); getClaims() verifies (NOT AUTH-2)
writeFileSync(join(fnDir('prov'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const authHeader = req.headers.get("Authorization");',
  '  const token = authHeader.slice(7);',
  '  const userClient = createClient(u, a, { global: { headers: { Authorization: authHeader } } });',
  '  const { data: claims } = await userClient.auth.getClaims(token);',
  '  if (!claims) return new Response("no", { status: 401 });',
  '  const body = await req.json();',
  '  const admin = createClient(u, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));',
  '  const { data: newUser } = await admin.auth.admin.createUser({ email: body.email, password: body.password, email_confirm: true });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// hook — verify_jwt=false, NO gate at all (EF-8 fail)
writeFileSync(join(fnDir('hook'), 'index.ts'), [
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  '  return new Response(JSON.stringify({ ok: true }), { status: 200 });',
  '});',
].join('\n'));

// stripe — verify_jwt=false but verifies a signature via constructEvent (EF-8 pass)
writeFileSync(join(fnDir('stripe'), 'index.ts'), [
  'import Stripe from "https://esm.sh/stripe@14";',
  'const stripe = new Stripe(Deno.env.get("STRIPE_KEY"));',
  'Deno.serve(async (req) => {',
  '  const sig = req.headers.get("stripe-signature");',
  '  const bodyText = await req.text();',
  '  const event = await stripe.webhooks.constructEventAsync(bodyText, sig, Deno.env.get("STRIPE_WEBHOOK_SECRET"));',
  '  return new Response("ok");',
  '});',
].join('\n'));

// svcdel — side-effect (delete) gated by a constant-time service-role key compare
// (gate kind (b)). Must NOT be flagged by EF-5 or EF-8 even though verify_jwt=false.
writeFileSync(join(fnDir('svcdel'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'const SERVICE_ROLE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");',
  'function constEq(a, b) {',
  '  if (a.length !== b.length) return false;',
  '  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);',
  '  return d === 0;',
  '}',
  'Deno.serve(async (req) => {',
  '  const token = (req.headers.get("Authorization") ?? "").replace(/^Bearer /i, "");',
  '  if (!token || !constEq(token, SERVICE_ROLE)) return new Response("no", { status: 401 });',
  '  const admin = createClient(Deno.env.get("SUPABASE_URL"), SERVICE_ROLE);',
  '  await admin.from("t").delete().eq("id", "x");',
  '  return new Response("ok");',
  '});',
].join('\n'));

// checkout — verify_jwt=false but authenticates inside via getUser (gate kind (a)).
// Must NOT be flagged by EF-8.
writeFileSync(join(fnDir('checkout'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'const supabase = createClient(Deno.env.get("SUPABASE_URL"), Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));',
  'Deno.serve(async (req) => {',
  '  const token = req.headers.get("Authorization")?.replace("Bearer ", "");',
  '  const { data: { user }, error } = await supabase.auth.getUser(token ?? "");',
  '  if (error || !user) return new Response("no", { status: 401 });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// claimsfn — startsWith("Bearer") then getClaims() (verifying); ALSO does a b64url atob split
// like a real credential decode. getClaims must save it from AUTH-2 and EF-6.
writeFileSync(join(fnDir('claimsfn'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const authHeader = req.headers.get("Authorization");',
  '  if (!authHeader?.startsWith("Bearer ")) return new Response("no", { status: 401 });',
  '  const token = authHeader.slice(7);',
  '  const preview = atob(token.split(".")[1] ?? "");', // present, but getClaims verifies below
  '  const supabase = createClient(u, a, { global: { headers: { Authorization: authHeader } } });',
  '  const { data: claims } = await supabase.auth.getClaims(token);',
  '  if (!claims) return new Response("no", { status: 401 });',
  '  await resend.emails.send({ to: "x" });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// atobfn — startsWith("Bearer") then a LOCAL unverified JWT decode (atob(token.split('.')))
// used for the authz branch, no getUser/getClaims. EF-6 FAIL + AUTH-2 FAIL.
writeFileSync(join(fnDir('atobfn'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const authHeader = req.headers.get("Authorization");',
  '  if (!authHeader?.startsWith("Bearer ")) return new Response("no", { status: 401 });',
  '  const token = authHeader.slice(7);',
  '  const payload = JSON.parse(atob(token.split(".")[1]));',
  '  if (payload.role !== "admin") return new Response("no", { status: 403 });',
  '  const admin = createClient(u, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));',
  '  await admin.from("t").delete().eq("id", "x");',
  '  return new Response("ok");',
  '});',
].join('\n'));

// bearergetuser — startsWith("Bearer") then getUser (gate (a)). EF-6 PASS.
writeFileSync(join(fnDir('bearergetuser'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'const supabase = createClient(u, a);',
  'Deno.serve(async (req) => {',
  '  const authHeader = req.headers.get("Authorization");',
  '  if (!authHeader?.startsWith("Bearer ")) return new Response("no", { status: 401 });',
  '  const token = authHeader.slice(7);',
  '  const { data: { user } } = await supabase.auth.getUser(token);',
  '  if (!user) return new Response("no", { status: 401 });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// migrations — GR-1 (grant to anon), GR-1b (EXECUTE to anon on SECURITY DEFINER fn),
// GR-2 (default privs to anon), RT-1 (published leak, no RLS)
writeFileSync(join(fx, 'supabase', 'migrations', '0001.sql'), [
  'create table public.t(id uuid);',
  'alter table public.t enable row level security;',
  'GRANT SELECT ON public.t TO anon;',
  'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO anon;',
  'GRANT SELECT ON public.ok_tbl TO authenticated;', // must NOT be flagged (authenticated)
  'create table public.leak(id uuid);',
  'ALTER PUBLICATION supabase_realtime ADD TABLE public.leak;',
  // GR-1b: definer fn f with EXECUTE to anon (FAIL); definer fn g to authenticated (not flagged)
  'create function public.f() returns void language sql security definer set search_path = public as $$ select 1 $$;',
  'GRANT EXECUTE ON FUNCTION public.f() TO anon;',
  'create function public.g() returns void language sql security definer set search_path = public as $$ select 1 $$;',
  'GRANT EXECUTE ON FUNCTION public.g() TO authenticated;',
].join('\n'));

// ---------------------------------------------------------------------------
// analyzeEdgeAuthz
// ---------------------------------------------------------------------------
const edge = await analyzeEdgeAuthz(fx);
const e = (id) => edge.find((r) => r.id === id);

const ef5 = e('EF-5');
assert('EF-5 status fail', ef5 && ef5.status === 'fail');
assert('EF-5 names mailer (side-effect, no gate — regression kept)', ef5 && ef5.detail.includes('mailer'));
assert('EF-5 names prov (getClaims alone is NOT a strong gate for a side-effect)', ef5 && /\bprov\b/.test(ef5.detail));
assert('EF-5 does NOT name svcdel (constEq service-role compare)', ef5 && !/\bsvcdel\b/.test(ef5.detail));

const ef6 = e('EF-6');
assert('EF-6 status fail', ef6 && ef6.status === 'fail');
assert('EF-6 names mailer (startsWith only)', ef6 && ef6.detail.includes('mailer'));
assert('EF-6 names atobfn (startsWith then local decode)', ef6 && ef6.detail.includes('atobfn'));
assert('EF-6 does NOT name bearergetuser (startsWith then getUser)', ef6 && !ef6.detail.includes('bearergetuser'));
assert('EF-6 names claimsfn (getClaims does NOT clear a Bearer-prefix gate)', ef6 && ef6.detail.includes('claimsfn'));

const ef7 = e('EF-7');
assert('EF-7 status fail (review-as-fail)', ef7 && ef7.status === 'fail');
assert('EF-7 tier review', ef7 && ef7.tier === 'review');
assert('EF-7 names mailer + ctaUrl', ef7 && ef7.detail.includes('mailer') && /ctaUrl/i.test(ef7.detail));

const ef8 = e('EF-8');
assert('EF-8 status fail', ef8 && ef8.status === 'fail');
assert('EF-8 names hook (truly open)', ef8 && ef8.detail.includes('hook'));
assert('EF-8 does NOT flag stripe (constructEvent)', ef8 && !/\bstripe\b/.test(ef8.evidence.join(',')));
assert('EF-8 does NOT flag svcdel (service-role compare)', ef8 && !ef8.evidence.includes('svcdel'));
assert('EF-8 does NOT flag checkout (getUser under verify_jwt=false)', ef8 && !ef8.evidence.includes('checkout'));

const ef9 = e('EF-9');
assert('EF-9 status fail', ef9 && ef9.status === 'fail');
assert('EF-9 names prov', ef9 && ef9.detail.includes('prov'));
assert('EF-9 mentions caller-supplied password', ef9 && /password/i.test(ef9.detail));

const auth2 = e('AUTH-2');
assert('AUTH-2 status fail', auth2 && auth2.status === 'fail');
assert('AUTH-2 names atobfn (local unverified decode)', auth2 && auth2.detail.includes('atobfn'));
assert('AUTH-2 does NOT name prov (getClaims verifies)', auth2 && !/\bprov\b/.test(auth2.detail));
assert('AUTH-2 does NOT name claimsfn (getClaims verifies despite atob)', auth2 && !auth2.detail.includes('claimsfn'));

// severity / mapping sanity
assert('EF-5 severity high + A01', ef5 && ef5.severity === 'high' && ef5.owasp === 'A01');
assert('EF-9 owasp A07', ef9 && ef9.owasp === 'A07');
assert('all edge results tier config or review', edge.every((r) => r.tier === 'config' || r.tier === 'review'));

// ---------------------------------------------------------------------------
// analyzeGrantsRealtime
// ---------------------------------------------------------------------------
const gr = await analyzeGrantsRealtime(fx);
const g = (id) => gr.find((r) => r.id === id);

const gr1 = g('GR-1');
assert('GR-1 status fail', gr1 && gr1.status === 'fail');
assert('GR-1 names public.t', gr1 && gr1.detail.includes('t'));
assert('GR-1 mentions anon', gr1 && /anon/i.test(gr1.detail));
assert('GR-1 does NOT flag authenticated grant', gr1 && !gr1.detail.includes('ok_tbl'));

const gr1b = g('GR-1b');
assert('GR-1b present', !!gr1b);
assert('GR-1b status fail', gr1b && gr1b.status === 'fail');
assert('GR-1b names public.f (EXECUTE to anon on SECURITY DEFINER)', gr1b && gr1b.detail.includes('public.f'));
assert('GR-1b mentions anon', gr1b && /anon/i.test(gr1b.detail));
assert('GR-1b does NOT flag g (granted to authenticated)', gr1b && !gr1b.evidence.some((x) => /public\.g\b/.test(x)));
assert('GR-1b severity high, A01/CC6.1', gr1b && gr1b.severity === 'high' && gr1b.owasp === 'A01' && gr1b.soc2 === 'CC6.1');

// GR-1b na case — SECURITY DEFINER fn but grant to authenticated only
const fx3 = mkdtempSync(join(tmpdir(), 'kloof-gr1b-'));
mkdirSync(join(fx3, 'supabase', 'migrations'), { recursive: true });
writeFileSync(join(fx3, 'supabase', 'migrations', '0001.sql'), [
  'create function public.h() returns void language sql security definer set search_path = public as $$ select 1 $$;',
  'GRANT EXECUTE ON FUNCTION public.h() TO authenticated;',
].join('\n'));
const gr1bPass = (await analyzeGrantsRealtime(fx3)).find((r) => r.id === 'GR-1b');
assert('GR-1b pass when only authenticated gets EXECUTE', gr1bPass && gr1bPass.status === 'pass');

const gr2 = g('GR-2');
assert('GR-2 status fail', gr2 && gr2.status === 'fail');
assert('GR-2 mentions anon', gr2 && /anon/i.test(gr2.detail));

const rt1 = g('RT-1');
assert('RT-1 status fail', rt1 && rt1.status === 'fail');
assert('RT-1 names leak', rt1 && rt1.detail.includes('leak'));
assert('RT-1 does NOT name t (has RLS, not published)', rt1 && !/\bt\b/.test(rt1.detail.replace('static/heuristic', '')));

// ---------------------------------------------------------------------------
// BILL-1 — shadow-mode entitlement fixture
// ---------------------------------------------------------------------------
const fx2 = mkdtempSync(join(tmpdir(), 'kloof-bill-'));
mkdirSync(join(fx2, 'supabase', 'migrations'), { recursive: true });
writeFileSync(join(fx2, 'supabase', 'migrations', '0001.sql'), [
  'create table public.entitlement_settings (',
  '  id int primary key,',
  "  mode text NOT NULL DEFAULT 'shadow'",
  ');',
  "INSERT INTO public.entitlement_settings (id, mode) VALUES (1, 'shadow');",
].join('\n'));
const bill = (await analyzeGrantsRealtime(fx2)).find((r) => r.id === 'BILL-1');
assert('BILL-1 status fail (shadow mode)', bill && bill.status === 'fail');
assert('BILL-1 flags shadow / not enforcing', bill && /shadow|not enforcing/i.test(bill.detail));

// ---------------------------------------------------------------------------
// EF-7 gap-closer: caller-controlled return_url / redirect with prefix-only validation
// (the create-checkout `body?.returnUrl` → `return_url` open-redirect class)
// ---------------------------------------------------------------------------
const fxRedir = mkdtempSync(join(tmpdir(), 'kloof-redir-'));
const rfn = (n) => { const d = join(fxRedir, 'supabase', 'functions', n); mkdirSync(d, { recursive: true }); return d; };
mkdirSync(join(fxRedir, 'supabase'), { recursive: true });
// openredir: optional-chaining body access + weak startsWith("http") + return_url sink → FLAG
writeFileSync(join(rfn('openredir'), 'index.ts'), [
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  '  const returnUrl = body?.returnUrl;',
  '  if (typeof returnUrl !== "string" || !returnUrl.startsWith("http")) return new Response("bad", {status:400});',
  '  const session = await stripe.checkout.sessions.create({ return_url: returnUrl });',
  '  return new Response(JSON.stringify({ url: session.url }));',
  '});',
].join('\n'));
// queryredir: url-ish field from the query string → Response.redirect → FLAG
writeFileSync(join(rfn('queryredir'), 'index.ts'), [
  'Deno.serve((req) => {',
  '  const u = new URL(req.url);',
  '  const redirectUrl = u.searchParams.get("redirectUrl");',
  '  return Response.redirect(redirectUrl ?? "/");',
  '});',
].join('\n'));
// pinnedredir: constant return_url, no caller field → must NOT flag
writeFileSync(join(rfn('pinnedredir'), 'index.ts'), [
  'Deno.serve(async (req) => {',
  '  const session = await stripe.checkout.sessions.create({ return_url: "https://app.example.com/done" });',
  '  return new Response(JSON.stringify({ url: session.url }));',
  '});',
].join('\n'));
const redirEdge = await analyzeEdgeAuthz(fxRedir);
const ef7r = redirEdge.find((r) => r.id === 'EF-7');
assert('EF-7 catches body?.returnUrl → return_url (optional chaining + return_url sink)', ef7r && ef7r.status === 'fail' && ef7r.detail.includes('openredir'));
assert('EF-7 catches searchParams redirect URL', ef7r && ef7r.detail.includes('queryredir'));
assert('EF-7 does NOT flag a constant return_url (no caller field)', ef7r && !ef7r.detail.includes('pinnedredir'));
assert('EF-7 gap-closer stays review tier', ef7r && ef7r.tier === 'review');

// ---------------------------------------------------------------------------
// Graceful degradation — non-Supabase repo
// ---------------------------------------------------------------------------
const empty = mkdtempSync(join(tmpdir(), 'kloof-none-'));
const naEdge = await analyzeEdgeAuthz(empty);
assert('analyzeEdgeAuthz non-Supabase → single na', naEdge.length === 1 && naEdge[0].status === 'na');
const naGr = await analyzeGrantsRealtime(empty);
assert('analyzeGrantsRealtime non-Supabase → single na', naGr.length === 1 && naGr[0].status === 'na');

// ---------------------------------------------------------------------------
// AI-INJ-1 — LLM in the data path with mutating authority (indirect prompt injection)
// Precondition detector: model call + untrusted content + mutating authority, co-located.
// ---------------------------------------------------------------------------
const fxAi = mkdtempSync(join(tmpdir(), 'kloof-ai-'));
const afn = (n) => { const d = join(fxAi, 'supabase', 'functions', n); mkdirSync(d, { recursive: true }); return d; };
mkdirSync(join(fxAi, 'supabase'), { recursive: true });

// aiagent — OpenAI call fed a DB read, holding a service_role client → FAIL (DB-read + service_role)
writeFileSync(join(afn('aiagent'), 'index.ts'), [
  'import OpenAI from "https://esm.sh/openai@4";',
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const supabase = createClient(Deno.env.get("SUPABASE_URL"), Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));',
  '  const { data: notes } = await supabase.from("notes").select("body");',
  '  const openai = new OpenAI();',
  '  const out = await openai.chat.completions.create({ messages: [{ role: "user", content: notes.map(n => n.body).join("\\n") }], model: "gpt-4o" });',
  '  await supabase.from("actions").insert({ result: out.choices[0].message.content });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// aitool — Anthropic call fed request input, then a DB mutation → FAIL (request-input + db-mutation)
writeFileSync(join(afn('aitool'), 'index.ts'), [
  'import Anthropic from "https://esm.sh/@anthropic-ai/sdk";',
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  '  const anthropic = new Anthropic();',
  '  const msg = await anthropic.messages.create({ model: "claude-3", max_tokens: 500, messages: [{ role: "user", content: body.prompt }] });',
  '  const supabase = createClient(u, a);',
  '  await supabase.rpc("apply_task_note", { task_id: body.id, note: msg.content });',
  '  return new Response("ok");',
  '});',
].join('\n'));

// summarize — OpenAI call fed request input, but returns text only, NO mutating authority → PASS
writeFileSync(join(afn('summarize'), 'index.ts'), [
  'import OpenAI from "https://esm.sh/openai@4";',
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  '  const openai = new OpenAI();',
  '  const out = await openai.chat.completions.create({ messages: [{ role: "user", content: body.text }], model: "gpt-4o-mini" });',
  '  return new Response(out.choices[0].message.content);',
  '});',
].join('\n'));

// plainfn — NO LLM call, but has service_role + insert → must NOT be flagged (not an LLM fn)
writeFileSync(join(afn('plainfn'), 'index.ts'), [
  'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";',
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  '  const supabase = createClient(Deno.env.get("SUPABASE_URL"), Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));',
  '  await supabase.from("logs").insert({ event: body.event });',
  '  return new Response("ok");',
  '});',
].join('\n'));

const aiEdge = await analyzeEdgeAuthz(fxAi);
const aiinj = aiEdge.find((r) => r.id === 'AI-INJ-1');
assert('AI-INJ-1 present in edge results', !!aiinj);
assert('AI-INJ-1 status fail', aiinj && aiinj.status === 'fail');
assert('AI-INJ-1 tier review (excluded from score)', aiinj && aiinj.tier === 'review');
assert('AI-INJ-1 severity high + A04', aiinj && aiinj.severity === 'high' && aiinj.owasp === 'A04');
assert('AI-INJ-1 maps to OWASP LLM01', aiinj && aiinj.llm === 'LLM01');
assert('AI-INJ-1 non-gating (ciGating false)', aiinj && aiinj.ciGating === false);
assert('AI-INJ-1 names aiagent (OpenAI + DB-read + service_role)', aiinj && aiinj.detail.includes('aiagent'));
assert('AI-INJ-1 marks aiagent content as DB-read', aiinj && /aiagent \[LLM call \+ DB-read/.test(aiinj.detail));
assert('AI-INJ-1 names aitool (Anthropic + request-input + db-mutation)', aiinj && aiinj.detail.includes('aitool'));
assert('AI-INJ-1 marks aitool content as request-input', aiinj && /aitool \[LLM call \+ request-input/.test(aiinj.detail));
assert('AI-INJ-1 does NOT flag summarize (LLM but no mutating authority)', aiinj && !aiinj.detail.includes('summarize'));
assert('AI-INJ-1 does NOT flag plainfn (mutating authority but no LLM call)', aiinj && !aiinj.detail.includes('plainfn'));
assert('AI-INJ-1 evidence lists exactly the two offenders', aiinj && aiinj.evidence.length === 2);
assert('AI-INJ-1 detail carries the review guidance (treat content as data)', aiinj && /treat stored\/user content as data/i.test(aiinj.detail));

// AI-INJ-1 na: functions exist but none call a model (the main fx: resend/admin, no LLM)
const aiinjMain = e('AI-INJ-1');
assert('AI-INJ-1 na when no LLM calls present', aiinjMain && aiinjMain.status === 'na' && /no LLM\/model calls/i.test(aiinjMain.detail));

// AI-INJ-1 pass: LLM call present but no function combines content + mutating authority
const fxAiPass = mkdtempSync(join(tmpdir(), 'kloof-aipass-'));
const apfn = (n) => { const d = join(fxAiPass, 'supabase', 'functions', n); mkdirSync(d, { recursive: true }); return d; };
mkdirSync(join(fxAiPass, 'supabase'), { recursive: true });
writeFileSync(join(apfn('summarize'), 'index.ts'), [
  'import OpenAI from "https://esm.sh/openai@4";',
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  '  const openai = new OpenAI();',
  '  const out = await openai.chat.completions.create({ messages: [{ role: "user", content: body.text }], model: "gpt-4o-mini" });',
  '  return new Response(out.choices[0].message.content);',
  '});',
].join('\n'));
const aiinjPass = (await analyzeEdgeAuthz(fxAiPass)).find((r) => r.id === 'AI-INJ-1');
assert('AI-INJ-1 pass when model call has no mutating authority', aiinjPass && aiinjPass.status === 'pass');

// cleanup
for (const d of [fx, fx2, fx3, fxRedir, fxAi, fxAiPass, empty]) { try { rmSync(d, { recursive: true, force: true }); } catch {} }

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
