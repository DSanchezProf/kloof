import { restChecks } from './src/checks/rest.ts';
const [S1, S3, S9, S10] = restChecks;
let passed=0, failed=0;
const assert=(n,c)=>{ if(c){passed++;console.log('  ok  -',n);} else {failed++;console.log('  FAIL-',n);} };
const tableList=[{table:'notes',pk:'id'},{table:'orgs',pk:'id'}];
const ctx=()=>({rest:{projectUrl:'https://x.supabase.co',anonKey:'anon',tenantAJwt:'A',tenantBJwt:'B'},query:async()=>tableList});
const ctxW=()=>({rest:{projectUrl:'https://x.supabase.co',anonKey:'anon',tenantAJwt:'A',tenantBJwt:'B',allowWriteProbes:true},query:async()=>tableList});
function mock(h){ global.fetch=async(url,opts)=>{ const b=((opts&&opts.headers&&opts.headers.Authorization)||'').replace('Bearer ',''); const r=h(String(url),b,(opts&&opts.method)||'GET');
  if(Array.isArray(r)) return {ok:true,status:200,json:async()=>r};
  return {ok:false,status:r.status,json:async()=>({code:r.code,message:r.message})}; }; }

// S1
mock((u,b)=>u.includes('/notes')?[{id:1}]:[]); assert('S1 FAIL anon reads rows',(await S1.run(ctx())).status==='fail');
mock(()=>[]); assert('S1 PASS anon reads nothing',(await S1.run(ctx())).status==='pass');
// S3 healthy pass
mock((u,b)=>{ if(u.includes('limit=1')) return b==='A'?[{id:1}]:[]; if(b==='B')return[{id:10},{id:11}]; if(b==='A'&&u.includes('in.('))return[]; return[]; });
assert('S3 PASS healthy',(await S3.run(ctx())).status==='pass');
// S3 grant-masked -> na
mock((u,b)=> b==='A'?{status:403,code:'42501',message:'permission denied for table notes'}:[{id:10}]);
let r=await S3.run(ctx()); assert('S3 NA grant-masked (not pass)', r.status==='na'&&/GRANT-MASKED/.test(r.detail));
// S3 fn-EXECUTE denial -> na+warn
mock((u,b)=>{ if(u.includes('limit=1')){ if(u.includes('notes')&&b==='A')return{status:403,code:'42501',message:'permission denied for function can_view_x'}; return b==='A'?[{id:1}]:[]; } if(b==='B')return[{id:10}]; if(b==='A'&&u.includes('in.('))return[]; return[]; });
r=await S3.run(ctx()); assert('S3 NA + fn-EXECUTE warning', r.status==='na'&&/EXECUTE denied/.test(r.detail));
// S3 real leak
mock((u,b)=>{ if(u.includes('limit=1'))return b==='A'?[{id:1}]:[]; if(b==='B')return[{id:10}]; if(b==='A'&&u.includes('in.('))return[{id:10}]; return[]; });
assert('S3 FAIL real leak',(await S3.run(ctx())).status==='fail');
// S9
mock(()=>({status:401,message:'invalid JWT'})); assert('S9 PASS forged rejected',(await S9.run(ctx())).status==='pass');
mock(()=>[{id:1}]); r=await S9.run(ctx()); assert('S9 FAIL forged accepted', r.status==='fail'&&/AUTH BYPASS/.test(r.detail));
// S10
assert('S10 NA without opt-in',(await S10.run(ctx())).status==='na');
mock((u,b,m)=> m==='POST'?{status:401,message:'denied'}:[]); assert('S10 PASS anon write denied',(await S10.run(ctxW())).status==='pass');
mock((u,b,m)=> m==='POST'?[{}]:[]); r=await S10.run(ctxW()); assert('S10 FAIL anon write accepted', r.status==='fail'&&/ANON WRITE/.test(r.detail));

// ---- S22 cross-tenant write IDOR ----
const [,,,, S21, S22] = restChecks;
// healthy: B has ids; A's PATCH of B's row returns 0 rows (blocked)
mock((u,b,m)=>{ if(m==='GET'&&b==='B') return [{id:10}]; if(m==='PATCH') return []; return []; });
{ let r=await S22.run(ctxW()); assert('S22 PASS when A cannot write B', r.status==='pass'); }
// leak: A's PATCH of B's row returns the row (write allowed)
mock((u,b,m)=>{ if(m==='GET'&&b==='B') return [{id:10}]; if(m==='PATCH'&&b==='A') return [{id:10}]; return []; });
{ let r=await S22.run(ctxW()); assert('S22 FAIL on cross-tenant write', r.status==='fail' && /CROSS-TENANT WRITE/.test(r.detail)); }
// gated off
{ let r=await S22.run(ctx()); assert('S22 NA without write opt-in', r.status==='na'); }

// ---- S21 mass-assignment ----
// own row has is_admin=false; PATCH flips it and reads back true -> vuln
mock((u,b,m)=>{ if(m==='GET') return [{id:1, is_admin:false}]; if(m==='PATCH') return [{id:1, is_admin:true}]; return []; });
{ let r=await S21.run(ctxW()); assert('S21 FAIL when privileged col writable', r.status==='fail' && /MASS-ASSIGNMENT/.test(r.detail)); }
// PATCH does not change the value (blocked) -> pass
mock((u,b,m)=>{ if(m==='GET') return [{id:1, role:'user'}]; if(m==='PATCH') return []; return []; });
{ let r=await S21.run(ctxW()); assert('S21 PASS when privileged col protected', r.status==='pass'); }
// no suspect columns -> na
mock((u,b,m)=>{ if(m==='GET') return [{id:1, name:'x'}]; return []; });
{ let r=await S21.run(ctxW()); assert('S21 NA when no suspect columns', r.status==='na'); }

// ---- S11 security headers / S12 CORS (headers-aware mock) ----
const S11=restChecks.find(c=>c.id==='S11'), S12=restChecks.find(c=>c.id==='S12');
function mockH(headers){ global.fetch=async()=>({ok:true,status:200,headers:{get:k=>headers[k.toLowerCase()]||null},json:async()=>({})}); }
const ctxU=()=>({rest:{projectUrl:'https://x.supabase.co'},query:async()=>tableList});
mockH({}); { let r=await S11.run(ctxU()); assert('S11 FAIL when headers missing', r.status==='fail'); }
mockH({'strict-transport-security':'max-age=1','x-content-type-options':'nosniff','content-security-policy':"default-src 'self'; frame-ancestors 'none'",'referrer-policy':'no-referrer'});
{ let r=await S11.run(ctxU()); assert('S11 PASS when headers present (CSP frame-ancestors covers XFO)', r.status==='pass'); }
mockH({'access-control-allow-origin':'https://kloof-cors-probe.example','access-control-allow-credentials':'true'});
{ let r=await S12.run(ctxU()); assert('S12 FAIL on reflected Origin + credentials', r.status==='fail'); }
mockH({'access-control-allow-origin':'*'});
{ let r=await S12.run(ctxU()); assert('S12 PASS on ACAO=* (no creds)', r.status==='pass'); }

console.log(`\n  ${passed} passed, ${failed} failed`); process.exit(failed?1:0);
