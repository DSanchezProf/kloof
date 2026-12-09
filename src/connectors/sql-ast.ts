// Kloof — SQL AST fact extractor (per Kloof-Connect-Spec §3, AST upgrade).
//
// Replaces whole-corpus regex scanning (which mis-binds across statement
// boundaries and produces false positives) with a per-statement pipeline:
//
//   1. A dollar-quote / string / comment aware splitter cuts the concatenated
//      migration corpus into individual top-level statements. This alone kills
//      the class of false positives where a lazy `[\s\S]*?` regex spanned from
//      one statement into another (e.g. an ALTER TABLE X paired with a LATER
//      table's ENABLE, or a function GRANT's "ON" reaching a downstream
//      "auth.users" mention).
//   2. Each statement is handed to pgsql-ast-parser. Facts derived from the AST
//      are exact (CREATE TABLE / CREATE VIEW / CREATE FUNCTION / etc.).
//   3. pgsql-ast-parser v12 does NOT grammar-support GRANT, CREATE POLICY,
//      ALTER ... ENABLE ROW LEVEL SECURITY, ALTER DEFAULT PRIVILEGES, dollar-
//      bodied SECURITY DEFINER functions, storage.buckets INSERTs, or
//      publications — it throws on them. For any statement the parser throws on
//      we fall back to a targeted regex applied to THAT ONE ISOLATED statement.
//      Because the statement is already isolated, the regex can no longer bind
//      across boundaries, so the fallback is precise too.
//
// parsedCount / fallbackCount report real coverage. No dependency beyond
// pgsql-ast-parser.
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { parseFirst } from 'pgsql-ast-parser';

// ---- fact shapes --------------------------------------------------------------------

export type PolicyCommand = 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE' | 'ALL';
export type Grantee = 'anon' | 'authenticated' | 'service_role' | 'public' | 'other';
export type GrantObjectType = 'table' | 'sequence' | 'function' | 'schema' | 'database' | 'other';

export interface PolicyFact {
  table: string;        // bare lowercase table name
  schema: string;       // schema of the table (default 'public')
  name: string;         // policy name (display)
  command: PolicyCommand;
  using: string | null;      // expression text, or null
  withCheck: string | null;  // expression text, or null
  roles: string[];      // TO list (lowercased)
  display: string;      // "<schema>.<table>.<name>" for messages
}

export interface GrantFact {
  privileges: string;         // raw privilege list, e.g. "SELECT" / "ALL"
  objectType: GrantObjectType;
  objectSchema: string;       // '' when unqualified / not applicable
  objectName: string;         // bare lowercase object name (or '*' for ALL ... IN SCHEMA)
  objectDisplay: string;      // human display of the object
  grantee: Grantee;
  granteeRaw: string;         // original grantee token
}

export interface DefaultPrivFact { grantee: Grantee; granteeRaw: string; privileges: string; }
export interface FunctionFact { name: string; securityDefiner: boolean; hasSearchPath: boolean; }
export interface AuthUsersExposure { via: string; }

// Dynamic SQL (EXECUTE ...) found inside a plpgsql function body, classified safe/unsafe.
export interface DynamicSqlFact { fn: string; snippet: string; safe: boolean; reason: string; }
// A storage.buckets row with its upload constraints (for ST-2 upload hardening).
export interface BucketFact { id: string; isPublic: boolean; allowedMime: string[] | null; fileSizeLimit: number | null; }

export interface SqlFacts {
  tables: Set<string>;                 // bare lowercase names, public schema only
  tableDisplay: Map<string, string>;   // bare -> display name
  rlsEnabled: Set<string>;             // bare lowercase names with ENABLE ROW LEVEL SECURITY
  policies: PolicyFact[];              // FINAL materialized policy set (post DROP / re-CREATE)
  // Internal: policies keyed by schema.table.name, upserted on CREATE (OR REPLACE) and
  // removed on DROP POLICY, in statement order. Materialized into `policies[]` at the end
  // of the build. This is what makes the static path honor DROP POLICY / drop-then-recreate
  // (E-1) instead of replaying every CREATE POLICY ever written in migration history.
  policyMap: Map<string, PolicyFact>;
  grants: GrantFact[];
  defaultPrivileges: DefaultPrivFact[];
  sawDefaultPrivileges: boolean;       // any ALTER DEFAULT PRIVILEGES seen (incl. REVOKE)
  functions: FunctionFact[];
  publicationTables: Set<string>;      // bare lowercase names added to a publication
  publicationDisplay: Map<string, string>;
  publicBuckets: string[];             // storage bucket ids set public=true
  sawStorageBuckets: boolean;          // any storage.buckets INSERT/UPDATE seen at all
  authUsersExposed: AuthUsersExposure[];
  dynamicSql: DynamicSqlFact[];        // EXECUTE ... in plpgsql bodies, classified safe/unsafe (T32)
  buckets: BucketFact[];               // every storage.buckets INSERT with upload constraints (ST-2)
  // coverage / honesty
  statementCount: number;
  parsedCount: number;
  fallbackCount: number;
  unparsedSamples: string[];           // first N distinct leading tokens the parser threw on
}

// ---- identifier helpers -------------------------------------------------------------

function bareName(raw: string): string {
  const cleaned = raw.trim().replace(/["`]/g, '');
  const parts = cleaned.split('.');
  return (parts[parts.length - 1] || cleaned).toLowerCase();
}
function schemaOf(raw: string): string {
  const cleaned = raw.trim().replace(/["`]/g, '');
  const parts = cleaned.split('.');
  return parts.length > 1 ? parts[parts.length - 2].toLowerCase() : '';
}
function classifyGrantee(raw: string): Grantee {
  const r = raw.trim().toLowerCase().replace(/["`]/g, '');
  if (r === 'anon') return 'anon';
  if (r === 'authenticated') return 'authenticated';
  if (r === 'service_role') return 'service_role';
  if (r === 'public') return 'public';
  return 'other';
}

// ---- comment stripping (per-statement, for regex detection) -------------------------

function stripSqlComments(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ');
}

// ---- statement splitter (dollar-quote / string / comment aware) ---------------------
//
// Splits on top-level ';' only — semicolons inside single-quoted strings, line/block
// comments, and dollar-quoted bodies ($$ ... $$ / $tag$ ... $tag$) are ignored so a
// function body never fragments a statement.
export function splitStatements(sql: string): string[] {
  const out: string[] = [];
  let buf = '';
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i];
    const next = i + 1 < n ? sql[i + 1] : '';

    // line comment
    if (c === '-' && next === '-') {
      const nl = sql.indexOf('\n', i);
      const end = nl < 0 ? n : nl;
      buf += sql.slice(i, end);
      i = end;
      continue;
    }
    // block comment (supports nesting, as Postgres does)
    if (c === '/' && next === '*') {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (sql[j] === '/' && sql[j + 1] === '*') { depth++; j += 2; }
        else if (sql[j] === '*' && sql[j + 1] === '/') { depth--; j += 2; }
        else j++;
      }
      buf += sql.slice(i, j);
      i = j;
      continue;
    }
    // single-quoted string ('' is an escaped quote)
    if (c === "'") {
      let j = i + 1;
      while (j < n) {
        if (sql[j] === "'") {
          if (sql[j + 1] === "'") { j += 2; continue; }
          j++; break;
        }
        j++;
      }
      buf += sql.slice(i, j);
      i = j;
      continue;
    }
    // dollar-quoted string
    if (c === '$') {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m) {
        const tag = m[0];
        const close = sql.indexOf(tag, i + tag.length);
        const end = close < 0 ? n : close + tag.length;
        buf += sql.slice(i, end);
        i = end;
        continue;
      }
    }
    // statement terminator
    if (c === ';') {
      if (buf.trim()) out.push(buf.trim());
      buf = '';
      i++;
      continue;
    }
    buf += c;
    i++;
  }
  if (buf.trim()) out.push(buf.trim());
  return out;
}

// ---- balanced-paren extraction ------------------------------------------------------
//
// Given a statement and the index just AFTER a keyword (e.g. after "using"), return the
// text inside the first following (...) group with balanced parens (respecting strings).
function extractParenGroup(text: string, from: number): string | null {
  let i = from;
  const n = text.length;
  while (i < n && text[i] !== '(') i++;
  if (i >= n) return null;
  let depth = 0;
  let start = -1;
  for (; i < n; i++) {
    const c = text[i];
    if (c === "'") { // skip string
      i++;
      while (i < n) { if (text[i] === "'") { if (text[i + 1] === "'") { i++; } else break; } i++; }
      continue;
    }
    if (c === '(') { if (depth === 0) start = i + 1; depth++; }
    else if (c === ')') { depth--; if (depth === 0) return text.slice(start, i); }
  }
  return null;
}

// ---- AST helpers --------------------------------------------------------------------

// Recursively determine whether an AST subtree references a table auth.users.
function astRefsAuthUsers(node: unknown): boolean {
  if (!node || typeof node !== 'object') return false;
  const anyNode = node as Record<string, unknown>;
  const name = anyNode.name as Record<string, unknown> | undefined;
  if (name && typeof name === 'object'
    && String((name as any).schema).toLowerCase() === 'auth'
    && String((name as any).name).toLowerCase() === 'users') {
    return true;
  }
  for (const key of Object.keys(anyNode)) {
    const v = anyNode[key];
    if (Array.isArray(v)) { for (const el of v) if (astRefsAuthUsers(el)) return true; }
    else if (v && typeof v === 'object') { if (astRefsAuthUsers(v)) return true; }
  }
  return false;
}

// ---- per-statement fallback regex extractors (isolated statement text) --------------

// A (possibly schema-qualified) SQL identifier: each segment is either a double-quoted
// name (which MAY contain spaces, e.g. "Admins can view legal holds") or a bare word.
// The old `[A-Za-z0-9_."]+` broke on the space inside a quoted policy/table name and
// silently dropped those statements — the source of a policy-count regression.
const SEG = `(?:"[^"]+"|[A-Za-z0-9_$]+)`;
const IDENT = `${SEG}(?:\\.${SEG})*`;

function fbEnableRls(clean: string, facts: SqlFacts): boolean {
  const m = clean.match(new RegExp(
    `^\\s*alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${IDENT})\\s+enable\\s+row\\s+level\\s+security`, 'i'));
  if (!m) return false;
  facts.rlsEnabled.add(bareName(m[1]));
  return true;
}

// Key a policy by its identity: schema.table (lowercased) + exact policy name.
// Postgres policy names are matched as written, so the name is compared verbatim
// (quotes stripped) — only schema/table are case-folded, matching bareName/schemaOf.
function policyKey(schema: string, table: string, name: string): string {
  return `${schema}.${table} ${name}`;
}

// DROP POLICY [IF EXISTS] <name> ON <table>  → remove from the materialized set.
// Anchored at ^, safe to run on parsed and unparsed statements alike.
function fbDropPolicy(clean: string, facts: SqlFacts): boolean {
  const m = clean.match(new RegExp(
    `^\\s*drop\\s+policy\\s+(?:if\\s+exists\\s+)?(${SEG})\\s+on\\s+(${IDENT})`, 'i'));
  if (!m) return false;
  const name = m[1].replace(/["`]/g, '');
  const rawTable = m[2];
  const schema = schemaOf(rawTable) || 'public';
  facts.policyMap.delete(policyKey(schema, bareName(rawTable), name));
  return true;
}

function fbCreatePolicy(clean: string, facts: SqlFacts): boolean {
  const head = clean.match(new RegExp(
    `^\\s*create\\s+policy\\s+(${SEG})\\s+on\\s+(${IDENT})`, 'i'));
  if (!head) return false;
  const name = head[1].replace(/["`]/g, '');
  const rawTable = head[2];
  const cmdMatch = clean.match(/\bfor\s+(all|select|insert|update|delete)\b/i);
  const command = (cmdMatch ? cmdMatch[1].toUpperCase() : 'ALL') as PolicyCommand;

  // roles (TO ...), stop at USING/WITH CHECK/AS/FOR keywords.
  let roles: string[] = [];
  const toMatch = clean.match(/\bto\s+([\s\S]*?)(?:\busing\b|\bwith\s+check\b|$)/i);
  if (toMatch) {
    roles = toMatch[1].split(',').map((s) => s.trim().toLowerCase().replace(/["`]/g, ''))
      .filter((s) => s && !/^\(/.test(s));
  }

  const usingIdx = clean.search(/\busing\b/i);
  const using = usingIdx >= 0 ? (extractParenGroup(clean, usingIdx + 5) ?? null) : null;
  const wcIdx = clean.search(/\bwith\s+check\b/i);
  const withCheck = wcIdx >= 0 ? (extractParenGroup(clean, wcIdx) ?? null) : null;

  const schema = schemaOf(rawTable) || 'public';
  const table = bareName(rawTable);
  // Upsert (last-write-wins) so a CREATE OR REPLACE, or a drop-then-recreate, keeps only
  // the final definition. Removal on DROP is handled by fbDropPolicy. Materialized into
  // facts.policies[] at the end of the build.
  facts.policyMap.set(policyKey(schema, table, name), {
    table,
    schema,
    name,
    command,
    using: using == null ? null : using.trim(),
    withCheck: withCheck == null ? null : withCheck.trim(),
    roles,
    display: `${schema}.${table}.${name}`,
  });
  return true;
}

function fbGrant(clean: string, facts: SqlFacts): boolean {
  // GRANT <privs> ON [object-spec] TO <grantees> [WITH GRANT OPTION]
  const m = clean.match(/^\s*grant\s+([\s\S]+?)\s+on\s+([\s\S]+?)\s+to\s+([\s\S]+?)(?:\s+with\s+grant\s+option)?\s*$/i);
  if (!m) return false;
  const privileges = m[1].trim().replace(/\s+/g, ' ');
  let objSpec = m[2].trim();
  const grantees = m[3].split(',').map((s) => s.trim()).filter(Boolean);

  // Determine object type + name from the object spec.
  let objectType: GrantObjectType = 'table';
  let objectSchema = '';
  let objectName = '';
  let objectDisplay = objSpec.replace(/["`]/g, '');

  const allInSchema = objSpec.match(
    new RegExp(`^all\\s+(tables|sequences|functions|routines)\\s+in\\s+schema\\s+(${IDENT})`, 'i'));
  if (allInSchema) {
    const kind = allInSchema[1].toLowerCase();
    objectType = kind === 'tables' ? 'table' : kind === 'sequences' ? 'sequence' : 'function';
    objectSchema = bareName(allInSchema[2]);
    objectName = '*';
    objectDisplay = `ALL ${kind.toUpperCase()} IN SCHEMA ${objectSchema}`;
  } else {
    let rest = objSpec;
    const kw = rest.match(/^(table|sequence|function|routine|schema|database|foreign\s+data\s+wrapper|large\s+object|type|domain)\s+/i);
    if (kw) {
      const k = kw[1].toLowerCase().replace(/\s+/g, ' ');
      objectType = k === 'sequence' ? 'sequence'
        : (k === 'function' || k === 'routine') ? 'function'
        : k === 'schema' ? 'schema'
        : k === 'database' ? 'database'
        : k === 'table' ? 'table' : 'other';
      rest = rest.slice(kw[0].length).trim();
    } else if (/^(schema|database)\b/i.test(rest)) {
      objectType = /^schema/i.test(rest) ? 'schema' : 'database';
    }
    // For functions, strip the argument signature.
    if (objectType === 'function') rest = rest.replace(/\s*\([\s\S]*$/, '');
    // First object identifier (grants can list several; the first suffices for our binding).
    const idM = rest.match(new RegExp(`^(${IDENT})`));
    const objRaw = idM ? idM[1] : rest;
    objectSchema = schemaOf(objRaw);
    objectName = bareName(objRaw);
    objectDisplay = objRaw.replace(/["`]/g, '');
  }

  for (const g of grantees) {
    facts.grants.push({
      privileges,
      objectType,
      objectSchema,
      objectName,
      objectDisplay,
      grantee: classifyGrantee(g),
      granteeRaw: g.replace(/["`]/g, ''),
    });
  }
  return true;
}

function fbDefaultPrivs(clean: string, facts: SqlFacts): boolean {
  if (!/^\s*alter\s+default\s+privileges\b/i.test(clean)) return false;
  facts.sawDefaultPrivileges = true;
  if (!/\bgrant\b/i.test(clean)) return true; // it's a REVOKE default-priv; recorded as handled
  const privM = clean.match(/\bgrant\s+([\s\S]+?)\s+on\b/i);
  const privileges = privM ? privM[1].trim().replace(/\s+/g, ' ') : '';
  const toM = clean.match(/\bto\s+([\s\S]+?)(?:\s+with\s+grant\s+option)?\s*$/i);
  if (toM) {
    for (const g of toM[1].split(',').map((s) => s.trim()).filter(Boolean)) {
      facts.defaultPrivileges.push({ grantee: classifyGrantee(g), granteeRaw: g.replace(/["`]/g, ''), privileges });
    }
  }
  return true;
}

// Detect dynamic SQL (EXECUTE ...) inside a function body and classify it safe/unsafe (T32).
// Safe: literal-only EXECUTE, format() using only %I/%L, or quote_ident()/quote_literal()
// escaping. Unsafe: format() with %s, or string concatenation (||) into EXECUTE without a
// quote_*() wrapper. Pure heuristic on an already-isolated statement — reports the snippet;
// the fix is a parameterized `USING`, %I/%L in format(), or quote_ident/quote_literal().
// EXECUTE FUNCTION / EXECUTE PROCEDURE is trigger syntax, not dynamic SQL, and is skipped.
function scanDynamicSql(clean: string, fnName: string, facts: SqlFacts): void {
  const re = /\bexecute\b/gi;
  let m: RegExpExecArray | null;
  const seen = new Set<string>();
  while ((m = re.exec(clean)) !== null) {
    const after = clean.slice(m.index + m[0].length);
    if (/^\s+(function|procedure)\b/i.test(after)) continue; // trigger syntax, not dynamic SQL
    const stop = after.search(/;|\binto\b|\busing\b/i);       // end of the executed expression
    const win = (stop >= 0 ? after.slice(0, stop) : after.slice(0, 240)).trim();
    if (!win) continue;
    const key = `${fnName}:${win.slice(0, 60)}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const hasConcat = /\|\|/.test(win);
    const hasQuoteEsc = /\bquote_ident\s*\(|\bquote_literal\s*\(|\bquote_nullable\s*\(/i.test(win);
    const fmt = win.match(/\bformat\s*\(\s*('(?:[^']|'')*')/i);
    const fmtHasPctS = fmt ? /%s/i.test(fmt[1]) : false;

    let safe = true;
    let reason = 'literal, or %I/%L/quote_*()-escaped dynamic SQL';
    if (fmtHasPctS) { safe = false; reason = 'format() uses %s — use %I for identifiers and %L for literals'; }
    else if (hasConcat && !hasQuoteEsc) { safe = false; reason = 'string concatenation (||) into EXECUTE without quote_ident/quote_literal'; }

    facts.dynamicSql.push({ fn: fnName, snippet: win.replace(/\s+/g, ' ').slice(0, 100), safe, reason });
  }
}

function fbFunction(clean: string, facts: SqlFacts): boolean {
  const m = clean.match(new RegExp(`^\\s*create\\s+(?:or\\s+replace\\s+)?function\\s+(${IDENT})`, 'i'));
  if (!m) return false;
  const name = m[1].replace(/["`]/g, '');
  facts.functions.push({
    name,
    securityDefiner: /\bsecurity\s+definer\b/i.test(clean),
    hasSearchPath: /\bset\s+search_path\b/i.test(clean),
  });
  scanDynamicSql(clean, name, facts);
  return true;
}

function fbPublication(clean: string, facts: SqlFacts): boolean {
  let matched = false;
  const add = new RegExp(`^\\s*alter\\s+publication\\s+${IDENT}\\s+add\\s+table\\s+([\\s\\S]+)$`, 'i').exec(clean);
  if (add) {
    matched = true;
    for (const t of add[1].split(',')) {
      const raw = t.trim().replace(/^only\s+/i, '');
      if (raw) { facts.publicationTables.add(bareName(raw)); facts.publicationDisplay.set(bareName(raw), raw.replace(/["`]/g, '')); }
    }
  }
  const create = new RegExp(`^\\s*create\\s+publication\\s+${IDENT}[\\s\\S]*?\\bfor\\s+table\\s+([\\s\\S]+?)(?:\\bwith\\b[\\s\\S]*)?$`, 'i').exec(clean);
  if (create) {
    matched = true;
    for (const t of create[1].split(',')) {
      const raw = t.trim().replace(/^only\s+/i, '');
      if (raw) { facts.publicationTables.add(bareName(raw)); facts.publicationDisplay.set(bareName(raw), raw.replace(/["`]/g, '')); }
    }
  }
  return matched;
}

// Split a comma list at top level, respecting '...' SQL strings ('' escape) and
// {...} / [...] / (...) groups — so an array literal or a nested call is one element.
function splitTopLevel(s: string): string[] {
  const out: string[] = []; let buf = ''; let i = 0; const n = s.length; let depth = 0;
  while (i < n) {
    const c = s[i];
    if (c === "'") {
      buf += c; i++;
      while (i < n) { buf += s[i]; if (s[i] === "'") { if (s[i + 1] === "'") { buf += s[i + 1]; i += 2; continue; } i++; break; } i++; }
      continue;
    }
    if (c === '{' || c === '[' || c === '(') { depth++; buf += c; i++; continue; }
    if (c === '}' || c === ']' || c === ')') { depth--; buf += c; i++; continue; }
    if (c === ',' && depth === 0) { out.push(buf.trim()); buf = ''; i++; continue; }
    buf += c; i++;
  }
  if (buf.trim()) out.push(buf.trim());
  return out;
}

// Parse a mime-type value as either ARRAY['a','b'] or a Postgres array literal '{a,b}'.
// Returns null when the value is NULL or cannot be parsed (ST-2 treats null as "confirm").
function parseMimeArray(val: string): string[] | null {
  const arr = val.match(/\barray\s*\[([^\]]*)\]/i);
  if (arr) return arr[1].split(',').map((s) => s.trim().replace(/^'|'$/g, '').replace(/^"|"$/g, '')).filter(Boolean);
  const br = val.match(/'\{([^}]*)\}'/);
  if (br) return br[1].split(',').map((s) => s.trim().replace(/^"|"$/g, '')).filter(Boolean);
  return null;
}

function fbBuckets(clean: string, facts: SqlFacts): boolean {
  if (!/\bstorage\.buckets\b/i.test(clean)) return false;
  const isInsert = /^\s*insert\s+into\s+storage\.buckets/i.test(clean);
  const isUpdate = /^\s*update\s+storage\.buckets/i.test(clean);
  if (!isInsert && !isUpdate) return false;
  facts.sawStorageBuckets = true;

  if (isInsert) {
    const colM = clean.match(/insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values/i);
    const valM = clean.match(/\bvalues\s*\(([\s\S]*)\)\s*(?:on\s+conflict[\s\S]*)?$/i);
    let id = '(unnamed bucket)'; let isPublic = false;
    let allowedMime: string[] | null = null; let fileSizeLimit: number | null = null;
    if (colM && valM) {
      const cols = colM[1].split(',').map((c) => c.trim().replace(/["`]/g, '').toLowerCase());
      // First VALUES tuple only (drop any subsequent ),( tuples before splitting).
      const firstTuple = splitTopLevel(valM[1].replace(/\)\s*,\s*\([\s\S]*$/, ''));
      const get = (name: string): string | undefined => {
        const idx = cols.indexOf(name);
        return idx >= 0 && idx < firstTuple.length ? firstTuple[idx].trim() : undefined;
      };
      const idV = get('id') ?? get('name'); if (idV) id = idV.replace(/^'|'$/g, '');
      const pubV = get('public'); isPublic = pubV ? /^true$/i.test(pubV.trim()) : false;
      const mimeV = get('allowed_mime_types');
      allowedMime = mimeV !== undefined ? parseMimeArray(mimeV) : null;
      const sizeV = get('file_size_limit');
      if (sizeV !== undefined && !/^null$/i.test(sizeV.trim())) {
        const num = parseInt(sizeV.replace(/[^0-9]/g, ''), 10);
        fileSizeLimit = Number.isFinite(num) ? num : null;
      }
    } else {
      const sq = clean.match(/'([^']+)'/); if (sq) id = sq[1];
      isPublic = /\bpublic\b/i.test(clean) && /\btrue\b/i.test(clean.replace(/^[\s\S]*?values/i, ''));
    }
    facts.buckets.push({ id, isPublic, allowedMime, fileSizeLimit });
    if (isPublic) facts.publicBuckets.push(id);
    return true;
  }

  // UPDATE storage.buckets ... SET public = true  (legacy public detection only)
  if (/\bpublic\b\s*=\s*true\b/i.test(clean)) {
    const sq = clean.match(/'([^']+)'/);
    facts.publicBuckets.push(sq ? sq[1] : '(unnamed bucket)');
  }
  return true;
}

function fbCreateTable(clean: string, facts: SqlFacts): boolean {
  const m = clean.match(new RegExp(`^\\s*create\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(${IDENT})`, 'i'));
  if (!m) return false;
  const raw = m[1];
  const schema = schemaOf(raw);
  if (schema && schema !== 'public') return true; // only public tables tracked
  const bare = bareName(raw);
  facts.tables.add(bare);
  facts.tableDisplay.set(bare, raw.replace(/["`]/g, ''));
  return true;
}

function fbCreateViewAuthUsers(clean: string, facts: SqlFacts): boolean {
  const m = clean.match(new RegExp(`^\\s*create\\s+(?:or\\s+replace\\s+)?(?:materialized\\s+)?view\\s+(?:if\\s+not\\s+exists\\s+)?(${IDENT})`, 'i'));
  if (!m) return false;
  if (/\bauth\.users\b/i.test(clean)) {
    facts.authUsersExposed.push({ via: `view ${m[1].replace(/["`]/g, '')} selects from auth.users` });
  }
  return true;
}

// ---- main builder -------------------------------------------------------------------

function newFacts(): SqlFacts {
  return {
    tables: new Set(), tableDisplay: new Map(), rlsEnabled: new Set(),
    policies: [], policyMap: new Map(), grants: [], defaultPrivileges: [], sawDefaultPrivileges: false, functions: [],
    publicationTables: new Set(), publicationDisplay: new Map(),
    publicBuckets: [], sawStorageBuckets: false, authUsersExposed: [],
    dynamicSql: [], buckets: [],
    statementCount: 0, parsedCount: 0, fallbackCount: 0, unparsedSamples: [],
  };
}

// Structural fallbacks: facts that pgsql-ast-parser v12 CANNOT express in its AST
// (GRANT, CREATE POLICY, ENABLE RLS, ALTER DEFAULT PRIVILEGES, publications) plus
// storage.buckets INSERT/UPDATE (which the AST parses but exposes no bucket-privacy
// fact). Every extractor is anchored at ^, so it only fires on a statement that actually
// begins with that keyword — safe to run on BOTH parsed and unparsed statements without
// double-counting anything derived from the AST. Order: default-privileges before grant
// (both contain the GRANT keyword).
function applyStructuralFallbacks(clean: string, facts: SqlFacts): void {
  if (fbEnableRls(clean, facts)) return;
  if (fbDropPolicy(clean, facts)) return;
  if (fbCreatePolicy(clean, facts)) return;
  if (fbDefaultPrivs(clean, facts)) return;
  if (fbGrant(clean, facts)) return;
  if (fbPublication(clean, facts)) return;
  if (fbBuckets(clean, facts)) return;
}

// Full fallback battery for statements the parser THREW on: the structural facts above
// PLUS table / function / view facts (which fromAst() would have derived had it parsed).
function applyFallback(clean: string, facts: SqlFacts): void {
  if (fbCreateTable(clean, facts)) return;
  if (fbEnableRls(clean, facts)) return;
  if (fbDropPolicy(clean, facts)) return;
  if (fbCreatePolicy(clean, facts)) return;
  if (fbDefaultPrivs(clean, facts)) return;
  if (fbGrant(clean, facts)) return;
  if (fbFunction(clean, facts)) return;
  if (fbPublication(clean, facts)) return;
  if (fbBuckets(clean, facts)) return;
  if (fbCreateViewAuthUsers(clean, facts)) return;
}

// Derive facts from a successfully-parsed AST node.
function fromAst(ast: any, clean: string, facts: SqlFacts): void {
  switch (ast?.type) {
    case 'create table': {
      const schema = (ast.name?.schema || '').toLowerCase();
      if (schema && schema !== 'public') return;
      const bare = String(ast.name?.name || '').toLowerCase();
      if (!bare) return;
      facts.tables.add(bare);
      facts.tableDisplay.set(bare, ast.name?.schema ? `${ast.name.schema}.${ast.name.name}` : ast.name.name);
      return;
    }
    case 'create view':
    case 'create materialized view': {
      if (astRefsAuthUsers(ast.query)) {
        const disp = ast.name?.schema ? `${ast.name.schema}.${ast.name.name}` : ast.name?.name;
        facts.authUsersExposed.push({ via: `view ${disp} selects from auth.users` });
      }
      return;
    }
    case 'create function': {
      const nm = ast.name;
      const name = nm?.schema ? `${nm.schema}.${nm.name}` : (nm?.name || '(anonymous)');
      // AST rarely carries security-definer; derive from statement text (isolated, safe).
      facts.functions.push({
        name,
        securityDefiner: /\bsecurity\s+definer\b/i.test(clean),
        hasSearchPath: /\bset\s+search_path\b/i.test(clean),
      });
      scanDynamicSql(clean, name, facts);
      return;
    }
    default:
      return;
  }
}

export async function buildSqlFactsFromSql(corpus: string): Promise<SqlFacts> {
  const facts = newFacts();
  const statements = splitStatements(corpus);
  facts.statementCount = statements.length;
  const seenSamples = new Set<string>();

  for (const raw of statements) {
    const clean = stripSqlComments(raw).trim();
    if (!clean) continue;
    let ast: any = null;
    let parsed = false;
    try {
      ast = parseFirst(raw);
      parsed = true;
    } catch {
      parsed = false;
    }

    if (parsed) {
      facts.parsedCount++;
      fromAst(ast, clean, facts);
      // A parsed statement may still carry a structural fact the AST doesn't model —
      // notably a single-quoted INSERT INTO storage.buckets (parses, but bucket privacy
      // is not an AST fact). The structural extractors are ^-anchored, so this is safe.
      applyStructuralFallbacks(clean, facts);
    } else {
      facts.fallbackCount++;
      applyFallback(clean, facts);
      if (facts.unparsedSamples.length < 12) {
        const lead = clean.slice(0, 40).replace(/\s+/g, ' ');
        const key = clean.split(/\s+/).slice(0, 3).join(' ').toLowerCase();
        if (!seenSamples.has(key)) { seenSamples.add(key); facts.unparsedSamples.push(lead); }
      }
    }
  }

  // Derive auth.users grant exposures (object literally auth.users → anon/authenticated).
  for (const g of facts.grants) {
    if (g.objectType === 'table' && g.objectSchema === 'auth' && g.objectName === 'users'
      && (g.grantee === 'anon' || g.grantee === 'authenticated')) {
      facts.authUsersExposed.push({ via: `GRANT ${g.privileges} on auth.users to ${g.grantee}` });
    }
  }

  // Materialize the final policy set from the order-aware map (E-1): only policies that
  // survive to the end of migration history — post DROP and drop-then-recreate — remain.
  facts.policies = [...facts.policyMap.values()];

  return facts;
}

export async function buildSqlFacts(migrationsDir: string): Promise<SqlFacts | null> {
  let migFiles: string[];
  try {
    const entries = await readdir(migrationsDir);
    migFiles = entries.filter((f) => f.toLowerCase().endsWith('.sql')).sort();
  } catch {
    return null;
  }
  const parts: string[] = [];
  for (const f of migFiles) {
    try { parts.push(await readFile(join(migrationsDir, f), 'utf8')); } catch { /* skip unreadable */ }
  }
  // Join with a newline+semicolon so the last statement of each file always terminates.
  return buildSqlFactsFromSql(parts.join('\n;\n'));
}
