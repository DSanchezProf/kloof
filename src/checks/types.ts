export type Status = 'pass' | 'fail' | 'na';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
// SentinelOne "Verified Exploit Paths" borrow: separate what we PROVE at the API
// (verified) from what we infer from config/introspection (config).
// 'external' = ingested from a third-party commodity scanner (Semgrep/gitleaks/ZAP);
// normalized and reported, but NOT Kloof-proven — never counted in the Kloof score.
export type Tier = 'config' | 'verified' | 'review' | 'external';

export interface CheckResult {
  id: string;              // e.g. "T1"
  title: string;
  status: Status;
  detail: string;          // offending objects, or "clean"
  ciGating: boolean;       // fail the build if this fails?
  tier?: Tier;             // config (introspection) | verified (proven live)
  severity?: Severity;     // for report ranking
  owasp?: string;          // e.g. "A01"
  asvs?: string;           // e.g. "V4.1"
  soc2?: string;           // e.g. "CC6.1"  (SOC 2 tower)
  hipaa?: string;          // e.g. "164.312(a)(1)" (HIPAA Technical Safeguards tower)
  llm?: string;            // e.g. "LLM06" (AI tier)
  repro?: string;          // copy-pasteable reproduction (the boutique-pentest touch)
  evidence?: unknown;      // structured evidence, never printed to shared reports raw
  source?: string;         // external tool origin: 'semgrep' | 'gitleaks' | 'zap'; undefined for native Kloof results
  location?: string;       // file:line or URL where an external finding was reported
}

export interface Check {
  id: string;
  title: string;
  ciGating: boolean;
  tier?: Tier;
  severity?: Severity;
  owasp?: string;
  asvs?: string;
  soc2?: string;
  hipaa?: string;
  llm?: string;
  run(ctx: RunContext): Promise<CheckResult>;
}

export interface RestConfig {
  projectUrl: string;
  anonKey: string;
  tenantAJwt: string;
  tenantBJwt: string;
  allowWriteProbes?: boolean; // RoE write-test opt-in; gates any non-GET probe. Default false.
  protectedColumns?: string[]; // extra column names S21 should treat as privilege/ownership fields
  appUrl?: string;             // optional app/marketing host for header/CORS/TLS probes (defaults to projectUrl)
  target?: 'staging' | 'prod'; // where probes run. 'prod' forces read-only-only (see safety.ts).
  hardReadOnly?: boolean;      // hard kill-switch: when true, all write probes are forced off.
}

export interface RunContext {
  query: (sql: string) => Promise<any[]>;   // deterministic checks (read-only introspection)
  rest: RestConfig;                          // blackbox checks
}
