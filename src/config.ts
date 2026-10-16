import { readFileSync } from 'node:fs';

export interface RadsConfig {
  authorized: boolean;
  targetLabel: string;
  isProduction: boolean;
  database: { connectionString: string };
  rest: { projectUrl: string; anonKey: string; tenantAJwt: string; tenantBJwt: string; allowWriteProbes?: boolean; protectedColumns?: string[]; appUrl?: string };
}

export function loadConfig(path: string): RadsConfig {
  const cfg = JSON.parse(readFileSync(path, 'utf8')) as RadsConfig;
  // The safety gate — refuse to run without explicit authorization, refuse production.
  if (!cfg.authorized) throw new Error('Refusing to run: set "authorized": true to confirm you own/are permitted to test this target.');
  if (cfg.isProduction) throw new Error('Refusing to run against a target flagged isProduction:true. Staging only.');
  return cfg;
}
