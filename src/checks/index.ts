import { deterministicChecks } from './deterministic.js';
import { restChecks } from './rest.js';
import { sequencingChecks } from './sequencing.js';
import { quotaChecks } from './quota.js';
import { aiChecks } from './aichecks.js';
export const allChecks = [...deterministicChecks, ...restChecks, ...sequencingChecks, ...quotaChecks, ...aiChecks];
