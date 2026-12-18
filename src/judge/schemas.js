// Closed vocabularies and validators. Everything an LLM returns is clamped to these shapes by code;
// anything else is dropped. Free text from the quarantined LLM is tainted (display only).

export const PRODUCTS = [
  'azure-databricks', 'databricks', 'unity-catalog', 'mlflow', 'spark', 'delta-lake',
  'azure-key-vault', 'azure-storage', 'entra-id', 'azure-private-link', 'azure-event-hubs', 'azure-other',
  'kafka', 'confluent', 'flink', 'debezium',
  'kubernetes', 'k3s', 'containerd', 'runc', 'podman', 'helm', 'istio', 'argo-cd', 'etcd', 'ingress-nginx',
  'terraform', 'opentofu', 'vault', 'consul', 'hashicorp-other',
  'claude-code', 'coding-agents', 'mcp', 'github-actions', 'github',
  'pytorch', 'lightning', 'huggingface', 'langchain', 'vllm', 'ollama', 'jupyter', 'pypi', 'npm',
  'anthropic',
  'java-jvm', 'spring', 'log4j', 'tomcat', 'netty', 'maven', 'nodejs', 'bun', 'typescript', 'express', 'nextjs', 'rust', 'crates-io', 'tokio', 'python',
  'aws', 'gcp', 'snowflake', 'sap', 'ot-ics', 'siemens', 'opc-ua', 'mqtt',
  'gitlab', 'jenkins', 'atlassian', 'docker', 'container-registry', 'perimeter-appliance',
  'linux-kernel', 'openssh', 'openssl', 'glibc', 'sudo',
  'postgresql', 'sql-server', 'redis', 'mongodb', 'elasticsearch',
  'grafana', 'prometheus', 'opentelemetry', 'other',
];

export const EVENT_TYPES = ['vulnerability', 'malicious-package', 'supply-chain-compromise', 'vendor-breach', 'attack-technique', 'advisory-update', 'product-news', 'commentary', 'other'];
export const EXPLOITATION = ['in-the-wild', 'public-poc', 'none-known', 'unknown'];
export const VECTORS = ['network', 'adjacent', 'local', 'physical', 'unknown'];
export const AUTH = ['none', 'low', 'high', 'unknown'];
export const IMPACTS = ['rce', 'privilege-escalation', 'credential-exposure', 'data-exposure', 'auth-bypass', 'dos', 'other', 'unknown'];
export const RELEVANCE = ['yes', 'no', 'unclear'];
export const FIX = ['yes', 'no', 'unknown'];

export const WEIGHT_KEYS = ['kev', 'inTheWild', 'publicPoc', 'cvssCritical', 'cvssHigh', 'maliciousPackage', 'supplyChain', 'vendorBreach', 'credentials', 'rce', 'networkNoAuth', 'attackTechnique', 'noFix'];

const pick = (v, allowed, dflt) => (allowed.includes(v) ? v : dflt);
const bool = (v) => v === true;
const num = (v, lo, hi, dflt) => (typeof v === 'number' && Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : dflt);
const str = (v, max) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '');

/** Clamp quarantined-LLM output to the Facts shape. */
export function validateFacts(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const products = Array.isArray(r.products) ? [...new Set(r.products.filter((p) => PRODUCTS.includes(p)))].slice(0, 8) : [];
  return {
    relevant: pick(r.relevant, RELEVANCE, 'unclear'),
    products,
    eventType: pick(r.eventType, EVENT_TYPES, 'other'),
    exploitation: pick(r.exploitation, EXPLOITATION, 'unknown'),
    attackVector: pick(r.attackVector, VECTORS, 'unknown'),
    authRequired: pick(r.authRequired, AUTH, 'unknown'),
    impact: pick(r.impact, IMPACTS, 'unknown'),
    credentialsAtRisk: bool(r.credentialsAtRisk),
    fixAvailable: pick(r.fixAvailable, FIX, 'unknown'),
    injectionSuspected: bool(r.injectionSuspected),
    summary: str(r.summary, 200), // tainted
  };
}

export const DEFAULT_POLICY = {
  version: 1,
  locked: false,
  profileHash: null,
  productWeights: Object.fromEntries(PRODUCTS.map((p) => [p, p === 'other' ? 0 : 2])),
  weights: { kev: 8, inTheWild: 8, publicPoc: 2, cvssCritical: 4, cvssHigh: 2, maliciousPackage: 8, supplyChain: 8, vendorBreach: 6, credentials: 2, rce: 2, networkNoAuth: 2, attackTechnique: 4, noFix: 1 },
  thresholds: { alert: 5, watch: 1.3 },
  ignoreEventTypes: ['product-news'],
};

/** Clamp privileged-LLM output (or a hand-edited file) to the Policy shape. */
export function validatePolicy(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const pw = r.productWeights && typeof r.productWeights === 'object' ? r.productWeights : {};
  const w = r.weights && typeof r.weights === 'object' ? r.weights : {};
  const t = r.thresholds && typeof r.thresholds === 'object' ? r.thresholds : {};
  const alert = num(t.alert, 1, 30, DEFAULT_POLICY.thresholds.alert);
  return {
    version: 1,
    locked: bool(r.locked),
    profileHash: typeof r.profileHash === 'string' ? r.profileHash.slice(0, 64) : null,
    productWeights: Object.fromEntries(PRODUCTS.map((p) => [p, num(pw[p], 0, 3, DEFAULT_POLICY.productWeights[p])])),
    weights: Object.fromEntries(WEIGHT_KEYS.map((k) => [k, num(w[k], 0, 10, DEFAULT_POLICY.weights[k])])),
    thresholds: { alert, watch: Math.min(num(t.watch, 0, 30, DEFAULT_POLICY.thresholds.watch), alert) },
    ignoreEventTypes: Array.isArray(r.ignoreEventTypes) ? r.ignoreEventTypes.filter((e) => EVENT_TYPES.includes(e)) : DEFAULT_POLICY.ignoreEventTypes,
  };
}
