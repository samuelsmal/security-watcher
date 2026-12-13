// Builds data/inbox.json, the view model the Security inbox page loads. Pure function of the
// pipeline state; title, summary and url are tainted and rendered as text by the page.
import { score } from './score.js';

const IGNORED_DAYS = 14;

const BUILTIN = [
  { name: 'ghsa', label: 'GitHub Advisory Database', kind: 'official advisory database', url: 'https://github.com/advisories' },
  { name: 'kev', label: 'CISA Known Exploited Vulnerabilities', kind: 'official government catalogue', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  { name: 'k8s', label: 'Kubernetes official CVE feed', kind: 'official project feed', url: 'https://kubernetes.io/docs/reference/issues-security/official-cve-feed/' },
  { name: 'nvd', label: 'NIST National Vulnerability Database', kind: 'official government database', url: 'https://nvd.nist.gov/' },
];

/** Source list for the page: configuration plus the last run's health. */
export function sourceList(sources, status) {
  const st = status.sources ?? {};
  const pick = (s) => ({ ok: s?.ok ?? null, items: s?.items ?? null, kept: s?.count ?? null, error: s?.ok === false ? String(s.error ?? '').slice(0, 160) : null });
  return [
    ...BUILTIN.map((b) => ({ ...b, enabled: true, ...pick(st[b.name]) })),
    ...(sources?.feeds ?? []).map((f) => ({ name: f.name, label: f.name, kind: f.kind ?? 'feed', url: f.url, enabled: f.enabled !== false, ...pick(st[`feed:${f.name}`]) })),
  ];
}

export function buildInbox({ store, judgments, policy, status, now, sources }) {
  const items = { alert: [], watch: [], ignore: [], pending: [] };
  const cutoff = new Date(now.getTime() - IGNORED_DAYS * 864e5).toISOString();
  for (const f of Object.values(store)) {
    const j = judgments[f.id];
    const base = {
      id: f.id,
      kind: f.kind,
      title: f.title,
      url: f.url,
      areas: f.areas,
      packages: f.packages,
      affected: f.affected ?? [],
      cvss: f.cvss,
      severity: f.severity,
      kev: f.kev,
      malware: f.malware,
      published: f.published,
      changedAt: f.changedAt,
    };
    if (!j || j.for !== f.changedAt) {
      items.pending.push(base);
      continue;
    }
    const s = score(f, j.facts, policy);
    const item = { ...base, verdict: s.verdict, score: s.score, reasons: s.reasons, eventType: j.facts.eventType, products: j.facts.products, summary: j.facts.summary, injectionSuspected: j.facts.injectionSuspected, judgedAt: j.at };
    if (s.verdict === 'ignore' && (j.at ?? '') < cutoff) continue;
    items[s.verdict].push(item);
  }
  const byRecent = (a, b) => (b.judgedAt ?? b.changedAt ?? '').localeCompare(a.judgedAt ?? a.changedAt ?? '') || (b.score ?? 0) - (a.score ?? 0);
  const byScore = (a, b) => (b.score ?? 0) - (a.score ?? 0) || byRecent(a, b);
  return {
    generatedAt: now.toISOString(),
    collector: { lastRun: status.lastRun ?? null, failingSources: Object.entries(status.sources ?? {}).filter(([, s]) => !s.ok).map(([n]) => n) },
    policy: { profileHash: policy.profileHash, thresholds: policy.thresholds },
    sources: sourceList(sources, status),
    counts: Object.fromEntries(Object.entries(items).map(([k, v]) => [k, v.length])),
    alert: items.alert.sort(byScore).slice(0, 300),
    watch: items.watch.sort(byScore).slice(0, 300),
    ignore: items.ignore.sort(byRecent).slice(0, 400),
    pending: items.pending.sort(byRecent).slice(0, 100),
  };
}
