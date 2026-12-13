import { createHash } from 'node:crypto';
import { clean, safeUrl } from './text.js';

const uniq = (xs) => [...new Set(xs.filter(Boolean))].sort();

export const newsId = (url) => `news:${createHash('sha256').update(normalizeUrl(url)).digest('hex').slice(0, 16)}`;

function normalizeUrl(u) {
  try {
    const url = new URL(u);
    url.hash = '';
    for (const k of [...url.searchParams.keys()]) if (/^(utm_|ref$|source$|fbclid|gclid)/i.test(k)) url.searchParams.delete(k);
    return `${url.host.replace(/^www\./, '')}${url.pathname.replace(/\/$/, '')}${url.search}`.toLowerCase();
  } catch {
    return String(u);
  }
}

/** Path-safe id for the page database. */
export const docId = (id) => id.replace(/[^A-Za-z0-9_-]/g, '_');

export function severityOf(cvss) {
  if (cvss == null) return null;
  if (cvss >= 9) return 'critical';
  if (cvss >= 7) return 'high';
  if (cvss >= 4) return 'medium';
  return 'low';
}

/** Affected packages with version info (GHSA): short plain strings, at most 20. */
export function cleanAffected(list) {
  const seen = new Set();
  const out = [];
  for (const a of Array.isArray(list) ? list : []) {
    const e = { ecosystem: clean(a?.ecosystem, 20), name: clean(a?.name, 120), vulnerable: clean(a?.vulnerable, 80) || null, patched: clean(a?.patched, 40) || null };
    const k = `${e.ecosystem}:${e.name}:${e.vulnerable}`;
    if (!e.name || seen.has(k)) continue;
    seen.add(k);
    out.push(e);
  }
  return out.slice(0, 20);
}

export function makeFinding(f) {
  const cvss = typeof f.cvss === 'number' && f.cvss >= 0 && f.cvss <= 10 ? Math.round(f.cvss * 10) / 10 : null;
  return {
    id: String(f.id),
    kind: f.kind,
    title: clean(f.title, 200),
    summary: clean(f.summary, 600),
    url: safeUrl(f.url),
    published: f.published ?? null,
    sources: uniq(f.sources ?? []),
    areas: uniq(f.areas ?? []),
    terms: uniq(f.terms ?? []),
    packages: uniq(f.packages ?? []).slice(0, 20),
    aliases: uniq(f.aliases ?? []).filter((a) => a !== f.id),
    affected: cleanAffected(f.affected),
    cvss,
    severity: f.severity ?? severityOf(cvss),
    kev: Boolean(f.kev),
    malware: Boolean(f.malware),
    incident: Boolean(f.incident),
  };
}

/** Deterministic prior (0–10): a hint for the judge, not a verdict. */
export function prior(f) {
  let s = 0;
  if (f.kev) s += 4;
  if (f.malware) s += 4;
  if (f.cvss != null) s += f.cvss >= 9 ? 3 : f.cvss >= 7 ? 2 : f.cvss >= 4 ? 1 : 0;
  else if (f.severity === 'critical') s += 3;
  else if (f.severity === 'high') s += 2;
  if (f.packages.length || f.sources.includes('k8s')) s += 2; // direct package/product match
  s += Math.min(f.areas.length, 2);
  if (f.kind === 'incident' && f.incident) s += 1;
  return Math.min(s, 10);
}

const BAND = { low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Merge an incoming finding into the store. Returns the change list
 * (empty when nothing relevant changed). A change re-queues the finding for judging.
 */
export function upsert(store, incoming, now) {
  const cur = store[incoming.id];
  if (!cur) {
    store[incoming.id] = { ...incoming, firstSeen: now, changedAt: now, changes: ['new'] };
    return ['new'];
  }
  const changes = [];
  const next = { ...cur };
  for (const k of ['sources', 'areas', 'terms', 'packages', 'aliases']) next[k] = uniq([...(cur[k] ?? []), ...(incoming[k] ?? [])]);
  next.packages = next.packages.slice(0, 20);
  next.affected = cleanAffected([...(cur.affected ?? []), ...(incoming.affected ?? [])]);
  if (incoming.kev && !cur.kev) changes.push('kev');
  if (incoming.malware && !cur.malware) changes.push('malware');
  next.kev = cur.kev || incoming.kev;
  next.malware = cur.malware || incoming.malware;
  next.incident = cur.incident || incoming.incident;
  if (incoming.cvss != null && (cur.cvss == null || incoming.cvss > cur.cvss)) next.cvss = incoming.cvss;
  const sev = [cur.severity, incoming.severity].filter(Boolean).sort((a, b) => (BAND[b] ?? 0) - (BAND[a] ?? 0))[0] ?? null;
  if ((BAND[sev] ?? 0) > (BAND[cur.severity] ?? 0) && BAND[sev] >= 3) changes.push('severity');
  next.severity = sev;
  const newAreas = next.areas.filter((a) => !(cur.areas ?? []).includes(a));
  if (newAreas.length) changes.push('areas');
  for (const k of ['title', 'summary', 'url', 'published']) if (!next[k] && incoming[k]) next[k] = incoming[k];
  if (changes.length) {
    next.changedAt = now;
    next.changes = changes;
  }
  store[incoming.id] = next;
  return changes;
}
