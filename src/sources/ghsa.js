// GitHub Advisory Database (REST, global advisories) filtered by watchlist package names.
import { request } from '../lib/http.js';
import { areasForPackage } from '../lib/match.js';
import { makeFinding } from '../lib/finding.js';

export const name = 'ghsa';
const API = 'https://api.github.com/advisories';
const MAX_PAGES = 5;

export function ecosystemQueries(watchlist) {
  const byEco = {};
  for (const a of Object.values(watchlist.areas)) {
    for (const [eco, pkgs] of Object.entries(a.packages ?? {})) {
      byEco[eco] ??= new Set();
      for (const p of pkgs) byEco[eco].add(p);
    }
  }
  const queries = [];
  for (const [eco, set] of Object.entries(byEco)) {
    if (set.has('*')) {
      queries.push({ ecosystem: eco, affects: null });
      continue;
    }
    const names = [...set].sort();
    for (let i = 0; i < names.length; i += 25) queries.push({ ecosystem: eco, affects: names.slice(i, i + 25) });
  }
  return queries;
}

export function toFinding(adv, watchlist) {
  const pkgs = (adv.vulnerabilities ?? []).map((v) => v.package).filter(Boolean);
  const areas = [...new Set(pkgs.flatMap((p) => areasForPackage(watchlist, p.ecosystem, p.name)))];
  if (!areas.length) return null;
  const cvss = adv.cvss_severities?.cvss_v4?.score || adv.cvss_severities?.cvss_v3?.score || adv.cvss?.score || null;
  const isMalware = adv.type === 'malware';
  return makeFinding({
    id: adv.cve_id || adv.ghsa_id,
    aliases: [adv.ghsa_id, adv.cve_id],
    kind: isMalware ? 'malware' : 'vulnerability',
    title: adv.summary,
    summary: adv.description,
    url: adv.html_url,
    published: adv.published_at,
    sources: [name],
    areas,
    packages: pkgs.map((p) => `${p.ecosystem}:${p.name}`),
    affected: (adv.vulnerabilities ?? [])
      .filter((v) => v.package && areasForPackage(watchlist, v.package.ecosystem, v.package.name).length)
      .map((v) => ({ ecosystem: v.package.ecosystem, name: v.package.name, vulnerable: v.vulnerable_version_range, patched: typeof v.first_patched_version === 'string' ? v.first_patched_version : v.first_patched_version?.identifier })),
    cvss: cvss || null,
    severity: ['critical', 'high', 'medium', 'low'].includes(adv.severity) ? adv.severity : null,
    malware: isMalware,
  });
}

export async function collect(ctx) {
  const since = ctx.since.toISOString().slice(0, 10);
  const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
  if (ctx.githubToken) headers.authorization = `Bearer ${ctx.githubToken}`;
  const out = [];
  for (const q of ecosystemQueries(ctx.watchlist)) {
    for (const type of q.affects ? ['reviewed', 'malware'] : ['reviewed']) {
      const params = new URLSearchParams({ ecosystem: q.ecosystem, type, modified: `>=${since}`, per_page: '100', sort: 'updated', direction: 'desc' });
      if (q.affects) params.set('affects', q.affects.join(','));
      let url = `${API}?${params}`;
      for (let page = 0; url && page < MAX_PAGES; page++) {
        const res = await request(url, { headers });
        for (const adv of await res.json()) {
          if (adv.withdrawn_at) continue;
          const f = toFinding(adv, ctx.watchlist);
          if (f) out.push(f);
        }
        url = res.headers.get('link')?.match(/<([^>]+)>;\s*rel="next"/)?.[1] ?? null;
      }
    }
  }
  return out;
}
