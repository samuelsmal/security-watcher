// CISA Known Exploited Vulnerabilities. Watchlist products become findings; any KEV CVE already in
// the store is escalated (kev: true) regardless of product (see collect.js).
import { getJson } from '../lib/http.js';
import { areasForKev } from '../lib/match.js';
import { makeFinding } from '../lib/finding.js';

export const name = 'kev';
export const URL_KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const RECENT_DAYS = 30;

export function toFindings(feed, watchlist, now) {
  const cutoff = new Date(now.getTime() - RECENT_DAYS * 864e5).toISOString().slice(0, 10);
  const watched = [];
  const allCves = [];
  for (const v of feed.vulnerabilities ?? []) {
    if (!/^CVE-\d{4}-\d+$/.test(v.cveID ?? '')) continue;
    allCves.push(v.cveID);
    if ((v.dateAdded ?? '') < cutoff) continue;
    const areas = areasForKev(watchlist, v.vendorProject ?? '', v.product ?? '');
    if (!areas.length) continue;
    watched.push(
      makeFinding({
        id: v.cveID,
        kind: 'vulnerability',
        title: `${v.vendorProject} ${v.product}: ${v.vulnerabilityName ?? ''}`,
        summary: `${v.shortDescription ?? ''} Required action: ${v.requiredAction ?? ''}${v.knownRansomwareCampaignUse === 'Known' ? ' Used in ransomware campaigns.' : ''}`,
        url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
        published: /^\d{4}-\d{2}-\d{2}$/.test(v.dateAdded ?? '') ? v.dateAdded : null, // a date, not a time
        sources: [name],
        areas,
        kev: true,
      }),
    );
  }
  return { findings: watched, kevCves: new Set(allCves) };
}

export async function collect(ctx) {
  const { findings, kevCves } = toFindings(await getJson(URL_KEV, { timeoutMs: 60_000 }), ctx.watchlist, ctx.now);
  ctx.kevCves = kevCves;
  return findings;
}
