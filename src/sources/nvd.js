// NVD CVE API 2.0: newly published CVEs matching each watchlist keyword. Without an API key NVD
// allows 5 requests / 30 s, hence the delay.
import { getJson, sleep } from '../lib/http.js';
import { makeFinding } from '../lib/finding.js';

export const name = 'nvd';
const API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

export function cvssOf(metrics = {}) {
  for (const k of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
    const list = metrics[k] ?? [];
    const m = list.find((x) => x.type === 'Primary') ?? list[0];
    if (m?.cvssData?.baseScore != null) return m.cvssData.baseScore;
  }
  return null;
}

/** NVD keyword hits are only candidates: the description must also match a watchlist term. */
export function toFindings(json, matcher) {
  const out = [];
  for (const { cve } of json.vulnerabilities ?? []) {
    if (!cve?.id || cve.vulnStatus === 'Rejected') continue;
    const desc = (cve.descriptions ?? []).find((d) => d.lang === 'en')?.value ?? '';
    const m = matcher.match(desc);
    if (!m.areas.length) continue;
    out.push(
      makeFinding({
        id: cve.id,
        kind: 'vulnerability',
        title: `${cve.id}: ${desc}`,
        summary: desc,
        url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
        published: cve.published ? new Date(`${cve.published}Z`).toISOString() : null,
        sources: [name],
        areas: m.areas,
        terms: m.terms,
        cvss: cvssOf(cve.metrics),
        kev: Boolean(cve.cisaExploitAdd),
      }),
    );
  }
  return out;
}

const nvdDate = (d) => d.toISOString().replace('Z', '+00:00');

export async function collect(ctx) {
  const keywords = [...new Set(Object.values(ctx.watchlist.areas).flatMap((a) => a.nvdKeywords ?? []))];
  const headers = ctx.nvdKey ? { apiKey: ctx.nvdKey } : {};
  const delay = ctx.nvdKey ? 700 : 6500;
  const out = [];
  const errors = [];
  for (const [i, kw] of keywords.entries()) {
    if (i) await sleep(delay);
    const params = new URLSearchParams({ keywordSearch: kw, pubStartDate: nvdDate(ctx.since), pubEndDate: nvdDate(ctx.now), resultsPerPage: '200' });
    try {
      out.push(...toFindings(await getJson(`${API}?${params}`, { headers, timeoutMs: 60_000 }), ctx.matcher));
    } catch (err) {
      errors.push(`${kw}: ${err.message}`);
    }
  }
  if (errors.length === keywords.length) throw new Error(`all NVD queries failed: ${errors[0]}`);
  if (errors.length) ctx.warn(name, `${errors.length}/${keywords.length} keywords failed`);
  return out;
}
