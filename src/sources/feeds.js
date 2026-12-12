// Incident news from RSS/Atom feeds (sources.json). Kept only when the item mentions a watchlist term.
import { getText } from '../lib/http.js';
import { parseFeed, toIsoDate } from '../lib/feed.js';
import { clean, safeUrl } from '../lib/text.js';
import { makeFinding, newsId } from '../lib/finding.js';

export const name = 'feeds';
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/g;

export function toFindings(xml, feedName, matcher, since, area = null) {
  const out = [];
  for (const it of parseFeed(xml)) {
    const url = safeUrl(clean(it.link, 2000));
    if (!url) continue;
    const published = toIsoDate(clean(it.published, 100));
    if (published && new Date(published) < since) continue;
    const title = clean(it.title, 200);
    const summary = clean(it.summary, 600);
    const m = matcher.match(`${title} ${summary}`);
    if (area && !m.areas.includes(area)) m.areas.push(area); // dedicated feeds: every item belongs to their area
    if (!m.areas.length) continue;
    const cves = [...new Set(`${title} ${summary}`.match(CVE_RE) ?? [])].slice(0, 10);
    out.push(
      makeFinding({
        id: newsId(url),
        kind: 'incident',
        title,
        summary,
        url,
        published,
        sources: [`feed:${feedName}`],
        areas: m.areas,
        terms: m.terms,
        aliases: cves,
        incident: m.incident,
      }),
    );
  }
  return out;
}

/** Returns findings plus per-feed status; one bad feed never fails the rest. */
export async function collect(ctx) {
  const out = [];
  const feeds = ctx.sources.feeds.filter((f) => f.enabled !== false);
  for (const f of ctx.sources.feeds) if (f.enabled === false) ctx.status[`feed:${f.name}`] = { ok: true, disabled: true, count: 0 };
  const results = await Promise.allSettled(
    feeds.map(async (f) => {
      const xml = await getText(f.url, { retries: 1, headers: { accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml' } });
      const parsed = parseFeed(xml).length;
      if (!parsed) throw new Error('no items parsed (feed format changed?)');
      return { parsed, findings: toFindings(xml, f.name, ctx.matcher, ctx.since, f.area ?? null) };
    }),
  );
  results.forEach((r, i) => {
    const feed = feeds[i].name;
    if (r.status === 'fulfilled') {
      out.push(...r.value.findings);
      ctx.status[`feed:${feed}`] = { ok: true, items: r.value.parsed, count: r.value.findings.length };
    } else {
      ctx.status[`feed:${feed}`] = { ok: false, error: String(r.reason?.message ?? r.reason).slice(0, 200) };
    }
  });
  if (results.length && results.every((r) => r.status === 'rejected')) throw new Error('all feeds failed');
  return out;
}
