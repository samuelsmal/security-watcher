// Kubernetes official CVE feed (JSON Feed 1.1). Every entry is in scope (area k8s-edge-iac).
import { getJson } from '../lib/http.js';
import { makeFinding } from '../lib/finding.js';
import { toIsoDate } from '../lib/feed.js';

export const name = 'k8s';
export const URL_K8S = 'https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json';

export function toFindings(feed, since) {
  const out = [];
  for (const it of feed.items ?? []) {
    const published = toIsoDate(it.date_published ?? it.date_modified);
    if (!published || new Date(published) < since) continue;
    const id = /^CVE-\d{4}-\d+$/.test(it.id ?? '') ? it.id : `k8s:${String(it.id ?? it.url).slice(0, 80)}`;
    out.push(
      makeFinding({
        id,
        kind: 'vulnerability',
        title: it.summary || it.title || id,
        summary: it.content_text ?? '',
        url: it.url || it.external_url,
        published,
        sources: [name],
        areas: ['k8s-edge-iac'],
        terms: ['Kubernetes'],
      }),
    );
  }
  return out;
}

export async function collect(ctx) {
  return toFindings(await getJson(URL_K8S), ctx.since);
}
