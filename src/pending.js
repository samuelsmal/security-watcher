// Step 2 helper for the Claude judge: select findings new or changed since the judge's cursor and
// write them, highest prior first, as compact batch files. Prints only a JSON summary built from
// code-derived fields (counts, ids, source names) — no third-party text.
// Usage: node src/pending.js --since <ISO|never> --out <empty dir> [--batch 40] [--limit 250]
import { mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { readJson, writeJson } from './lib/store.js';
import { docId, prior } from './lib/finding.js';
import { FINDINGS, STATUS } from './collect.js';

export function compact(f) {
  return {
    docId: `${docId(f.id)}~${f.changedAt.replace(/[^0-9]/g, '').slice(0, 12)}`,
    id: f.id,
    kind: f.kind,
    change: f.changes ?? ['new'],
    prior: prior(f),
    areas: f.areas,
    terms: f.terms,
    packages: f.packages,
    cvss: f.cvss,
    severity: f.severity,
    kev: f.kev,
    malware: f.malware,
    sources: f.sources,
    aliases: f.aliases,
    published: f.published,
    url: f.url,
    title: f.title,
    summary: (f.summary ?? '').slice(0, 300),
  };
}

export function selectPending(store, since, limit) {
  const all = Object.values(store)
    .filter((f) => since === 'never' || (f.changedAt ?? f.firstSeen) > since)
    .map(compact)
    .sort((a, b) => b.prior - a.prior || a.id.localeCompare(b.id));
  const cursor = Object.values(store).reduce((m, f) => ((f.changedAt ?? '') > m ? f.changedAt : m), since === 'never' ? '' : since);
  return { items: all.slice(0, limit), truncated: Math.max(0, all.length - limit), cursor };
}

async function main() {
  const { values } = parseArgs({ options: { since: { type: 'string' }, out: { type: 'string' }, batch: { type: 'string', default: '40' }, limit: { type: 'string', default: '250' } } });
  if (!values.since || !values.out) throw new Error('usage: --since <ISO|never> --out <dir>');
  if (values.since !== 'never' && Number.isNaN(Date.parse(values.since))) throw new Error('--since must be ISO 8601 or "never"');
  await mkdir(values.out, { recursive: true });
  if ((await readdir(values.out)).length) throw new Error(`--out ${values.out} must be empty`);

  const store = await readJson(FINDINGS, {});
  const status = await readJson(STATUS, {});
  const { items, truncated, cursor } = selectPending(store, values.since, Number(values.limit));
  const size = Number(values.batch);
  const batchFiles = [];
  for (let i = 0; i < items.length; i += size) {
    const p = join(values.out, `batch-${String(batchFiles.length + 1).padStart(2, '0')}.json`);
    await writeJson(p, items.slice(i, i + size));
    batchFiles.push(p);
  }
  const ageH = status.lastRun ? (Date.now() - Date.parse(status.lastRun)) / 36e5 : null;
  console.log(
    JSON.stringify({
      pending: items.length,
      truncated,
      cursor,
      batchFiles,
      collectorLastRun: status.lastRun ?? null,
      collectorStale: ageH == null || ageH > 30,
      failingSources: Object.entries(status.sources ?? {})
        .filter(([, s]) => !s.ok)
        .map(([n]) => n),
      byKind: items.reduce((m, f) => ({ ...m, [f.kind]: (m[f.kind] ?? 0) + 1 }), {}),
    }),
  );
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
