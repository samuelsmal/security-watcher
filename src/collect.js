// Step 1: collect findings from all sources into data/findings.json (JSON file database).
// Usage: node src/collect.js [--days N] [--only ghsa,kev,...]
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { readJson, writeJson, sortByKey } from './lib/store.js';
import { makeMatcher } from './lib/match.js';
import { upsert, newsId } from './lib/finding.js';
import * as ghsa from './sources/ghsa.js';
import * as kev from './sources/kev.js';
import * as k8s from './sources/k8s.js';
import * as nvd from './sources/nvd.js';
import * as feeds from './sources/feeds.js';

export const FINDINGS = 'data/findings.json';
export const STATUS = 'data/status.json';
const SOURCES = [kev, ghsa, k8s, nvd, feeds]; // kev first: its CVE set escalates the others
const RETAIN_DAYS = 120;

export function prune(store, now) {
  const cutoff = new Date(now.getTime() - RETAIN_DAYS * 864e5).toISOString();
  let removed = 0;
  for (const [id, f] of Object.entries(store)) {
    if ((f.changedAt ?? f.firstSeen) < cutoff) {
      delete store[id];
      removed++;
    }
  }
  return removed;
}

/** Drop findings that came only from feeds that are now disabled. Returns the count. */
export function dropDisabled(store, sources) {
  const off = new Set((sources.feeds ?? []).filter((f) => f.enabled === false).map((f) => `feed:${f.name}`));
  let n = 0;
  for (const [id, f] of Object.entries(store)) {
    if (off.size && f.sources?.length && f.sources.every((s) => off.has(s))) {
      delete store[id];
      n++;
    }
  }
  return n;
}

/** Ids of news items excluded in sources.json (same URL normalisation as the collector). */
export const excludedIds = (sources) => new Set((sources.exclude ?? []).map((e) => (typeof e === 'string' ? e : e?.url)).filter(Boolean).map(newsId));

/** Drop excluded findings from the store. Returns the count. */
export function dropExcluded(store, sources) {
  const ids = excludedIds(sources);
  let n = 0;
  for (const id of Object.keys(store)) if (ids.has(id)) { delete store[id]; n++; }
  return n;
}

/** KEV dates were once stored as midnight UTC; they are dates. Returns the count fixed. */
export function fixKevDates(store) {
  let n = 0;
  for (const f of Object.values(store)) {
    if (f.sources?.[0] === 'kev' && f.sources.length === 1 && /^\d{4}-\d{2}-\d{2}T00:00:00\.000Z$/.test(f.published ?? '')) {
      f.published = f.published.slice(0, 10);
      n++;
    }
  }
  return n;
}

/** Mark every stored CVE (or alias) that is in KEV. Returns the escalated ids. */
export function escalateKev(store, kevCves, now) {
  const escalated = [];
  for (const f of Object.values(store)) {
    if (f.kev) continue;
    const ids = [f.id, ...(f.aliases ?? [])];
    if (ids.some((x) => kevCves.has(x))) {
      f.kev = true;
      f.changedAt = now;
      f.changes = ['kev'];
      escalated.push(f.id);
    }
  }
  return escalated;
}

async function main() {
  const { values } = parseArgs({ options: { days: { type: 'string', default: '3' }, only: { type: 'string' } } });
  const nowDate = new Date();
  const now = nowDate.toISOString();
  const ctx = {
    now: nowDate,
    since: new Date(nowDate.getTime() - Number(values.days) * 864e5),
    watchlist: JSON.parse(await readFile('watchlist.json', 'utf8')),
    sources: JSON.parse(await readFile('sources.json', 'utf8')),
    githubToken: process.env.GITHUB_TOKEN,
    nvdKey: process.env.NVD_API_KEY,
    status: {},
    warn: (src, msg) => (ctx.status[src] = { ...(ctx.status[src] ?? {}), warning: msg }),
  };
  ctx.matcher = makeMatcher(ctx.watchlist);
  ctx.excluded = excludedIds(ctx.sources);
  const only = values.only?.split(',');

  const store = await readJson(FINDINGS, {});
  fixKevDates(store);
  const counts = { new: 0, changed: 0 };
  for (const src of SOURCES) {
    if (only && !only.includes(src.name)) continue;
    const t0 = Date.now();
    try {
      const found = await src.collect(ctx);
      let fresh = 0;
      for (const f of found) {
        if (ctx.excluded.has(f.id)) continue;
        const ch = upsert(store, f, now);
        if (ch[0] === 'new') fresh++;
        else if (ch.length) counts.changed++;
      }
      counts.new += fresh;
      ctx.status[src.name] = { ...(ctx.status[src.name] ?? {}), ok: true, count: found.length, new: fresh, ms: Date.now() - t0 };
    } catch (err) {
      ctx.status[src.name] = { ok: false, error: String(err.message ?? err).slice(0, 300), ms: Date.now() - t0 };
    }
    console.log(`${src.name}: ${JSON.stringify(ctx.status[src.name])}`);
  }
  const escalated = ctx.kevCves ? escalateKev(store, ctx.kevCves, now) : [];
  const pruned = prune(store, nowDate) + dropDisabled(store, ctx.sources) + dropExcluded(store, ctx.sources);

  await writeJson(FINDINGS, sortByKey(store));
  await writeJson(STATUS, { lastRun: now, counts: { ...counts, escalatedKev: escalated.length, pruned, total: Object.keys(store).length }, sources: sortByKey(ctx.status) });
  console.log(JSON.stringify({ ...counts, escalatedKev: escalated.length, pruned, total: Object.keys(store).length }));
  const coreFailed = ['ghsa', 'kev', 'nvd'].every((n) => ctx.status[n] && !ctx.status[n].ok);
  if (coreFailed) process.exitCode = 1;
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
