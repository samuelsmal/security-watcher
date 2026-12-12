// For the Claude scheduled task (privileged side): prints ONLY code-derived fields from
// data/inbox.json — ids, area names, counts, timestamps. Never titles, summaries or URLs.
// Usage: node src/notify.js --hours <N>   (alerts judged in the last N hours count as new)
//        node src/notify.js --since <ISO|never>
import { parseArgs } from 'node:util';
import { readJson } from './lib/store.js';
import { INBOX } from './judge.js';

const ID_RE = /^(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|news:[0-9a-f]{16}|k8s:[A-Za-z0-9._:-]{1,80})$/;
const AREA_RE = /^[a-z0-9-]{1,40}$/;

export function summarize(inbox, since) {
  const fresh = inbox.alert.filter((a) => since === 'never' || (a.judgedAt ?? '') > since);
  const ageH = inbox.collector?.lastRun ? (Date.now() - Date.parse(inbox.collector.lastRun)) / 36e5 : null;
  return {
    generatedAt: inbox.generatedAt,
    newAlerts: fresh.map((a) => ({ id: ID_RE.test(a.id) ? a.id : 'unrecognised-id', areas: (a.areas ?? []).filter((x) => AREA_RE.test(x)) })),
    counts: inbox.counts,
    judge: { queued: inbox.judge?.queued ?? 0, judged: inbox.judge?.judged ?? 0, failed: inbox.judge?.failed ?? 0, skipped: inbox.judge?.skipped ? true : false },
    collectorLastRun: inbox.collector?.lastRun ?? null,
    collectorStale: ageH == null || ageH > 30,
    failingSources: (inbox.collector?.failingSources ?? []).filter((s) => /^[a-z0-9:-]{1,40}$/.test(s)),
  };
}

async function main() {
  const { values } = parseArgs({ options: { since: { type: 'string' }, hours: { type: 'string' } } });
  if (values.hours) values.since = new Date(Date.now() - Number(values.hours) * 36e5).toISOString();
  if (!values.since || (values.since !== 'never' && Number.isNaN(Date.parse(values.since)))) throw new Error('usage: --hours <N> | --since <ISO|never>');
  const inbox = await readJson(INBOX, null);
  if (!inbox) throw new Error(`${INBOX} missing: has the collect workflow run?`);
  console.log(JSON.stringify(summarize(inbox, values.since)));
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
