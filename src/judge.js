// Step 2 (in GitHub Actions): quarantined LLM per finding → facts; deterministic scorer → verdicts;
// writes data/judgments.json and data/inbox.json.
// Usage: node src/judge.js [--limit N] [--dry-run]
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { readJson, writeJson, sortByKey } from './lib/store.js';
import { complete, extractJson } from './judge/llm.js';
import { validateFacts } from './judge/schemas.js';
import { QUARANTINED_SYSTEM, RULES, quarantinedUser } from './judge/prompts.js';
import { buildInbox } from './judge/inbox.js';
import { loadPolicy } from './policy.js';
import { FINDINGS, STATUS } from './collect.js';

export const JUDGMENTS = 'data/judgments.json';
export const INBOX = 'data/inbox.json';

/**
 * New or changed findings first (KEV, malware, CVSS first), then findings judged under older
 * extraction rules (most recently changed first); their old judgment stays shown until replaced.
 */
export function needsJudgment(store, judgments, rules = RULES) {
  const changed = (f) => judgments[f.id]?.for !== f.changedAt;
  return Object.values(store)
    .filter((f) => changed(f) || judgments[f.id]?.rules !== rules)
    .sort((a, b) => Number(changed(b)) - Number(changed(a)) || (changed(a) ? 0 : (b.changedAt ?? '').localeCompare(a.changedAt ?? '')) || Number(b.kev) - Number(a.kev) || Number(b.malware) - Number(a.malware) || (b.cvss ?? 0) - (a.cvss ?? 0) || a.id.localeCompare(b.id));
}

/** One isolated call: one finding in, validated facts out. Retries once on unparsable output. */
export async function extractFacts(finding, { apiKey, model, fetchImpl }) {
  let last = '';
  for (let attempt = 0; attempt < 2; attempt++) {
    const { text, stopReason } = await complete({ apiKey, model, system: QUARANTINED_SYSTEM, user: quarantinedUser(finding), maxTokens: 1500, fetchImpl });
    const raw = extractJson(text);
    if (raw) return validateFacts(raw);
    last = `stop_reason=${stopReason}, ${text.length} chars`; // never log the text itself: it may echo the finding
  }
  throw new Error(`no JSON for ${finding.id} (${last})`);
}

async function mapLimit(items, limit, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (i < items.length) await fn(items[i++]);
  }));
}

async function main() {
  const { values } = parseArgs({ options: { limit: { type: 'string', default: '200' }, 'dry-run': { type: 'boolean', default: false } } });
  const now = new Date();
  const store = await readJson(FINDINGS, {});
  const status = await readJson(STATUS, {});
  const judgments = await readJson(JUDGMENTS, {});
  const policy = await loadPolicy();

  for (const id of Object.keys(judgments)) if (!store[id]) delete judgments[id]; // pruned findings
  const todo = needsJudgment(store, judgments).slice(0, Number(values.limit));
  const apiKey = process.env.ANTHROPIC_API_KEY;
  const model = process.env.QUARANTINED_MODEL || 'claude-haiku-5-5';
  const stats = { queued: todo.length, judged: 0, failed: 0, model };

  if (values['dry-run'] || !apiKey) {
    stats.skipped = values['dry-run'] ? 'dry run' : 'no ANTHROPIC_API_KEY';
  } else {
    await mapLimit(todo, 4, async (f) => {
      try {
        const facts = await extractFacts(f, { apiKey, model });
        judgments[f.id] = { for: f.changedAt, rules: RULES, at: new Date().toISOString(), model, facts };
        stats.judged++;
      } catch (err) {
        stats.failed++;
        console.error(`${f.id}: ${String(err.message ?? err).slice(0, 200)}`);
      }
    });
  }
  await writeJson(JUDGMENTS, sortByKey(judgments));
  const sources = JSON.parse(await readFile('sources.json', 'utf8'));
  const inbox = buildInbox({ store, judgments, policy, status, now, sources });
  inbox.judge = stats;
  await writeJson(INBOX, inbox);
  console.log(JSON.stringify({ ...stats, counts: inbox.counts }));
  if (stats.queued && stats.failed === stats.queued) process.exitCode = 1;
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
