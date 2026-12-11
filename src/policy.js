// Privileged LLM: compiles the trusted profile.md into data/policy.json. Sees no finding text.
// Runs only when profile.md or the vocabularies change, and never when the policy is locked.
// Usage: node src/policy.js [--force]
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { readJson, writeJson } from './lib/store.js';
import { complete, extractJson } from './judge/llm.js';
import { DEFAULT_POLICY, validatePolicy, PRODUCTS, EVENT_TYPES } from './judge/schemas.js';
import { PRIVILEGED_SYSTEM } from './judge/prompts.js';

export const POLICY = 'data/policy.json';

export const profileHash = (profile) => createHash('sha256').update(profile).update(JSON.stringify([PRODUCTS, EVENT_TYPES])).digest('hex').slice(0, 16);

export async function loadPolicy() {
  return validatePolicy(await readJson(POLICY, DEFAULT_POLICY));
}

async function main() {
  const { values } = parseArgs({ options: { force: { type: 'boolean', default: false } } });
  const profile = await readFile('profile.md', 'utf8');
  const hash = profileHash(profile);
  const current = await loadPolicy();
  if (current.locked) return console.log(JSON.stringify({ policy: 'locked' }));
  if (current.profileHash === hash && !values.force) return console.log(JSON.stringify({ policy: 'up to date', profileHash: hash }));
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) return console.log(JSON.stringify({ policy: 'skipped: no ANTHROPIC_API_KEY' }));
  const model = process.env.PRIVILEGED_MODEL || 'claude-sonnet-5-5';
  let raw = null;
  try {
    const { text } = await complete({ apiKey, model, system: PRIVILEGED_SYSTEM, user: `<profile>\n${profile}\n</profile>`, maxTokens: 3000 });
    raw = extractJson(text);
    if (!raw) throw new Error('privileged LLM returned no JSON');
  } catch (err) {
    // Keep scoring with the current (or default) policy; the judge still runs.
    console.error(`policy not compiled, keeping current policy: ${String(err.message ?? err).slice(0, 400)}`);
    return;
  }
  const policy = validatePolicy({ ...raw, locked: false, profileHash: hash });
  await writeJson(POLICY, policy);
  console.log(JSON.stringify({ policy: 'compiled', profileHash: hash, model, thresholds: policy.thresholds }));
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
