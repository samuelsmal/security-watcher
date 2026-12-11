// Anthropic Messages API over fetch (no SDK). Every call is a single, independent request:
// one user message, no tools, no history. Only the static system prompt is cached.
import { request } from '../lib/http.js';

const API = 'https://api.anthropic.com/v1/messages';

export async function complete({ apiKey, model, system, user, maxTokens = 1500, fetchImpl }) {
  const body = {
    model,
    max_tokens: maxTokens,
    system: [{ type: 'text', text: system, cache_control: { type: 'ephemeral' } }],
    messages: [{ role: 'user', content: user }],
  };
  const init = { method: 'POST', headers: { 'x-api-key': apiKey, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' }, body: JSON.stringify(body), timeoutMs: 90_000 };
  const res = fetchImpl ? await fetchImpl(API, init) : await request(API, init);
  const json = await res.json();
  const text = (json.content ?? []).filter((c) => c.type === 'text').map((c) => c.text).join('');
  return { text, stopReason: json.stop_reason ?? null, usage: json.usage ?? {} };
}

/** First balanced top-level JSON object in the text, parsed; null if none. */
export function extractJson(text) {
  const start = text.indexOf('{');
  if (start < 0) return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
    } else if (c === '"') inStr = true;
    else if (c === '{') depth++;
    else if (c === '}' && --depth === 0) {
      try {
        return JSON.parse(text.slice(start, i + 1));
      } catch {
        return null;
      }
    }
  }
  return null;
}
