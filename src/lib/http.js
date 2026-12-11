// fetch wrapper: timeout, retries with backoff. Behind an HTTPS proxy run node with NODE_USE_ENV_PROXY=1.

const UA = 'security-watch/0.1 (+personal security monitoring; low volume)';

export class HttpError extends Error {
  constructor(status, url, detail = '') {
    super(`HTTP ${status} for ${url}${detail ? `: ${detail}` : ''}`);
    this.status = status;
  }
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function request(url, { retries = 2, timeoutMs = 30_000, headers = {}, ...init } = {}) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        ...init,
        headers: { 'user-agent': UA, ...headers },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.status === 429 || res.status >= 500) {
        const retryAfter = Number(res.headers.get('retry-after'));
        throw Object.assign(new HttpError(res.status, url), {
          retryAfterMs: retryAfter > 0 ? retryAfter * 1000 : null,
        });
      }
      if (!res.ok) {
        const detail = (await res.text().catch(() => '')).replace(/\s+/g, ' ').slice(0, 300);
        throw Object.assign(new HttpError(res.status, url, detail), { fatal: true });
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (err.fatal || attempt === retries) break;
      await sleep(Math.min(err.retryAfterMs ?? 3000 * 2 ** attempt, 60_000));
    }
  }
  throw lastErr;
}

export const getJson = async (url, opts) => (await request(url, opts)).json();
export const getText = async (url, opts) => (await request(url, opts)).text();
