'use strict';
{
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const https = (u) => (typeof u === 'string' && u.startsWith('https://') ? u : null);
const key = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, '_');
const fmt = (iso) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? '' : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }); };
const day = (iso) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString([], { dateStyle: 'medium' }); };
const TABS = ['alert', 'watch', 'pending', 'ignore', 'sources'];

let tab = 'alert', inbox = null;

function card(f) {
  const url = https(f.url);
  const chips = [
    f.kev ? '<span class="chip hot">Known exploited</span>' : '',
    f.malware ? '<span class="chip hot">Malicious package</span>' : '',
    f.cvss != null ? `<span class="chip sev">CVSS ${esc(f.cvss)}</span>` : f.severity ? `<span class="chip sev">${esc(f.severity)}</span>` : '',
    f.eventType ? `<span class="chip">${esc(f.eventType)}</span>` : `<span class="chip">${esc(f.kind)}</span>`,
    f.score != null ? `<span class="chip">score ${esc(f.score)}</span>` : '',
    f.injectionSuspected ? '<span class="chip hot">Suspected injection</span>' : '',
    `<span>${esc(f.id)}</span>`,
    f.published ? `<span>published ${esc(day(f.published))}</span>` : '',
  ].join('');
  const reasons = (f.reasons || []).join(' · ');
  return `<article class="f">
    <div><h2>${esc(f.title)}</h2>${reasons ? `<p>${esc(reasons)}</p>` : ''}${f.summary ? `<p style="color:var(--mute);font-size:14px">Source says: ${esc(f.summary)}</p>` : ''}<div class="meta">${chips}</div></div>
    <div class="act">${url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Source</a>` : ''}</div>
  </article>`;
}

function sourcesHtml(list) {
  const row = (s) => {
    const u = https(s.url);
    const health = !s.enabled ? 'switched off' : s.ok === false ? `failing: ${s.error || 'error'}` : s.ok ? `${s.items != null ? `${s.items} items, ` : ''}${s.kept ?? 0} kept in last run` : 'not run yet';
    return `<div class="ig"><b>${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(s.label)}</a>` : esc(s.label)}</b> — ${esc(s.kind)} <span style="color:var(--mute)">(${esc(health)})</span></div>`;
  };
  const on = list.filter((s) => s.enabled), off = list.filter((s) => !s.enabled);
  return on.map(row).join('') + (off.length ? `<p class="empty" style="padding:16px 0 4px">Switched off in sources.json</p>${off.map(row).join('')}` : '');
}

function render() {
  if (!inbox) return;
  const lists = { alert: inbox.alert || [], watch: inbox.watch || [], pending: inbox.pending || [], ignore: inbox.ignore || [], sources: (inbox.sources || []).filter((s) => s.enabled) };
  $('nAlert').textContent = lists.alert.length;
  for (const t of TABS) $('c-' + t).textContent = ` ${t === 'pending' ? (inbox.counts?.pending ?? lists.pending.length) : lists[t].length}`;
  for (const b of document.querySelectorAll('nav button')) b.setAttribute('aria-selected', String(b.dataset.tab === tab));
  const empty = { alert: 'No open alerts.', watch: 'Nothing on the watch list.', pending: 'Nothing waiting for the judge.', ignore: 'No ignored findings in the last 14 days.' };
  if (tab === 'sources') { $('list').innerHTML = sourcesHtml(inbox.sources || []); return; }
  $('list').innerHTML = lists[tab].map((f) => card(f)).join('') || `<p class="empty">${empty[tab]}</p>`;
}

function showRun(r) {
  const j = r.judge || {};
  $('run').textContent = `Updated ${fmt(r.generatedAt)} · collector ran ${fmt(r.collector?.lastRun)} · judged ${j.judged ?? 0} of ${j.queued ?? 0} queued`;
  const w = [];
  const age = r.collector?.lastRun ? (Date.now() - Date.parse(r.collector.lastRun)) / 36e5 : Infinity;
  if (age > 30) w.push('The collector has not run in over 30 hours: check the GitHub Actions workflow.');
  if (j.skipped) w.push('The judge is not running: the ANTHROPIC_API_KEY repository secret is missing.');
  if (j.failed) w.push(`${j.failed} judge calls failed and will be retried.`);
  if (r.collector?.failingSources?.length) w.push(`Sources failing in the last run: ${r.collector.failingSources.join(', ')}.`);
  $('warn').textContent = w.join(' ');
}

document.querySelector('nav').addEventListener('click', (e) => { const b = e.target.closest('button[data-tab]'); if (b) { tab = b.dataset.tab; render(); } });

(async () => {
  try {
    const res = await fetch('inbox.json', { cache: 'no-store' });
    if (!res.ok) throw new Error(res.status);
    inbox = await res.json();
    showRun(inbox);
    render();
  } catch {
    $('run').textContent = '';
    $('list').innerHTML = '<p class="empty">No inbox published yet. It appears after the next collector run.</p>';
  }
})();
}
