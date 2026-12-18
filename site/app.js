'use strict';
{
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const https = (u) => (typeof u === 'string' && u.startsWith('https://') ? u : null);
const key = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, '_');
// ISO order (YYYY-MM-DD HH:MM, 24 h) in the browser's time zone, always with the zone name; date-only values stay dates.
const parts = (d, o) => Object.fromEntries(new Intl.DateTimeFormat('en-GB', o).formatToParts(d).map((x) => [x.type, x.value]));
const ymd = (p) => `${p.year}-${p.month}-${p.day}`;
const fmt = (iso) => { const d = new Date(iso); if (Number.isNaN(d.getTime())) return ''; const p = parts(d, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short' }); return `${ymd(p)} ${p.hour}:${p.minute} ${p.timeZoneName}`; };
const when = (iso) => { if (/T\d{2}:\d{2}/.test(String(iso))) return fmt(iso); const d = new Date(iso); return Number.isNaN(d.getTime()) ? '' : ymd(parts(d, { year: 'numeric', month: '2-digit', day: '2-digit', timeZone: 'UTC' })); };
const TABS = ['alert', 'watch', 'pending', 'ignore', 'sources'];

let tab = 'alert', inbox = null;
const state = { sort: 'score', tech: '', etype: '', q: '', kevOnly: false, onlyNew: false, hideDismissed: false };
let triage = null; // per-browser seen/dismissed state (triage.js)
const TRIAGE_TABS = ['alert', 'watch'];
let baselineNote = false;
try { Object.assign(state, JSON.parse(localStorage.getItem('sw-filters') || '{}')); } catch { /* storage unavailable */ }
const save = () => { try { localStorage.setItem('sw-filters', JSON.stringify(state)); } catch { /* storage unavailable */ } };

// Products come from the judge; pending items only have collector areas.
const techOf = (f) => (f.products && f.products.filter((p) => p !== 'other').length ? f.products.filter((p) => p !== 'other') : (f.areas || []).map((a) => 'area:' + a));
const techLabel = (t) => (t.startsWith('area:') ? window.SW_LABELS.area(t.slice(5)) + ' (area)' : window.SW_LABELS.product(t));
const techGroup = (t) => (t.startsWith('area:') ? window.SW_LABELS.area(t.slice(5)) : window.SW_LABELS.productGroup(t));
const SORTS = {
  score: (a, b) => (b.score ?? -1) - (a.score ?? -1) || (b.published ?? '').localeCompare(a.published ?? ''),
  published: (a, b) => (b.published ?? '').localeCompare(a.published ?? ''),
  judged: (a, b) => (b.judgedAt ?? b.changedAt ?? '').localeCompare(a.judgedAt ?? a.changedAt ?? ''),
  cvss: (a, b) => (b.cvss ?? -1) - (a.cvss ?? -1) || (b.score ?? -1) - (a.score ?? -1),
};

function applyFilters(items) {
  const q = state.q.trim().toLowerCase();
  return items
    .filter((f) => !state.tech || techOf(f).includes(state.tech))
    .filter((f) => !state.etype || (f.eventType || f.kind) === state.etype)
    .filter((f) => !state.kevOnly || f.kev)
    .filter((f) => !q || [f.title, f.id, ...(f.packages || [])].some((x) => String(x || '').toLowerCase().includes(q)))
    .filter((f) => !triageOn() || !state.onlyNew || ['new', 'escalated'].includes(triage.status(f)))
    .filter((f) => !triageOn() || !state.hideDismissed || triage.status(f) !== 'dismissed')
    .sort(SORTS[state.sort] || SORTS.score)
    .sort((a, b) => (triageOn() ? Number(triage.status(a) === 'dismissed') - Number(triage.status(b) === 'dismissed') : 0)); // dismissed sink to the bottom (stable sort)
}

function fillTech(values, current) {
  const counts = new Map();
  for (const v of values) counts.set(v, (counts.get(v) || 0) + 1);
  if (current && !counts.has(current)) counts.set(current, 0);
  const byGroup = new Map();
  for (const [v, n] of counts) { const g = techGroup(v); byGroup.set(g, [...(byGroup.get(g) || []), [v, n]]); }
  const groups = [...byGroup].sort((a, b) => b[1].reduce((s, x) => s + x[1], 0) - a[1].reduce((s, x) => s + x[1], 0));
  $('tech').innerHTML = '<option value="">All</option>' + groups.map(([g, items]) => `<optgroup label="${esc(g)}">${items.sort((a, b) => b[1] - a[1]).map(([v, n]) => `<option value="${esc(v)}">${esc(techLabel(v))} (${n})</option>`).join('')}</optgroup>`).join('');
  $('tech').value = current;
}

function fillSelect(id, values, current) {
  const counts = new Map();
  for (const v of values) counts.set(v, (counts.get(v) || 0) + 1);
  const opts = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  if (current && !counts.has(current)) opts.push([current, 0]);
  $(id).innerHTML = '<option value="">All</option>' + opts.map(([v, n]) => `<option value="${esc(v)}">${esc(human(v))} (${n})</option>`).join('');
  $(id).value = current;
}

function explain(t) {
  const th = inbox?.policy?.thresholds || {};
  for (const el of document.querySelectorAll('[data-th]')) if (th[el.dataset.th] != null) el.textContent = th[el.dataset.th];
  const text = {
    alert: `Act today. Score ${th.alert ?? '?'} or more: typically exploited in the wild, a malicious or compromised release, a vendor breach exposing credentials, or a critical flaw reachable without authentication, in a product your stack relies on.`,
    watch: `Read when you have time. Score ${th.watch ?? '?'} to ${th.alert ?? '?'}: relevant to your stack but not urgent, such as high severity without known exploitation, issues that need an unusual setup, or useful incident write-ups. Unclear relevance is capped here.`,
    pending: 'Collected but not judged yet. The next collector run retries these.',
    ignore: `Score below ${th.watch ?? '?'}, keyword false positives, or products outside your stack. Kept for 14 days so you can check the judge.`,
    sources: 'Where findings come from, and how each source did in the last collector run.',
  };
  $('explain').textContent = (text[t] || '') + (t === 'sources' ? '' : ' Score = sum of signal points (exploitation, severity, impact) × the product\'s weight in your profile ÷ 3.');
}

const L = window.SW_LABELS;
const human = (s) => { const t = String(s || '').replace(/-/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1); };

// "Affects" row: products the judge identified, grouped by area; pending items fall back to collector areas.
function affectsHtml(f) {
  const groups = new Map();
  const prods = (f.products || []).filter((p) => p !== 'other');
  if (prods.length) for (const p of prods) { const g = L.productGroup(p); groups.set(g, [...(groups.get(g) || []), L.product(p)]); }
  else for (const a of f.areas || []) groups.set(L.area(a), []);
  const parts = [...groups].map(([g, names]) => `<span class="aff"><span class="grp">${esc(g)}</span>${names.map((n) => `<span class="tech">${esc(n)}</span>`).join('')}</span>`);
  const pk = (f.affected || []).slice(0, 4).map((a) => {
    const range = a.vulnerable ? ` ${esc(a.vulnerable)}` : '';
    const fix = a.patched ? ` → fixed in ${esc(a.patched)}` : ' → no fix yet';
    return `<li><span class="eco">${esc(L.ecosystem(a.ecosystem))}</span> <code>${esc(a.name)}</code>${range}${fix}</li>`;
  });
  const more = (f.affected || []).length > 4 ? `<li>and ${(f.affected.length - 4)} more packages</li>` : '';
  if (!parts.length && !pk.length) return '';
  return `<div class="affects"><b>Affects</b>${parts.join('')}${pk.length ? `<ul class="pkgs">${pk.join('')}${more}</ul>` : ''}</div>`;
}

const triageOn = () => triage && TRIAGE_TABS.includes(tab);

function card(f) {
  const st = triageOn() ? triage.status(f) : null;
  const pill = st === 'escalated' ? '<span class="pill esc">Escalated since dismissed</span>' : st === 'new' ? '<span class="pill new">NEW</span>' : '';
  const url = https(f.url);
  const chips = [
    f.kev ? '<span class="chip hot">Known exploited</span>' : '',
    f.malware ? '<span class="chip hot">Malicious package</span>' : '',
    f.cvss != null ? `<span class="chip sev">CVSS ${esc(f.cvss)}</span>` : f.severity ? `<span class="chip sev">${esc(f.severity)}</span>` : '',
    `<span class="chip">${esc(human(f.eventType || f.kind))}</span>`,
    f.score != null ? `<span class="chip">score ${esc(f.score)}</span>` : '',
    f.injectionSuspected ? '<span class="chip hot">Suspected injection</span>' : '',
    `<span>${esc(f.id)}</span>`,
    f.published ? `<span>published ${esc(when(f.published))}</span>` : '',
  ].join('');
  const reasons = (f.reasons || []).filter((r) => !r.startsWith('affects ')).join(' · ');
  return `<article class="f${st === 'dismissed' ? ' is-dismissed' : ''}${st === 'new' || st === 'escalated' ? ' is-new' : ''}">
    <div><h2>${pill}${url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(f.title)}</a>` : esc(f.title)}</h2>${affectsHtml(f)}${reasons ? `<p>${esc(reasons)}</p>` : ''}${f.summary ? `<p class="says">Source says: ${esc(f.summary)}</p>` : ''}<div class="meta">${chips}</div></div>
    <div class="act">${st ? `<button type="button" data-id="${esc(f.id)}" data-act="${st === 'dismissed' ? 'undo' : 'dismiss'}">${st === 'dismissed' ? 'Undo' : 'Dismiss'}</button>` : ''}</div>
  </article>`;
}

function sourcesHtml(list) {
  const row = (s) => {
    const u = https(s.url);
    const health = !s.enabled ? 'switched off' : s.ok === false ? `failing: ${s.error || 'error'}` : s.ok ? `${s.items != null ? `${s.items} items, ` : ''}${s.kept ?? 0} kept in last run` : 'not run yet';
    return `<div class="ig"><b>${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(s.label)}</a>` : esc(s.label)}</b> — ${esc(s.kind)} <span class="mute">(${esc(health)})</span></div>`;
  };
  const on = list.filter((s) => s.enabled), off = list.filter((s) => !s.enabled);
  return on.map(row).join('') + (off.length ? `<p class="empty off">Switched off in sources.json</p>${off.map(row).join('')}` : '');
}

function render() {
  if (!inbox) return;
  const lists = { alert: inbox.alert || [], watch: inbox.watch || [], pending: inbox.pending || [], ignore: inbox.ignore || [], sources: (inbox.sources || []).filter((s) => s.enabled) };
  const open = (xs) => (triage ? xs.filter((f) => triage.status(f) !== 'dismissed') : xs);
  const fresh = (xs) => (triage ? xs.filter((f) => ['new', 'escalated'].includes(triage.status(f))).length : 0);
  $('nAlert').textContent = open(lists.alert).length;
  for (const t of TABS) {
    const n = t === 'pending' ? (inbox.counts?.pending ?? lists.pending.length) : lists[t].length;
    const nn = TRIAGE_TABS.includes(t) ? fresh(lists[t]) : 0;
    $('c-' + t).innerHTML = ` ${esc(n)}${nn ? ` · <span class="newc">${esc(nn)} new</span>` : ''}`;
  }
  for (const b of document.querySelectorAll('nav button')) b.setAttribute('aria-selected', String(b.dataset.tab === tab));
  const empty = { alert: 'No open alerts.', watch: 'Nothing on the watch list.', pending: 'Nothing waiting for the judge.', ignore: 'No ignored findings in the last 14 days.' };
  explain(tab);
  $('tools').hidden = tab === 'sources';
  if (tab === 'sources') { $('list').innerHTML = sourcesHtml(inbox.sources || []); return; }
  const all = lists[tab];
  fillTech(all.flatMap(techOf), state.tech);
  fillSelect('etype', all.map((f) => f.eventType || f.kind).filter(Boolean), state.etype);
  $('sort').value = state.sort; $('q').value = state.q; $('kevOnly').checked = state.kevOnly;
  $('onlyNew').checked = state.onlyNew; $('hideDismissed').checked = state.hideDismissed;
  $('tools').classList.toggle('no-triage', !triageOn());
  $('markSeen').disabled = !triage || ![...lists.alert, ...lists.watch].some((f) => ['new', 'escalated'].includes(triage.status(f)));
  const shown = applyFilters(all);
  const filtered = shown.length !== all.length ? `<p class="shown">Showing ${shown.length} of ${all.length}</p>` : '';
  const note = baselineNote && triageOn() ? '<p class="note">First visit in this browser: everything listed now counts as seen. New and escalated findings get a NEW marker until you dismiss them or mark them as seen. This is stored only in this browser.</p>' : '';
  $('list').innerHTML = note + filtered + (shown.map((f) => card(f)).join('') || `<p class="empty">${all.length ? 'Nothing matches these filters.' : empty[tab]}</p>`);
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

for (const id of ['sort', 'tech', 'etype']) $(id).addEventListener('change', (e) => { state[id] = e.target.value; save(); render(); });
$('kevOnly').addEventListener('change', (e) => { state.kevOnly = e.target.checked; save(); render(); });
for (const id of ['onlyNew', 'hideDismissed']) $(id).addEventListener('change', (e) => { state[id] = e.target.checked; save(); render(); });
$('markSeen').addEventListener('click', () => { if (!triage) return; triage.markSeen([...(inbox.alert || []), ...(inbox.watch || [])]); baselineNote = false; render(); });
$('list').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-act]');
  if (!b || !triage) return;
  const f = [...(inbox.alert || []), ...(inbox.watch || [])].find((x) => x.id === b.dataset.id);
  if (!f) return;
  if (b.dataset.act === 'dismiss') triage.dismiss(f); else triage.undo(f);
  render();
});
let qTimer;
$('q').addEventListener('input', (e) => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.q = e.target.value; save(); render(); }, 150); });
document.querySelector('nav').addEventListener('click', (e) => { const b = e.target.closest('button[data-tab]'); if (b) { tab = b.dataset.tab; render(); } });

(async () => {
  try {
    const res = await fetch('inbox.json', { cache: 'no-store' });
    if (!res.ok) throw new Error(res.status);
    inbox = await res.json();
    if (window.SW_TRIAGE) {
      let storage = null;
      try { storage = window.localStorage; } catch { /* blocked */ }
      triage = window.SW_TRIAGE.create(storage);
      triage.prune([...(inbox.alert || []), ...(inbox.watch || []), ...(inbox.ignore || []), ...(inbox.pending || [])]);
      if (triage.fresh) { triage.baseline([...(inbox.alert || []), ...(inbox.watch || [])]); baselineNote = true; }
    }
    showRun(inbox);
    render();
  } catch {
    $('run').textContent = '';
    $('list').innerHTML = '<p class="empty">No inbox published yet. It appears after the next collector run.</p>';
  }
})();
}
