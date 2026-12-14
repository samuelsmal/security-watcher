'use strict';
// Per-browser triage state: which finding versions were seen and which were dismissed.
// A version is the finding id plus its last-change time, so a finding that escalates
// (KEV, malicious release, higher severity, new area) counts as new again and a dismissal
// of the older version no longer hides it.
(function (root) {
  const STORE = 'sw-triage-v1';

  const versionKey = (f) => `${f.id}@${f.changedAt || ''}`;

  function empty() {
    return { v: 1, seen: {}, dismissed: {} };
  }

  function create(storage) {
    let st = empty();
    let fresh = true;
    try {
      const raw = storage && storage.getItem(STORE);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.v === 1) {
          st = { v: 1, seen: parsed.seen || {}, dismissed: parsed.dismissed || {} };
          fresh = false;
        }
      }
    } catch { /* storage unavailable or corrupt: start empty */ }

    const save = () => {
      try { storage && storage.setItem(STORE, JSON.stringify(st)); } catch { /* storage unavailable */ }
    };

    return {
      /** True until the first baseline is stored in this browser. */
      get fresh() { return fresh; },

      /** 'dismissed' | 'escalated' | 'new' | 'seen' */
      status(f) {
        const d = st.dismissed[f.id];
        if (d && d.version === versionKey(f)) return 'dismissed';
        if (st.seen[versionKey(f)]) return 'seen'; // includes an escalation you already marked as seen
        return d ? 'escalated' : 'new';
      },

      dismiss(f, now = new Date().toISOString()) {
        st.dismissed[f.id] = { at: now, version: versionKey(f) };
        st.seen[versionKey(f)] = now;
        save();
      },

      undo(f) {
        delete st.dismissed[f.id];
        save();
      },

      markSeen(items, now = new Date().toISOString()) {
        for (const f of items) st.seen[versionKey(f)] = now;
        save();
      },

      /** First visit: everything listed now is the starting point, not "new". */
      baseline(items, now = new Date().toISOString()) {
        for (const f of items) st.seen[versionKey(f)] = now;
        fresh = false;
        save();
      },

      /** Forget findings that are no longer in the inbox. */
      prune(allItems) {
        const ids = new Set(allItems.map((f) => f.id));
        for (const k of Object.keys(st.seen)) if (!ids.has(k.slice(0, k.lastIndexOf('@')))) delete st.seen[k];
        for (const id of Object.keys(st.dismissed)) if (!ids.has(id)) delete st.dismissed[id];
        save();
      },

      _state: () => st,
    };
  }

  const api = { create, versionKey, STORE };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SW_TRIAGE = api;
})(typeof window !== 'undefined' ? window : globalThis);
