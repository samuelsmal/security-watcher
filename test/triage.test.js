import { test } from 'node:test';
import assert from 'node:assert/strict';
import '../site/triage.js';

const { create } = globalThis.SW_TRIAGE;
const mem = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, v) }; };
const v1 = { id: 'CVE-2026-1', changedAt: '2026-12-10T05:00:00.000Z' };
const v2 = { ...v1, changedAt: '2026-12-12T05:00:00.000Z' }; // escalated version of the same finding
const other = { id: 'CVE-2026-2', changedAt: '2026-12-12T05:00:00.000Z' };

test('first visit sets a baseline; later findings are new until seen', () => {
  const s = mem();
  const t = create(s);
  assert.equal(t.fresh, true);
  t.baseline([v1]);
  assert.equal(t.status(v1), 'seen');
  const t2 = create(s); // next visit, same browser
  assert.equal(t2.fresh, false);
  assert.equal(t2.status(other), 'new');
  t2.markSeen([other]);
  assert.equal(create(s).status(other), 'seen');
});

test('dismiss, undo, and escalation brings a dismissed finding back', () => {
  const t = create(mem());
  t.baseline([]);
  t.dismiss(v1);
  assert.equal(t.status(v1), 'dismissed');
  assert.equal(t.status(v2), 'escalated', 'a newer version of a dismissed finding resurfaces');
  t.dismiss(v2);
  assert.equal(t.status(v2), 'dismissed');
  t.undo(v2);
  assert.equal(t.status(v2), 'seen', 'undo keeps it seen');
});

test('prune forgets findings no longer in the inbox; broken storage degrades gracefully', () => {
  const t = create(mem());
  t.baseline([v1, other]);
  t.dismiss(other);
  t.prune([v1]);
  assert.deepEqual(Object.keys(t._state().dismissed), []);
  assert.deepEqual(Object.keys(t._state().seen), ['CVE-2026-1@2026-12-10T05:00:00.000Z']);
  const broken = create({ getItem: () => { throw new Error('denied'); }, setItem: () => { throw new Error('denied'); } });
  broken.dismiss(v1);
  assert.equal(broken.status(v1), 'dismissed', 'works in memory when storage is blocked');
  assert.equal(create({ getItem: () => '{not json', setItem() {} }).fresh, true);
});

test('marking an escalated finding as seen turns it into a normal open finding', () => {
  const t = create(mem());
  t.baseline([]);
  t.dismiss(v1);
  assert.equal(t.status(v2), 'escalated');
  t.markSeen([v2]);
  assert.equal(t.status(v2), 'seen');
});
