import test from 'node:test';
import assert from 'node:assert/strict';
import { Metrics, collisions, volume } from '../ui/js/metrics.js';

const start = new Date(2026, 11, 31, 23, 59, 58).getTime();
const at = n => new Date(start + n * 1000);
const conn = (id, up, down, outbound = 'direct') => ({
  id, up, down, outbound, process: 'browser.exe', path: 'C:/Private/browser.exe',
  host: 'site' + id + '.example', start: '1',
});
const snapshot = (up, down, connections, since = 1) => ({
  status: { phase: 'running', since }, traffic: { up_total: up, down_total: down }, connections,
});

test('counts deltas only, separates unknown traffic and aggregates over midnight', () => {
  const m = new Metrics();
  m.sample(snapshot(70, 90, [conn(1, 50, 80)]), at(0));
  m.sample(snapshot(85, 100, [conn(1, 60, 85), conn(2, 1, 3, 'Paris')]), at(1));
  m.sample(snapshot(90, 110, [conn(2, 2, 8, 'Paris')]), at(2));
  assert.deepEqual(m.summary(7, at(2)).total, { up: 20, down: 20, direct: 15, vpn: 10 });
  assert.equal(volume(m.summary(1, at(2)).bars[0]), 15);
  assert.equal(volume(m.summary(7, at(2)).apps[0]), 25);
  assert.equal(m.history.length, 2);
  assert.ok(!JSON.stringify(m).includes('Private'));
});

test('restarts, paused recording, large gaps and reset counters never add historical bytes', () => {
  const m = new Metrics();
  m.sample(snapshot(1, 1, []), at(0));
  m.sample(snapshot(300, 500, []), at(1 + 20));
  m.sample(snapshot(400, 600, [], 2), at(22));
  m.sample(snapshot(10, 10, [], 2), at(23));
  m.reset();
  m.sample(snapshot(100, 100, [], 2), at(24));
  assert.equal(volume(m.summary(30, at(24)).total), 0);
});

test('bounds history, prunes old days and limits attribution to measured traffic', () => {
  const m = new Metrics();
  m.sample(snapshot(0, 0, []), at(0));
  m.sample(snapshot(4, 2, Array.from({ length: 500 }, (_, i) => conn(i, 100, 200))), at(1));
  assert.equal(m.history.length, 300);
  assert.equal(m.summary(1, at(1)).total.direct, 6);
  const loaded = new Metrics(JSON.parse(JSON.stringify(m)));
  loaded.prune(new Date(2027, 0, 30));
  assert.deepEqual(loaded.days, {});
  assert.equal(loaded.history.length, 0);
});

test('duplicate detection respects disabled rules, network, matching mode and target', () => {
  const rule = { name: 'first', enabled: true, apps: ['B','A'], route: { kind: 'direct' } };
  const duplicate = { ...rule, name: 'second', apps: ['A','B'] };
  const conflict = { ...rule, name: 'third', route: { kind: 'proxy' } };
  assert.deepEqual(collisions([rule, duplicate, conflict, { ...rule, enabled: false },
    { ...rule, network: 'tcp' }, { ...rule, match_all: true }]), [
    { first: 'first', second: 'second', conflict: false },
    { first: 'first', second: 'third', conflict: true },
  ]);
});
