import test from 'node:test';
import assert from 'node:assert/strict';
import { groupConnections } from '../ui/js/connections.js';

const row = (id, path, outbound = 'direct') => ({
  id, path, process: 'chrome.exe', host: 'example.org', up: 5, down: 10, outbound, start: '2026-01-0' + id,
});
const branch = c => c.outbound === 'direct' ? 'direct' : 'tunnel';

test('groups paths case-insensitively and preserves each destination and route', () => {
  const list = [row('1', 'C:/Chrome.exe'), row('2', 'c:/chrome.exe', 'vpn'), row('3', 'D:/chrome.exe')];
  const [other, chrome] = groupConnections(list, false, branch);
  assert.equal(other.connections.length, 1);
  assert.deepEqual(chrome.connections.map(c => c.id), ['2', '1']);
  assert.deepEqual(list.map(c => c.id), ['1', '2', '3']);
  assert.deepEqual([chrome.up, chrome.down, chrome.hosts.get('example.org')], [10, 20, 2]);
  assert.deepEqual([...chrome.routes.keys()], ['vpn', 'direct']);
  assert.equal(groupConnections(list, true, branch)[0].key, chrome.key);
});

test('groups Android packages and recalculates totals after filtering', () => {
  const list = ['1', '2', '3'].map(id => ({ ...row(id, null), process: 'com.android.chrome' }));
  const [group] = groupConnections(list, false, branch);
  const [filtered] = groupConnections(list.slice(1), false, branch);
  assert.equal(group.key, filtered.key);
  assert.equal(filtered.connections.length, 2);
  assert.equal(filtered.down, 20);
  assert.deepEqual(groupConnections([], false, branch), []);
});

test('unidentified connections are separate unless grouped by program', () => {
  const list = ['1', '2'].map(id => ({ ...row(id, ''), process: '' }));
  assert.equal(groupConnections(list, false, branch).length, 2);
  assert.equal(groupConnections(list, true, branch).length, 1);
});
