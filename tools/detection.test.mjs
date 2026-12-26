// Run with node --test tools/detection.test.mjs (Node 22+).
import test from 'node:test';
import assert from 'node:assert/strict';
import { Detector } from '../ui/js/detection.js';

const row = { process: 'reader.exe', network: 'tcp', host: 'video.example.org', ip: '203.0.113.1',
  up: 512, down: 0, start: new Date(0).toISOString(), outbound: 'direct' };
const attempts = (changes = {}) => ['1', '2'].map(id => ({ ...row, id, ...changes }));
const log = (id, text, level = 'info') => ({ seq: id, level, source: 'core', text: '[' + id + ' 4s] ' + text });
const error = (id, host, outbound = 'direct[direct]') =>
  log(id, 'connection: open connection to ' + host + ':443 using outbound/' + outbound + ': timeout', 'error');

test('only two distinct stalled direct TCP requests count', () => {
  const d = new Detector();
  assert.deepEqual(d.inspect(attempts(), [], 4000), []);
  for (const change of [{ network: 'udp' }, { outbound: 'vpn' }, { ip: '192.168.1.1' },
    { host: 'nas.local' }, { up: 0 }, { down: 2 }]) {
    assert.deepEqual(d.inspect(attempts(change), [], 6000), []);
  }
  for (let i = 0; i < 3; i++) assert.deepEqual(d.inspect(attempts().slice(0, 1), [], 6000), []);
  const [item] = d.inspect(attempts(), [], 7000);
  assert.equal(item.name, row.host);
  assert.equal(item.process, row.process);
  assert.deepEqual(d.inspect(attempts({ down: 1024 }), [], 8000), []);
});

test('direct errors retain process identity across polls, expire and can be dismissed', () => {
  const d = new Detector();
  const process = id => log(id, 'router: found process path: C:\\Apps\\reader.exe, user: test');
  d.inspect([], [process(1), process(2)], 0);
  const errors = [error(1, row.host), error(2, row.host)];
  assert.equal(d.inspect([], errors, 5000)[0].process, row.process);
  assert.deepEqual(d.inspect([], [], 126000), []);
  d.dismiss(row.host);
  assert.deepEqual(d.inspect([], errors, 127000), []);
  assert.deepEqual(d.inspect([], [error(3, 'foo.example', 'vless[x]'), error(4, 'foo.example', 'vless[x]')]), []);
});

test('Android package is suggested on repeated direct IP errors, excluding LAN', () => {
  const d = new Detector();
  const fail = (id, ip) => [log(id, 'router: found package name: com.example.reader'), error(id, ip)];
  assert.deepEqual(d.inspect([], [...fail(1, '10.0.0.2'), ...fail(2, '10.0.0.2')]), []);
  const [item] = d.inspect([], [...fail(3, row.ip), ...fail(4, row.ip)]);
  assert.equal(item.name, 'app:com.example.reader');
  assert.equal(item.process, 'com.example.reader');
});
