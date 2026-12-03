'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const ak = require('../bin/agentkey.js');

function tempDir(t) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'agentkey-npm-'));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

test('maps Node platforms to release builds', () => {
  assert.deepEqual(ak.target('darwin', 'arm64'), { os: 'darwin', arch: 'arm64' });
  assert.deepEqual(ak.target('darwin', 'x64'), { os: 'darwin', arch: 'amd64' });
  assert.deepEqual(ak.target('linux', 'x64'), { os: 'linux', arch: 'amd64' });
  assert.deepEqual(ak.target('linux', 'arm64'), { os: 'linux', arch: 'arm64' });
  assert.equal(ak.target('win32', 'x64'), null);
  assert.equal(ak.target('freebsd', 'x64'), null);
  assert.equal(ak.target('linux', 'ia32'), null);
  assert.equal(ak.target('darwin', 'arm'), null);
});

test('ships the Secure Enclave helper on macOS only', () => {
  assert.deepEqual(ak.programs('darwin'), ['agentkey', 'agentkey-se']);
  assert.deepEqual(ak.programs('linux'), ['agentkey']);
});

test('finds the data folder like internal/paths', () => {
  const home = '/home/u';
  assert.equal(ak.dataDir({}, 'linux', home), '/home/u/.local/share/agentkey');
  assert.equal(ak.dataDir({ XDG_DATA_HOME: '/x/data' }, 'linux', home), '/x/data/agentkey');
  assert.equal(
    ak.dataDir({ XDG_DATA_HOME: '/x/data' }, 'darwin', '/Users/u'),
    '/Users/u/Library/Application Support/agentkey',
  );
  assert.equal(ak.dataDir({ AGENTKEY_HOME: '/ak' }, 'linux', home), '/ak');
  assert.equal(ak.dataDir({ AGENTKEY_HOME: '/ak' }, 'darwin', home), '/ak');
  assert.equal(ak.dataDir({ AGENTKEY_HOME: 'rel' }, 'linux', home), path.resolve('rel'));
  assert.equal(ak.targetDir('/ak', '0.7.0'), '/ak/bin/0.7.0');
});

test('copies the programs only when they are missing or different', (t) => {
  const tmp = tempDir(t);
  const src = path.join(tmp, 'pkg');
  fs.mkdirSync(src);
  fs.writeFileSync(path.join(src, 'agentkey'), '#!/bin/sh\necho one\n', { mode: 0o644 });
  fs.writeFileSync(path.join(src, 'agentkey-se'), 'helper', { mode: 0o644 });
  const dest = ak.targetDir(path.join(tmp, 'data'), '0.7.0');
  const names = ['agentkey', 'agentkey-se'];

  assert.deepEqual(ak.install(src, dest, names), names);
  for (const d of [path.join(tmp, 'data'), path.join(tmp, 'data', 'bin'), dest]) {
    assert.equal(fs.statSync(d).mode & 0o777, 0o700, d);
  }
  assert.equal(fs.statSync(path.join(dest, 'agentkey')).mode & 0o777, 0o755);
  assert.equal(fs.readFileSync(path.join(dest, 'agentkey'), 'utf8'), '#!/bin/sh\necho one\n');

  const before = fs.statSync(path.join(dest, 'agentkey')).ino;
  assert.deepEqual(ak.install(src, dest, names), []);
  assert.equal(fs.statSync(path.join(dest, 'agentkey')).ino, before);

  // Same size, different content: compared by hash.
  fs.writeFileSync(path.join(src, 'agentkey'), '#!/bin/sh\necho two\n');
  assert.deepEqual(ak.install(src, dest, names), ['agentkey']);
  assert.equal(fs.readFileSync(path.join(dest, 'agentkey'), 'utf8'), '#!/bin/sh\necho two\n');

  fs.writeFileSync(path.join(src, 'agentkey-se'), 'a longer helper');
  assert.deepEqual(ak.install(src, dest, names), ['agentkey-se']);

  assert.deepEqual(fs.readdirSync(dest).sort(), names, 'no temporary files left');
});

test('a missing bundled program fails without leaving files', (t) => {
  const tmp = tempDir(t);
  const dest = path.join(tmp, 'bin', '0.7.0');
  assert.throws(() => ak.install(path.join(tmp, 'nothing'), dest, ['agentkey']), { code: 'ENOENT' });
  assert.deepEqual(fs.readdirSync(dest), []);
});

test('prunes other versions, keeping the running agentkeyd', (t) => {
  const root = path.join(tempDir(t), 'bin');
  for (const v of ['0.5.0', '0.6.0', '0.7.0']) {
    fs.mkdirSync(path.join(root, v), { recursive: true });
    fs.writeFileSync(path.join(root, v, 'agentkey'), v);
  }
  // agentkeyd 0.6.0 is running: it finds agentkey-se next to itself, so its folder stays.
  assert.deepEqual(ak.prune(root, '0.7.0', path.join(root, '0.6.0')), ['0.5.0']);
  assert.deepEqual(fs.readdirSync(root).sort(), ['0.6.0', '0.7.0']);
  // A running agentkeyd whose executable is unknown: nothing is removed.
  assert.deepEqual(ak.prune(root, '0.7.0', null), []);
  // None running.
  assert.deepEqual(ak.prune(root, '0.7.0', undefined), ['0.6.0']);
  assert.deepEqual(fs.readdirSync(root), ['0.7.0']);
});

test('finds the running agentkeyd from its pid file', (t) => {
  const data = tempDir(t);
  assert.equal(ak.daemonDir(data), undefined, 'no pid file');
  fs.writeFileSync(path.join(data, 'agentkeyd.pid'), 'garbage');
  assert.equal(ak.daemonDir(data), undefined, 'unreadable pid');
  fs.writeFileSync(path.join(data, 'agentkeyd.pid'), '2147483646');
  assert.equal(ak.daemonDir(data), undefined, 'stale pid');
  if (process.platform === 'linux' || process.platform === 'darwin') {
    // This test's own process stands in for agentkeyd.
    fs.writeFileSync(path.join(data, 'agentkeyd.pid'), String(process.pid));
    const dir = fs.realpathSync(ak.daemonDir(data));
    const want = [path.dirname(process.execPath), path.dirname(fs.realpathSync(process.execPath))];
    assert.ok(want.map((d) => fs.realpathSync(d)).includes(dir), `${dir} is not node's folder`);
  }
});
