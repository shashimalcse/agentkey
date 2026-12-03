#!/usr/bin/env node
// Runs the agentkey binary bundled for this platform.
//
// The binaries are first copied to <data>/bin/<version>/, in agentkey's data folder, and run from
// there: `agentkey start` leaves agentkeyd running in the background, and it must not run from
// npx's cache, which npm can delete at any time.
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const OS = { darwin: 'darwin', linux: 'linux' };
const ARCH = { x64: 'amd64', arm64: 'arm64' };

// target maps a Node platform and architecture to Go's names, or null if agentkey has no build.
function target(platform = process.platform, arch = process.arch) {
  if (!OS[platform] || !ARCH[arch]) return null;
  return { os: OS[platform], arch: ARCH[arch] };
}

// programs are the files that make up agentkey on an OS: on macOS, the Secure Enclave helper
// sits next to agentkey.
function programs(goos) {
  return goos === 'darwin' ? ['agentkey', 'agentkey-se'] : ['agentkey'];
}

// dataDir is agentkey's data folder, as internal/paths.DataDir finds it.
function dataDir(env = process.env, platform = process.platform, home = os.homedir()) {
  if (env.AGENTKEY_HOME) return path.resolve(env.AGENTKEY_HOME);
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'agentkey');
  if (env.XDG_DATA_HOME) return path.join(env.XDG_DATA_HOME, 'agentkey');
  return path.join(home, '.local', 'share', 'agentkey');
}

// binDir holds one folder per version; targetDir is the one for this version.
function binDir(data) {
  return path.join(data, 'bin');
}
function targetDir(data, version) {
  return path.join(binDir(data), version);
}

function sameFile(a, b) {
  let sb;
  try {
    sb = fs.statSync(b);
  } catch {
    return false;
  }
  if (fs.statSync(a).size !== sb.size) return false;
  const hash = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
  return hash(a) === hash(b);
}

// install copies each program from src to dest unless dest already has the same file, through a
// temporary file and a rename, so a running copy is never written to. It returns what it copied.
function install(src, dest, names) {
  fs.mkdirSync(dest, { recursive: true, mode: 0o700 });
  const copied = [];
  for (const name of names) {
    const from = path.join(src, name);
    const to = path.join(dest, name);
    if (sameFile(from, to)) continue;
    const tmp = path.join(dest, `.${name}.${process.pid}.${crypto.randomBytes(4).toString('hex')}`);
    try {
      fs.copyFileSync(from, tmp);
      fs.chmodSync(tmp, 0o755);
      fs.renameSync(tmp, to);
    } catch (err) {
      fs.rmSync(tmp, { force: true });
      throw err;
    }
    copied.push(name);
  }
  return copied;
}

// daemonDir is the folder of the running agentkeyd's executable: undefined if none is running,
// null if one is running but its executable can't be found.
function daemonDir(data) {
  let pid;
  try {
    pid = parseInt(fs.readFileSync(path.join(data, 'agentkeyd.pid'), 'utf8'), 10);
  } catch {
    return undefined;
  }
  if (!(pid > 0)) return undefined;
  try {
    process.kill(pid, 0);
  } catch (err) {
    if (err.code === 'ESRCH') return undefined;
  }
  try {
    let exe;
    if (process.platform === 'linux') {
      exe = fs.readlinkSync(`/proc/${pid}/exe`).replace(/ \(deleted\)$/, '');
    } else {
      const ps = spawnSync('ps', ['-o', 'comm=', '-p', String(pid)], { encoding: 'utf8' });
      exe = ps.status === 0 ? ps.stdout.trim() : '';
    }
    return path.isAbsolute(exe) ? path.dirname(exe) : null;
  } catch {
    return null;
  }
}

// prune removes the version folders in root other than keep and the one a running agentkeyd was
// started from: that agentkeyd finds agentkey-se by its own path. It returns what it removed.
function prune(root, keep, running) {
  if (running === null) return [];
  const real = (p) => {
    try {
      return fs.realpathSync(p);
    } catch {
      return p;
    }
  };
  const removed = [];
  for (const name of fs.readdirSync(root)) {
    const dir = path.join(root, name);
    if (name === keep || (running && real(dir) === real(running))) continue;
    fs.rmSync(dir, { recursive: true, force: true });
    removed.push(name);
  }
  return removed;
}

function main() {
  const t = target();
  if (!t) {
    console.error('agentkey runs on macOS and Linux (x64, arm64)');
    process.exit(1);
  }
  const { version } = require('../package.json');
  const src = path.join(__dirname, '..', 'dist', `${t.os}-${t.arch}`);
  if (!fs.existsSync(path.join(src, 'agentkey'))) {
    console.error(`agentkey: this package has no build for ${t.os}-${t.arch}`);
    process.exit(1);
  }
  const data = dataDir();
  const dest = targetDir(data, version);
  try {
    install(src, dest, programs(t.os));
  } catch (err) {
    console.error(`agentkey: cannot copy the programs to ${dest}: ${err.message}`);
    process.exit(1);
  }

  const res = spawnSync(path.join(dest, 'agentkey'), process.argv.slice(2), { stdio: 'inherit' });

  try {
    prune(binDir(data), version, daemonDir(data));
  } catch {
    // best effort: an old version left behind is only disk space
  }
  if (res.error) {
    console.error(`agentkey: ${res.error.message}`);
    process.exit(1);
  }
  if (res.signal) {
    console.error(`agentkey: killed by ${res.signal}`);
    process.exit(1);
  }
  process.exit(res.status);
}

module.exports = { target, programs, dataDir, binDir, targetDir, install, daemonDir, prune };

if (require.main === module) main();
