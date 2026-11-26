'use strict';
// 1.11 — dragon-axd: the resident iOS accessibility reader (lanes/ios-native/dragon-axd.swift).
//
// AXe spawns one process per read and loads Apple's simulator frameworks each time: ~220 ms a read,
// and ~1 s of that is spent before the first answer of every process. dragon-axd links the same
// FBSimulatorControl/FBControlCore that AXe ships (MIT, Meta), stays up for the session's simulator,
// and answers a read in ~65 ms on the N0 bench (19/11). Its tree is AXe's describe-ui JSON
// (both come from FBAccessibilityElement.serialize, nested), so the iOS driver reads either.
//
// It is compiled on the user's Mac at first use (swiftc ships with Xcode, which the iOS lane already
// needs), against the AXe that device.setup installed; the binary is keyed by a hash of the source,
// the AXe frameworks' path and the compiler, so an AXe or Xcode update builds a fresh one. Anything
// that fails here (no swiftc, a changed AXe interface, a crash, a timeout) leaves the driver on AXe:
// slower, never broken. DRAGON_AXD=0 turns it off.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile, spawn } = require('node:child_process');
const setup = require('../device-setup.cjs');

const SRC_DIR = path.join(__dirname, 'ios-native');
const SRC = path.join(SRC_DIR, 'dragon-axd.swift');
const STUB = path.join(SRC_DIR, 'stub');
const binDir = () => path.join(setup.ROOT(), 'bin');
const enabled = () => process.platform === 'darwin' && process.env.DRAGON_AXD !== '0';

const exec = (cmd, args, timeoutMs = 120000) => new Promise((resolve, reject) => {
  execFile(cmd, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (e, out, err) => (e ? reject(Object.assign(e, { stderr: String(err || '') })) : resolve(String(out))));
});

// AXe's Homebrew wrapper is `exec "<cellar>/libexec/axe" "$@"`; its frameworks sit beside the binary.
function axeFrameworks() {
  if (process.env.DRAGON_AXD_FRAMEWORKS) return process.env.DRAGON_AXD_FRAMEWORKS;
  const bin = process.env.DRAGON_AXE || setup.which('axe');
  if (!bin) return null;
  const cands = [];
  try {
    const head = fs.readFileSync(bin, 'utf8').slice(0, 4096);
    const m = head.match(/exec\s+"([^"]+\/libexec\/axe)"/);
    if (m) cands.push(path.join(path.dirname(m[1]), 'Frameworks'));
  } catch {}
  try { cands.push(path.join(path.dirname(fs.realpathSync(bin)), 'Frameworks')); } catch {}
  cands.push(path.resolve(path.dirname(bin), '..', 'opt', 'axe', 'libexec', 'Frameworks'));
  for (const c of cands) {
    try { if (fs.existsSync(path.join(c, 'FBSimulatorControl.framework'))) return fs.realpathSync(c); } catch {}
  }
  return null;
}

let building = null; // one build at a time in this process
const state = { bin: null, error: null, key: null, buildMs: null };

async function buildKey(fw) {
  const h = crypto.createHash('sha256');
  for (const f of [SRC, path.join(STUB, 'module.modulemap'), path.join(STUB, 'CoreSimulator.h')]) h.update(fs.readFileSync(f));
  h.update(fw);
  // The frameworks themselves, not only their path: an AXe reinstall at the same path builds again.
  for (const f of ['FBSimulatorControl.framework/Versions/A/FBSimulatorControl', 'FBControlCore.framework/Versions/A/FBControlCore']) {
    try { const st = fs.statSync(path.join(fw, f)); h.update(f + ':' + st.size + ':' + st.mtimeMs); } catch { h.update(f + ':missing'); }
  }
  h.update(await exec('xcrun', ['swiftc', '--version'], 30000).catch(() => 'no-swiftc'));
  return h.digest('hex').slice(0, 16);
}

// → the binary's path, or null (state.error says why). Never throws.
function ensureBuilt() {
  if (!enabled()) return Promise.resolve(null);
  if (state.bin && fs.existsSync(state.bin)) return Promise.resolve(state.bin);
  if (building) return building;
  building = (async () => {
    try {
      const fw = axeFrameworks();
      if (!fw) { state.error = 'AXe frameworks not found'; return null; }
      const key = await buildKey(fw); state.key = key;
      const out = path.join(binDir(), 'dragon-axd-' + key);
      const failed = out + '.failed';
      // The cache is Dragon's own: a folder only this user can write, a binary owned by this user
      // that no one else can write; anything else is not run (Fable 19/11).
      fs.mkdirSync(binDir(), { recursive: true, mode: 0o700 });
      fs.chmodSync(binDir(), 0o700);
      const dir = fs.lstatSync(binDir());
      if (!dir.isDirectory() || dir.uid !== process.getuid() || (dir.mode & 0o022)) { state.error = 'the dragon-axd cache folder is not this user\'s own: not used'; return null; }
      if (fs.existsSync(out)) {
        const st = fs.lstatSync(out);
        if (st.isFile() && st.uid === process.getuid() && !(st.mode & 0o022)) { state.bin = out; state.error = null; return out; }
        state.error = 'cached dragon-axd is not a file owned by this user, or is writable by others: not used'; return null;
      }
      // A failed build is not retried for a day (a busy Mac, an Xcode licence not yet accepted), then is.
      if (fs.existsSync(failed)) {
        if (Date.now() - fs.statSync(failed).mtimeMs < 24 * 3600 * 1000) { state.error = fs.readFileSync(failed, 'utf8').slice(0, 400); return null; }
        try { fs.unlinkSync(failed); } catch {}
      }
      const tmp = out + '.tmp-' + process.pid;
      const t0 = Date.now();
      try {
        await exec('xcrun', ['swiftc', '-O', '-I', STUB, '-F', fw, '-framework', 'FBSimulatorControl', '-framework', 'FBControlCore', '-Xlinker', '-rpath', '-Xlinker', fw, SRC, '-o', tmp], 300000);
        // A binary that cannot load the frameworks is no use: check before keeping it.
        const v = await exec(tmp, ['--version'], 15000);
        if (!/^dragon-axd /.test(v)) throw new Error('unexpected --version output: ' + v.slice(0, 80));
        fs.chmodSync(tmp, 0o700);
        fs.renameSync(tmp, out);
      } catch (e) {
        try { fs.unlinkSync(tmp); } catch {}
        const why = String((e.stderr || '') + ' ' + e.message).replace(/\s+/g, ' ').trim().slice(0, 400);
        try { fs.writeFileSync(failed, why); } catch {}
        state.error = why; return null;
      }
      state.buildMs = Date.now() - t0; state.bin = out; state.error = null;
      return out;
    } catch (e) { state.error = String(e.message).slice(0, 300); return null; }
    finally { building = null; }
  })();
  return building;
}

// One reader process for one simulator. describe() resolves the tree (AXe JSON) or rejects; after a
// timeout or an exit the client is dead and the driver falls back to AXe (and may start a new one).
class AxdClient {
  constructor(bin, udid) {
    this.udid = udid; this.seq = 0; this.waiting = new Map(); this.buf = ''; this.dead = false; this.ready = false;
    this.child = spawn(bin, ['--udid', udid], { stdio: ['pipe', 'pipe', 'pipe'] });
    this.readyP = new Promise((resolve, reject) => { this._ready = resolve; this._notReady = reject; });
    this.readyP.catch(() => {});
    this.stderr = '';
    // Whole characters only: a chunk boundary inside a Vietnamese letter must not break it (Neon 19/11).
    this.child.stdout.setEncoding('utf8'); this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (d) => { this.stderr = (this.stderr + d).slice(-2000); });
    this.child.stdout.on('data', (d) => this.onData(d));
    this.child.on('error', (e) => this.kill('spawn: ' + e.message));
    this.child.on('exit', (code, sig) => this.kill('exited ' + (code != null ? code : sig) + (this.stderr ? ': ' + this.stderr.trim().slice(-300) : '')));
    this.child.stdin.on('error', () => {});
  }
  onData(d) {
    this.buf += d;
    let i;
    while ((i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i); this.buf = this.buf.slice(i + 1);
      let msg; try { msg = JSON.parse(line); } catch { continue; }
      if (msg.ready) { this.ready = true; this.pid = msg.pid; this._ready(); continue; }
      const w = this.waiting.get(msg.id);
      if (!w) continue;
      this.waiting.delete(msg.id); clearTimeout(w.timer);
      if (msg.ok) w.resolve(msg); else w.reject(Object.assign(new Error(msg.error || 'dragon-axd failed'), { code: msg.code || 'AXD_FAILED' }));
    }
  }
  describe(timeoutMs = 8000) { return this.request({ op: 'describe' }, timeoutMs); }
  // A banner probe that runs late only loses its answer; it does not end the reader (Neon 19/11).
  point(x, y, timeoutMs = 3000) { return this.request({ op: 'point', x, y }, timeoutMs, { killOnTimeout: false }); }
  async request(body, timeoutMs = 8000, { killOnTimeout = true } = {}) {
    if (this.dead) throw Object.assign(new Error('dragon-axd is not running: ' + this.why), { code: 'AXD_DEAD' });
    const t0 = Date.now();
    if (!this.ready) {
      let startTimer;
      try { await Promise.race([this.readyP, new Promise((_, rej) => { startTimer = setTimeout(() => rej(Object.assign(new Error('dragon-axd did not start in ' + timeoutMs + ' ms'), { code: 'AXD_TIMEOUT' })), timeoutMs); })]); }
      catch (e) { this.kill(e.message); throw e; }
      finally { clearTimeout(startTimer); }
    }
    const left = Math.max(1000, timeoutMs - (Date.now() - t0));
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.waiting.delete(id); if (killOnTimeout) this.kill('no answer in ' + left + ' ms'); reject(Object.assign(new Error('dragon-axd did not answer in ' + left + ' ms'), { code: 'AXD_TIMEOUT' })); }, left);
      this.waiting.set(id, { resolve, reject, timer });
      try { this.child.stdin.write(JSON.stringify({ id, ...body }) + '\n'); }
      catch (e) { clearTimeout(timer); this.waiting.delete(id); this.kill('write: ' + e.message); reject(Object.assign(e, { code: 'AXD_DEAD' })); }
    });
  }
  kill(why) {
    if (this.dead) return;
    this.dead = true; this.why = why;
    this._notReady(Object.assign(new Error('dragon-axd: ' + why), { code: 'AXD_DEAD' }));
    for (const [, w] of this.waiting) { clearTimeout(w.timer); w.reject(Object.assign(new Error('dragon-axd: ' + why), { code: 'AXD_DEAD' })); }
    this.waiting.clear();
    try { this.child.stdin.end(); } catch {}
    try { this.child.kill('SIGTERM'); } catch {}
  }
  close() { this.kill('closed'); }
}

module.exports = { ensureBuilt, AxdClient, axeFrameworks, state, enabled };
