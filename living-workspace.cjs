'use strict';
// Dragon Browser 2.0 · living-workspace.cjs
// 24/7 Living Agent Computer state & live Chromium runtime layer:
//   - Persistent isolated browser workspaces (each gets its own --user-data-dir & Chromium process)
//   - Immutable versioned Snapshots with SHA-256 content manifest + CDP cookie/localStorage flush
//   - Copy-on-Write Fork (macOS APFS `cp -c` / Linux `cp --reflink=auto` / fs.cpSync fallback)
//   - Automatic storage-state hydration on boot so forked browsers inherit live logged-in sessions
//   - Instant Rollback, reversible Archive, and Live Co-Browse via M4 handoffRelay

const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');

const STORAGE_STATE_FILE = '.dragon-storage-state.json';

function resolveChromeBin(custom) {
  if (custom) return custom;
  if (process.env.DRAGON_CHROME) return process.env.DRAGON_CHROME;
  if (process.platform === 'linux') {
    if (fs.existsSync('/usr/bin/chromium')) return '/usr/bin/chromium';
    if (fs.existsSync('/usr/bin/chromium-browser')) return '/usr/bin/chromium-browser';
    return '/usr/bin/google-chrome';
  }
  const macCandidates = [
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ];
  return macCandidates.find((p) => fs.existsSync(p)) || macCandidates[0];
}

function sanitizeName(name) {
  const s = String(name || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
  if (!s) throw Object.assign(new Error('invalid workspace name'), { code: 'INVALID_WORKSPACE_NAME' });
  return s;
}

function cloneDirCoW(src, dst) {
  fs.mkdirSync(path.dirname(dst), { recursive: true, mode: 0o700 });
  if (fs.existsSync(dst)) fs.rmSync(dst, { recursive: true, force: true });
  // Remove transient Chromium singleton locks before cloning if present
  const copyClean = () => {
    fs.cpSync(src, dst, {
      recursive: true,
      preserveTimestamps: true,
      filter: (p) => !/(SingletonLock|SingletonCookie|SingletonSocket|DevToolsActivePort)$/.test(p),
    });
  };
  if (process.platform === 'darwin') {
    const r = spawnSync('cp', ['-cR', src, dst], { stdio: 'ignore' });
    if (r.status === 0) {
      for (const f of ['SingletonLock', 'SingletonCookie', 'SingletonSocket', 'DevToolsActivePort']) {
        try { fs.rmSync(path.join(dst, f), { force: true }); } catch {}
      }
      return 'apfs';
    }
  } else if (process.platform === 'linux') {
    const r = spawnSync('cp', ['-a', '--reflink=auto', src, dst], { stdio: 'ignore' });
    if (r.status === 0) {
      for (const f of ['SingletonLock', 'SingletonCookie', 'SingletonSocket', 'DevToolsActivePort']) {
        try { fs.rmSync(path.join(dst, f), { force: true }); } catch {}
      }
      return 'reflink';
    }
  }
  copyClean();
  return 'copy';
}

function hashDirectoryManifest(dir) {
  const h = crypto.createHash('sha256');
  const entries = [];
  function walk(cur, relBase) {
    let list = [];
    try { list = fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)); } catch { return; }
    for (const d of list) {
      if (/^(SingletonLock|SingletonCookie|SingletonSocket|DevToolsActivePort)$/.test(d.name)) continue;
      const full = path.join(cur, d.name);
      const rel = relBase ? relBase + '/' + d.name : d.name;
      if (d.isDirectory()) {
        entries.push('D:' + rel);
        walk(full, rel);
      } else if (d.isFile()) {
        const fh = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
        entries.push('F:' + rel + ':' + fh);
      }
    }
  }
  walk(dir, '');
  for (const line of entries) h.update(line + '\n');
  return h.digest('hex');
}

class MiniCDP {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Map();
    this.ws = null;
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, new Set());
    this.listeners.get(method).add(fn);
  }
  off(method, fn) {
    const set = this.listeners.get(method);
    if (set) set.delete(fn);
  }
  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      ws.addEventListener('open', () => resolve());
      ws.addEventListener('error', (e) => reject(new Error('living-workspace CDP error: ' + String(e && e.message || 'ws'))));
      ws.addEventListener('message', (ev) => {
        try {
          const msg = JSON.parse(String(ev.data));
          if (msg.id && this.pending.has(msg.id)) {
            const p = this.pending.get(msg.id);
            this.pending.delete(msg.id);
            if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
            else p.resolve(msg.result);
          } else if (msg.method && this.listeners.has(msg.method)) {
            for (const fn of [...this.listeners.get(msg.method)]) {
              try { fn(msg.params || {}); } catch {}
            }
          }
        } catch {}
      });
      ws.addEventListener('close', () => {
        for (const p of this.pending.values()) p.reject(new Error('CDP closed'));
        this.pending.clear();
        this.listeners.clear();
      });
    });
  }
  send(method, params = {}, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      if (!this.ws || this.ws.readyState !== 1) return reject(new Error('CDP not open'));
      const id = ++this.id;
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          reject(new Error('CDP timeout: ' + method));
        }
      }, timeoutMs);
      if (timer.unref) timer.unref();
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  close() {
    try { if (this.ws) this.ws.close(); } catch {}
  }
}

function wildcardToRegex(pattern) {
  const esc = String(pattern || '*').replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp('^' + esc + '$');
}

function resolveFfmpegBin() {
  if (process.env.FFMPEG && fs.existsSync(process.env.FFMPEG)) return process.env.FFMPEG;
  for (const cand of ['/opt/homebrew/bin/ffmpeg', '/usr/local/bin/ffmpeg', '/usr/bin/ffmpeg']) {
    if (fs.existsSync(cand)) return cand;
  }
  const probe = spawnSync('which', ['ffmpeg'], { encoding: 'utf8' });
  return probe.status === 0 && probe.stdout ? probe.stdout.trim() : null;
}

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const port = s.address().port;
      s.close(() => resolve(port));
    });
  });
}

async function launchIsolatedChrome({ profileDir, chromeBin, viewport = { width: 1440, height: 900 }, headless = true }) {
  const port = await pickFreePort();
  const args = [
    ...(headless ? ['--headless=new'] : []),
    ...(process.platform === 'darwin' ? ['--use-mock-keychain'] : []),
    ...(process.platform === 'linux' ? ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] : []),
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${port}`,
    '--remote-debugging-address=127.0.0.1',
    '--remote-allow-origins=*',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-sync',
    '--disable-component-update',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-features=CalculateNativeWinOcclusion',
    '--disable-background-timer-throttling',
    `--window-size=${viewport.width || 1440},${viewport.height || 900}`,
    'about:blank',
  ];
  const proc = spawn(chromeBin, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderrBuf = '';
  let exited = false;
  let browserWsUrl = null;

  const wsReady = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Chrome browser WS timeout on port ' + port + ': ' + stderrBuf.slice(-300))), 20000);
    if (timer.unref) timer.unref();
    const check = () => {
      const m = /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/\S+)/.exec(stderrBuf);
      if (m && !browserWsUrl) {
        browserWsUrl = m[1];
        clearTimeout(timer);
        clearInterval(filePoll);
        resolve(browserWsUrl);
      }
    };
    proc.stderr.on('data', (chunk) => {
      if (stderrBuf.length < 8000) stderrBuf += chunk.toString('utf8');
      check();
    });
    const filePoll = setInterval(() => {
      try {
        const raw = fs.readFileSync(path.join(profileDir, 'DevToolsActivePort'), 'utf8').trim().split(/\r?\n/);
        if (raw[0] && raw[1] && !browserWsUrl) {
          browserWsUrl = `ws://127.0.0.1:${raw[0].trim()}${raw[1].trim()}`;
          clearTimeout(timer);
          clearInterval(filePoll);
          resolve(browserWsUrl);
        }
      } catch {}
    }, 100);
    if (filePoll.unref) filePoll.unref();
    proc.once('exit', (code) => {
      exited = true;
      clearInterval(filePoll);
      if (!browserWsUrl) { clearTimeout(timer); reject(new Error(`Chrome exited (${code}): ${stderrBuf.slice(-300)}`)); }
    });
  });

  await wsReady;
  const browserCdp = new MiniCDP(browserWsUrl);
  await browserCdp.connect();
  let targetId = null;
  try {
    const tList = await browserCdp.send('Target.getTargets');
    const existing = (tList && Array.isArray(tList.targetInfos)) ? tList.targetInfos.find((t) => t.type === 'page') : null;
    if (existing) {
      targetId = existing.targetId;
    } else {
      const created = await browserCdp.send('Target.createTarget', { url: 'about:blank' });
      targetId = created && created.targetId;
    }
  } finally {
    browserCdp.close();
  }
  if (!targetId) {
    try { proc.kill('SIGTERM'); } catch {}
    throw new Error('Could not obtain Chrome page targetId');
  }
  const actualPort = Number(new URL(browserWsUrl).port) || port;
  const cdp = new MiniCDP(`ws://127.0.0.1:${actualPort}/devtools/page/${targetId}`);
  await cdp.connect();
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Network.enable');
  await cdp.send('Emulation.setDeviceMetricsOverride', {
    width: viewport.width || 1440,
    height: viewport.height || 900,
    deviceScaleFactor: 1,
    mobile: false,
  });
  return { proc, port: actualPort, cdp, targetId };
}

function createLivingWorkspaces({ rootDir, handoffRelay = null, chromeBin = null } = {}) {
  if (!rootDir) throw new Error('living-workspace requires rootDir');
  const activeRoot = path.join(rootDir, 'active');
  const snapRoot = path.join(rootDir, 'snapshots');
  const archiveRoot = path.join(rootDir, 'archive');
  fs.mkdirSync(activeRoot, { recursive: true, mode: 0o700 });
  fs.mkdirSync(snapRoot, { recursive: true, mode: 0o700 });
  fs.mkdirSync(archiveRoot, { recursive: true, mode: 0o700 });

  const dbPath = path.join(rootDir, 'workspaces.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS workspaces (
      workspace_id TEXT PRIMARY KEY,
      name TEXT UNIQUE NOT NULL,
      profile_dir TEXT NOT NULL,
      persistent INTEGER NOT NULL DEFAULT 1,
      viewport TEXT,
      timezone TEXT,
      parent_snapshot_id TEXT,
      status TEXT NOT NULL DEFAULT 'ready',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS snapshots (
      snapshot_id TEXT PRIMARY KEY,
      workspace_name TEXT NOT NULL,
      label TEXT,
      snap_dir TEXT NOT NULL,
      manifest_sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  const live = new Map(); // cleanName -> { proc, port, cdp, profileDir, viewport }

  function create({ name, persistent = true, viewport = { width: 1440, height: 900 }, timezone = 'Asia/Ho_Chi_Minh' } = {}) {
    const clean = sanitizeName(name);
    const existing = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (existing && existing.status !== 'archived') {
      return {
        ok: true,
        alreadyExists: true,
        workspaceId: existing.workspace_id,
        name: existing.name,
        profileDir: existing.profile_dir,
        status: existing.status,
      };
    }
    const workspaceId = 'ws-' + crypto.randomBytes(6).toString('hex');
    const profileDir = path.join(activeRoot, clean);
    fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
    const createdAt = new Date().toISOString();
    db.prepare('INSERT OR REPLACE INTO workspaces (workspace_id, name, profile_dir, persistent, viewport, timezone, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(workspaceId, clean, profileDir, persistent ? 1 : 0, JSON.stringify(viewport), String(timezone), 'ready', createdAt);
    return { ok: true, workspaceId, name: clean, profileDir, status: 'ready', createdAt };
  }

  function list() {
    return db.prepare("SELECT workspace_id, name, profile_dir, persistent, status, parent_snapshot_id, created_at FROM workspaces WHERE status != 'archived' ORDER BY created_at ASC").all().map((r) => ({
      workspaceId: r.workspace_id,
      name: r.name,
      profileDir: r.profile_dir,
      persistent: Boolean(r.persistent),
      status: live.has(r.name) ? 'running' : r.status,
      running: live.has(r.name),
      cdpPort: live.has(r.name) ? live.get(r.name).port : null,
      parentSnapshotId: r.parent_snapshot_id || null,
      createdAt: r.created_at,
    }));
  }

  function get(name) {
    const clean = sanitizeName(name);
    const r = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (!r) return { ok: false, code: 'WORKSPACE_NOT_FOUND' };
    const snapshots = db.prepare('SELECT snapshot_id, label, manifest_sha256, created_at FROM snapshots WHERE workspace_name = ? ORDER BY created_at DESC').all(clean);
    return {
      ok: true,
      workspaceId: r.workspace_id,
      name: r.name,
      profileDir: r.profile_dir,
      persistent: Boolean(r.persistent),
      status: live.has(clean) ? 'running' : r.status,
      running: live.has(clean),
      cdpPort: live.has(clean) ? live.get(clean).port : null,
      snapshots,
    };
  }

  async function start({ name, url = null, headless = true } = {}) {
    const clean = sanitizeName(name);
    const ws = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (!ws || ws.status === 'archived') return { ok: false, code: 'WORKSPACE_NOT_FOUND' };
    if (live.has(clean)) {
      if (url) await navigate({ name: clean, url });
      return { ok: true, name: clean, alreadyRunning: true, cdpPort: live.get(clean).port };
    }
    const viewport = (() => { try { return JSON.parse(ws.viewport || '{}'); } catch { return { width: 1440, height: 900 }; } })();
    const inst = await launchIsolatedChrome({
      profileDir: ws.profile_dir,
      chromeBin: resolveChromeBin(chromeBin),
      viewport,
      headless,
    });
    live.set(clean, { ...inst, profileDir: ws.profile_dir, viewport });
    db.prepare("UPDATE workspaces SET status = 'running' WHERE name = ?").run(clean);

    // Hydrate portable cookies + localStorage captured during parent snapshot (macOS safe-storage portable!)
    const stateFile = path.join(ws.profile_dir, STORAGE_STATE_FILE);
    let hydratedCookies = 0;
    if (fs.existsSync(stateFile)) {
      try {
        const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
        if (Array.isArray(st.cookies) && st.cookies.length) {
          await inst.cdp.send('Network.setCookies', { cookies: st.cookies });
          hydratedCookies = st.cookies.length;
        }
      } catch {}
    }

    if (url) {
      await navigate({ name: clean, url });
      if (fs.existsSync(stateFile)) {
        try {
          const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
          if (st.localStorage && typeof st.localStorage === 'object') {
            await evalJs({
              name: clean,
              code: `(() => { const entries = ${JSON.stringify(st.localStorage)}; for (const [k, v] of Object.entries(entries)) localStorage.setItem(k, v); return Object.keys(entries).length; })()`,
            });
          }
        } catch {}
      }
    }
    return { ok: true, name: clean, cdpPort: inst.port, hydratedCookies, pid: inst.proc.pid };
  }

  async function stop({ name } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: true, name: clean, alreadyStopped: true };
    live.delete(clean);
    inst.cdp.close();
    try { inst.proc.kill('SIGTERM'); } catch {}
    await new Promise((r) => {
      const t = setTimeout(r, 1500);
      if (t.unref) t.unref();
      inst.proc.once('exit', () => { clearTimeout(t); r(); });
    });
    db.prepare("UPDATE workspaces SET status = 'ready' WHERE name = ?").run(clean);
    return { ok: true, name: clean, stopped: true };
  }

  async function navigate({ name, url } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    await inst.cdp.send('Page.navigate', { url: String(url) });
    for (let i = 0; i < 60; i++) {
      const rs = await evalJs({ name: clean, code: 'document.readyState' });
      if (rs.ok && rs.value === 'complete') break;
      await new Promise((r) => setTimeout(r, 80));
    }
    const href = await evalJs({ name: clean, code: 'location.href' });
    return { ok: true, name: clean, url: href.value || url };
  }

  async function evalJs({ name, code } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const r = await inst.cdp.send('Runtime.evaluate', {
      expression: String(code || 'null'),
      awaitPromise: true,
      returnByValue: true,
    });
    if (r && r.exceptionDetails) {
      return { ok: false, error: r.exceptionDetails.text || 'JS exception' };
    }
    return { ok: true, value: r && r.result ? r.result.value : undefined };
  }

  async function click({ name, x, y } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const cx = Math.round(Number(x) || 0);
    const cy = Math.round(Number(y) || 0);
    await inst.cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: cx, y: cy, button: 'none' });
    await inst.cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: cx, y: cy, button: 'left', clickCount: 1 });
    await inst.cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: cx, y: cy, button: 'left', clickCount: 1 });
    return { ok: true, x: cx, y: cy };
  }

  async function screenshot({ name, toFile = null, format = 'png', quality = 80 } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const params = format === 'jpeg' ? { format: 'jpeg', quality } : { format: 'png' };
    const cap = await inst.cdp.send('Page.captureScreenshot', params);
    const buf = Buffer.from(cap.data, 'base64');
    if (toFile) {
      fs.mkdirSync(path.dirname(toFile), { recursive: true });
      fs.writeFileSync(toFile, buf);
      return {
        ok: true,
        savedTo: toFile,
        bytes: buf.length,
        sha256: crypto.createHash('sha256').update(buf).digest('hex'),
      };
    }
    return {
      ok: true,
      dataUrl: `data:image/${format};base64,${cap.data}`,
      bytes: buf.length,
    };
  }

  async function flushStorageState(name) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const cRes = await inst.cdp.send('Network.getAllCookies');
    const cookies = (cRes && Array.isArray(cRes.cookies)) ? cRes.cookies : [];
    const lsRes = await evalJs({
      name: clean,
      code: '(() => { try { const o = {}; for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); o[k] = localStorage.getItem(k); } return o; } catch { return {}; } })()',
    });
    const doc = {
      version: 1,
      flushedAt: new Date().toISOString(),
      cookies,
      localStorage: (lsRes && lsRes.ok && lsRes.value) || {},
    };
    const fp = path.join(inst.profileDir, STORAGE_STATE_FILE);
    fs.writeFileSync(fp, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
    return { ok: true, cookieCount: cookies.length, file: fp };
  }

  function snapshot({ name, label = 'manual' } = {}) {
    const clean = sanitizeName(name);
    const ws = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (!ws || ws.status === 'archived') return { ok: false, code: 'WORKSPACE_NOT_FOUND' };
    const snapshotId = 'snap-' + crypto.randomBytes(6).toString('hex');
    const snapDir = path.join(snapRoot, snapshotId);
    const clonedBy = cloneDirCoW(ws.profile_dir, snapDir);
    const manifestSha256 = hashDirectoryManifest(snapDir);
    const createdAt = new Date().toISOString();
    db.prepare('INSERT INTO snapshots (snapshot_id, workspace_name, label, snap_dir, manifest_sha256, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(snapshotId, clean, String(label || 'manual').slice(0, 80), snapDir, manifestSha256, createdAt);
    return { ok: true, snapshotId, workspaceName: clean, label, clonedBy, manifestSha256, createdAt };
  }

  async function snapshotLive({ name, label = 'live' } = {}) {
    const clean = sanitizeName(name);
    let flushed = null;
    if (live.has(clean)) flushed = await flushStorageState(clean);
    const snap = snapshot({ name: clean, label });
    return { ...snap, flushed };
  }

  function fork({ from, snapshotId = null, newName, ephemeral = false } = {}) {
    const startedAt = Date.now();
    const srcName = sanitizeName(from);
    const dstName = sanitizeName(newName);
    let snap = null;
    if (snapshotId) {
      snap = db.prepare('SELECT * FROM snapshots WHERE snapshot_id = ?').get(snapshotId);
    } else {
      snap = db.prepare('SELECT * FROM snapshots WHERE workspace_name = ? ORDER BY created_at DESC LIMIT 1').get(srcName);
    }
    let srcDir = null;
    let parentSnapshotId = null;
    if (snap && fs.existsSync(snap.snap_dir)) {
      srcDir = snap.snap_dir;
      parentSnapshotId = snap.snapshot_id;
    } else {
      const ws = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(srcName);
      if (!ws) return { ok: false, code: 'SOURCE_WORKSPACE_NOT_FOUND' };
      srcDir = ws.profile_dir;
    }

    const existing = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(dstName);
    if (existing && existing.status !== 'archived') {
      return { ok: false, code: 'WORKSPACE_ALREADY_EXISTS', name: dstName };
    }
    const workspaceId = 'ws-' + crypto.randomBytes(6).toString('hex');
    const profileDir = path.join(activeRoot, dstName);
    const clonedBy = cloneDirCoW(srcDir, profileDir);
    const createdAt = new Date().toISOString();
    db.prepare('INSERT OR REPLACE INTO workspaces (workspace_id, name, profile_dir, persistent, viewport, timezone, parent_snapshot_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(workspaceId, dstName, profileDir, ephemeral ? 0 : 1, JSON.stringify({ width: 1440, height: 900 }), 'Asia/Ho_Chi_Minh', parentSnapshotId, 'ready', createdAt);
    return {
      ok: true,
      workspaceId,
      name: dstName,
      profileDir,
      parentSnapshotId,
      clonedBy,
      elapsedMs: Date.now() - startedAt,
    };
  }

  function rollback({ name, snapshotId } = {}) {
    const clean = sanitizeName(name);
    const ws = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (!ws) return { ok: false, code: 'WORKSPACE_NOT_FOUND' };
    const snap = db.prepare('SELECT * FROM snapshots WHERE snapshot_id = ?').get(snapshotId);
    if (!snap || !fs.existsSync(snap.snap_dir)) return { ok: false, code: 'SNAPSHOT_NOT_FOUND' };
    const clonedBy = cloneDirCoW(snap.snap_dir, ws.profile_dir);
    const restoredSha = hashDirectoryManifest(ws.profile_dir);
    return {
      ok: true,
      name: clean,
      snapshotId,
      clonedBy,
      manifestMatch: restoredSha === snap.manifest_sha256,
      manifestSha256: restoredSha,
    };
  }

  function archive(name) {
    const clean = sanitizeName(name);
    if (live.has(clean)) {
      const inst = live.get(clean);
      live.delete(clean);
      inst.cdp.close();
      try { inst.proc.kill('SIGTERM'); } catch {}
    }
    const ws = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (!ws) return { ok: false, code: 'WORKSPACE_NOT_FOUND' };
    const archivedPath = path.join(archiveRoot, `${clean}-${Date.now()}`);
    if (fs.existsSync(ws.profile_dir)) {
      fs.renameSync(ws.profile_dir, archivedPath);
    }
    db.prepare("UPDATE workspaces SET status = 'archived' WHERE name = ?").run(clean);
    return { ok: true, name: clean, archivedPath };
  }

  async function coBrowse({ name, tabId = 0, ttlMs = 600_000 } = {}) {
    const clean = sanitizeName(name);
    const ws = db.prepare('SELECT * FROM workspaces WHERE name = ?').get(clean);
    if (!ws || ws.status === 'archived') return { ok: false, code: 'WORKSPACE_NOT_FOUND' };
    if (!handoffRelay || typeof handoffRelay.create !== 'function') {
      return { ok: false, code: 'RELAY_UNAVAILABLE' };
    }
    return await handoffRelay.create({
      sessionId: 'ws-' + clean,
      tabId,
      lane: 'B',
      kind: 'cobrowse',
      reason: `Live Co-Browse on living workspace "${clean}"`,
      ttlMs,
    });
  }

  // Dragon 2.1 · Team QA Isolated Multi-Role Workspace primitives
  // 1) Machine-proven accountIdentity (SHA-256 of origin + cookies + localStorage; ZERO raw secret bytes returned)
  async function accountIdentity({ name } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };

    const metaRes = await evalJs({
      name: clean,
      code: `(() => {
        const ls = {};
        try {
          for (let i = 0; i < localStorage.length; i++) {
            const k = localStorage.key(i);
            ls[k] = String(localStorage.getItem(k) ?? '');
          }
        } catch {}
        return { origin: location.origin, href: location.href, ls };
      })()`,
    });
    const origin = (metaRes && metaRes.ok && metaRes.value && metaRes.value.origin) || '';
    const href = (metaRes && metaRes.ok && metaRes.value && metaRes.value.href) || '';
    const lsObj = (metaRes && metaRes.ok && metaRes.value && metaRes.value.ls) || {};

    let host = '';
    try { host = new URL(origin).hostname; } catch {}

    const cRes = await inst.cdp.send('Network.getAllCookies');
    const allCookies = (cRes && Array.isArray(cRes.cookies)) ? cRes.cookies : [];
    const relevantCookies = allCookies
      .filter((c) => {
        if (!host) return true;
        const dom = String(c.domain || '').replace(/^\./, '').toLowerCase();
        const h = host.toLowerCase();
        return dom === h || h.endsWith('.' + dom);
      })
      .sort((a, b) => (a.domain + '|' + a.path + '|' + a.name).localeCompare(b.domain + '|' + b.path + '|' + b.name));

    const digest = crypto.createHash('sha256');
    digest.update('origin:' + origin + '\n');
    for (const c of relevantCookies) {
      const valHash = crypto.createHash('sha256').update(String(c.value || '')).digest('hex');
      digest.update(`cookie:${c.domain}|${c.path}|${c.name}|${valHash}\n`);
    }
    const storageKeys = Object.keys(lsObj).sort();
    for (const k of storageKeys) {
      const valHash = crypto.createHash('sha256').update(String(lsObj[k] || '')).digest('hex');
      digest.update(`ls:${k}|${valHash}\n`);
    }

    return {
      ok: true,
      schema: 'dragon/account-identity/v1',
      workspace: clean,
      origin,
      url: String(href).split('?')[0],
      accountHash: digest.digest('hex'),
      cookieCount: relevantCookies.length,
      cookieNames: [...new Set(relevantCookies.map((c) => String(c.name)))].sort(),
      storageKeys,
      capturedAt: new Date().toISOString(),
    };
  }

  // 2) R1a-compatible forced environment states on isolated Chromium workspace
  function ensureEnvState(inst) {
    if (!inst.envState) {
      inst.envState = {
        conditions: {},
        forcedRequests: [],
        fetchHandler: null,
        rules: [],
      };
    }
    return inst.envState;
  }

  async function envSet({ name, media, timezone, locale, cpu, network, requestRules } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const st = ensureEnvState(inst);

    if (media && typeof media === 'object') {
      const features = [];
      if (media.colorScheme) features.push({ name: 'prefers-color-scheme', value: String(media.colorScheme) });
      if (media.reducedMotion) features.push({ name: 'prefers-reduced-motion', value: String(media.reducedMotion) });
      await inst.cdp.send('Emulation.setEmulatedMedia', { features });
      st.conditions.media = { ...media };
    }
    if (timezone !== undefined) {
      await inst.cdp.send('Emulation.setTimezoneOverride', { timezoneId: String(timezone) });
      st.conditions.timezone = String(timezone);
    }
    if (locale !== undefined) {
      await inst.cdp.send('Emulation.setLocaleOverride', { locale: String(locale) });
      st.conditions.locale = String(locale);
    }
    if (cpu !== undefined) {
      const rate = Math.max(1, Number(cpu) || 1);
      await inst.cdp.send('Emulation.setCPUThrottlingRate', { rate });
      st.conditions.cpu = rate;
    }
    if (network && typeof network === 'object') {
      await inst.cdp.send('Network.emulateNetworkConditions', {
        offline: Boolean(network.offline),
        latency: Math.max(0, Number(network.latency) || 0),
        downloadThroughput: network.downloadThroughput !== undefined ? Number(network.downloadThroughput) : -1,
        uploadThroughput: network.uploadThroughput !== undefined ? Number(network.uploadThroughput) : -1,
      });
      st.conditions.network = { ...network };
    }
    if (Array.isArray(requestRules)) {
      if (st.fetchHandler) {
        inst.cdp.off('Fetch.requestPaused', st.fetchHandler);
        st.fetchHandler = null;
      }
      st.rules = requestRules.map((r) => ({
        urlPattern: String(r.urlPattern || '*'),
        regex: wildcardToRegex(r.urlPattern || '*'),
        action: String(r.action || 'respond'),
        status: Number(r.status || 500),
        body: r.body !== undefined ? String(r.body) : '',
        contentType: String(r.contentType || 'application/json'),
        errorReason: String(r.errorReason || 'Failed'),
        holdMs: Math.min(10000, Math.max(50, Number(r.holdMs) || 1200)),
      }));
      if (st.rules.length > 0) {
        st.fetchHandler = async (ev) => {
          const reqId = ev.requestId;
          const fullUrl = String((ev.request && ev.request.url) || '');
          const cleanUrl = fullUrl.split('?')[0];
          const matched = st.rules.find((r) => r.regex.test(fullUrl) || r.regex.test(cleanUrl));
          if (!matched) {
            await inst.cdp.send('Fetch.continueRequest', { requestId: reqId }).catch(() => {});
            return;
          }
          st.forcedRequests.push({
            t: Date.now(),
            method: String((ev.request && ev.request.method) || 'GET'),
            url: cleanUrl,
            action: matched.action,
            ...(matched.action === 'respond' ? { status: matched.status } : {}),
          });
          if (st.forcedRequests.length > 500) st.forcedRequests = st.forcedRequests.slice(-500);
          if (matched.action === 'fail') {
            await inst.cdp.send('Fetch.failRequest', { requestId: reqId, errorReason: matched.errorReason }).catch(() => {});
          } else if (matched.action === 'hold') {
            await new Promise((r) => setTimeout(r, matched.holdMs));
            await inst.cdp.send('Fetch.continueRequest', { requestId: reqId }).catch(() => {});
          } else {
            await inst.cdp.send('Fetch.fulfillRequest', {
              requestId: reqId,
              responseCode: matched.status,
              responseHeaders: [{ name: 'Content-Type', value: matched.contentType }],
              body: Buffer.from(matched.body, 'utf8').toString('base64'),
            }).catch(() => {});
          }
        };
        inst.cdp.on('Fetch.requestPaused', st.fetchHandler);
        await inst.cdp.send('Fetch.enable', {
          patterns: st.rules.map((r) => ({ urlPattern: r.urlPattern, requestStage: 'Request' })),
        });
        st.conditions.request = st.rules.map((r) => ({ urlPattern: r.urlPattern, action: r.action, status: r.status }));
      } else {
        await inst.cdp.send('Fetch.disable').catch(() => {});
        delete st.conditions.request;
      }
    }

    return {
      ok: true,
      name: clean,
      atDefault: Object.keys(st.conditions).length === 0,
      conditions: { ...st.conditions },
    };
  }

  function envGet({ name } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const st = ensureEnvState(inst);
    return {
      ok: true,
      name: clean,
      atDefault: Object.keys(st.conditions).length === 0,
      conditions: { ...st.conditions },
      forcedRequests: [...st.forcedRequests],
    };
  }

  async function envReset({ name } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const st = ensureEnvState(inst);
    const previousConditions = { ...st.conditions };
    const forcedRequests = [...st.forcedRequests];

    if (st.fetchHandler) {
      inst.cdp.off('Fetch.requestPaused', st.fetchHandler);
      st.fetchHandler = null;
    }
    st.rules = [];
    await inst.cdp.send('Fetch.disable').catch(() => {});
    await inst.cdp.send('Emulation.setEmulatedMedia', { features: [] }).catch(() => {});
    await inst.cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 }).catch(() => {});
    await inst.cdp.send('Emulation.setTimezoneOverride', { timezoneId: '' }).catch(() => {});
    await inst.cdp.send('Emulation.setLocaleOverride', { locale: '' }).catch(() => {});
    await inst.cdp.send('Network.emulateNetworkConditions', {
      offline: false,
      latency: 0,
      downloadThroughput: -1,
      uploadThroughput: -1,
    }).catch(() => {});

    st.conditions = {};
    st.forcedRequests = [];
    return {
      ok: true,
      name: clean,
      atDefault: true,
      previousConditions,
      forcedRequests,
    };
  }

  // 3) captureEvidence (auto-masks passwords/secrets + custom selectors unless mask:false / maskMode:'off')
  async function captureEvidence({ name, toFile = null, maskSelectors = [], format = 'png', quality = 85, mask, maskMode } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };

    const skipMask = mask === false || maskMode === 'off';
    const extraSelectors = Array.isArray(maskSelectors) ? maskSelectors.map(String).filter(Boolean) : [];
    const identity = await accountIdentity({ name: clean });

    const prep = await evalJs({
      name: clean,
      code: `(() => {
        const rects = [];
        if (!${JSON.stringify(skipMask)}) {
          const baseSelectors = [
            { sel: 'input[type="password"]', kind: 'secret' },
            { sel: '[data-secret]', kind: 'secret' },
            { sel: '[autocomplete*="password"]', kind: 'secret' },
            { sel: '[data-pii]', kind: 'pii' },
          ];
          for (const s of ${JSON.stringify(extraSelectors)}) {
            baseSelectors.push({ sel: s, kind: 'pii' });
          }
          const seen = new Set();
          for (const item of baseSelectors) {
            let nodes = [];
            try { nodes = Array.from(document.querySelectorAll(item.sel)); } catch {}
            for (const el of nodes) {
              if (seen.has(el)) continue;
              seen.add(el);
              const r = el.getBoundingClientRect();
              if (r.width > 0 && r.height > 0) {
                rects.push({
                  kind: item.kind,
                  x: Math.round(r.x),
                  y: Math.round(r.y),
                  width: Math.round(r.width),
                  height: Math.round(r.height),
                });
              }
            }
          }
          const old = document.getElementById('__dragon_ws_mask_layer');
          if (old) old.remove();
          const layer = document.createElement('div');
          layer.id = '__dragon_ws_mask_layer';
          layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
          for (const b of rects) {
            const box = document.createElement('div');
            box.style.cssText = 'position:fixed;background:#000;left:' + b.x + 'px;top:' + b.y + 'px;width:' + b.width + 'px;height:' + b.height + 'px;';
            layer.appendChild(box);
          }
          document.documentElement.appendChild(layer);
        }
        // Structural DOM digest (tags, ids, classes, text lengths — NEVER input values)
        const parts = [location.pathname, String(innerWidth) + 'x' + String(innerHeight)];
        const all = document.querySelectorAll('body *');
        for (let i = 0; i < Math.min(all.length, 400); i++) {
          const el = all[i];
          if (el.id === '__dragon_ws_mask_layer') continue;
          parts.push(el.tagName + '#' + (el.id || '') + '.' + String(el.className || '').slice(0, 40));
        }
        return new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve({
          rects,
          domSig: parts.join('|'),
          url: location.href.split('?')[0],
          viewport: { width: innerWidth, height: innerHeight },
        }))));
      })()`,
    });

    if (!prep || !prep.ok || !prep.value) {
      return { ok: false, code: 'C2_MASK_FAILED', error: (prep && prep.error) || 'mask injection failed' };
    }

    let shot;
    try {
      shot = await screenshot({ name: clean, toFile, format, quality });
    } finally {
      if (!skipMask) {
        await evalJs({
          name: clean,
          code: "(() => { const el = document.getElementById('__dragon_ws_mask_layer'); if (el) el.remove(); return true; })()",
        }).catch(() => {});
      }
    }

    if (!shot || !shot.ok) return shot || { ok: false, code: 'CAPTURE_FAILED' };

    const domHash = crypto.createHash('sha256').update(String(prep.value.domSig || '')).digest('hex');
    const sha256 = shot.sha256 || crypto.createHash('sha256').update(Buffer.from(String(shot.dataUrl || '').split(',')[1] || '', 'base64')).digest('hex');
    const envNow = envGet({ name: clean });

    return {
      ok: true,
      workspace: clean,
      privacyMasked: !skipMask,
      maskMode: skipMask ? 'off' : 'strict',
      maskedRects: prep.value.rects,
      domHash,
      sha256,
      bytes: shot.bytes,
      ...(shot.savedTo ? { savedTo: shot.savedTo } : { dataUrl: shot.dataUrl }),
      url: prep.value.url,
      viewport: prep.value.viewport,
      env: { atDefault: envNow.atDefault, conditions: envNow.conditions },
      accountIdentity: identity.ok ? identity : null,
      capturedAt: new Date().toISOString(),
    };
  }

  // 4) Real CDP screencast recording + qa-gui/recording-manifest/v1 + optional MP4 assembly
  async function startRecording({ name, outDir = null, quality = 60, maxWidth = 1280, maxHeight = 900 } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    if (inst.recording) return { ok: false, code: 'RECORDING_ALREADY_ACTIVE' };

    const dir = outDir ? path.resolve(outDir) : path.join(rootDir, 'recordings', `${clean}-${Date.now()}`);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const rec = {
      dir,
      startedAt: Date.now(),
      frames: [],
      quality: Math.min(95, Math.max(20, Number(quality) || 60)),
      handler: null,
    };

    rec.handler = (ev) => {
      if (!ev || !ev.data) return;
      inst.cdp.send('Page.screencastFrameAck', { sessionId: ev.sessionId }).catch(() => {});
      const idx = rec.frames.length + 1;
      const fname = `f-${String(idx).padStart(4, '0')}.jpg`;
      const buf = Buffer.from(ev.data, 'base64');
      try {
        fs.writeFileSync(path.join(dir, fname), buf);
        rec.frames.push({ file: fname, t: Date.now() - rec.startedAt, bytes: buf.length });
      } catch {}
    };

    inst.cdp.on('Page.screencastFrame', rec.handler);
    inst.recording = rec;
    await inst.cdp.send('Page.startScreencast', {
      format: 'jpeg',
      quality: rec.quality,
      maxWidth: Number(maxWidth) || 1280,
      maxHeight: Number(maxHeight) || 900,
      everyNthFrame: 1,
    });

    // Capture an immediate baseline frame so even static screens have t=0 coverage
    try {
      const cap = await inst.cdp.send('Page.captureScreenshot', { format: 'jpeg', quality: rec.quality });
      if (cap && cap.data && rec.frames.length === 0) {
        const fname = 'f-0001.jpg';
        const buf = Buffer.from(cap.data, 'base64');
        fs.writeFileSync(path.join(dir, fname), buf);
        rec.frames.push({ file: fname, t: Date.now() - rec.startedAt, bytes: buf.length });
      }
    } catch {}

    return { ok: true, workspace: clean, dir, startedAt: new Date(rec.startedAt).toISOString() };
  }

  async function stopRecording({ name, assembleMp4 = true } = {}) {
    const clean = sanitizeName(name);
    const inst = live.get(clean);
    if (!inst) return { ok: false, code: 'WORKSPACE_NOT_RUNNING' };
    const rec = inst.recording;
    if (!rec) return { ok: false, code: 'NO_ACTIVE_RECORDING' };

    inst.recording = null;
    if (rec.handler) inst.cdp.off('Page.screencastFrame', rec.handler);
    await inst.cdp.send('Page.stopScreencast').catch(() => {});

    // Ensure at least 2 frames (start + settled end) so MP4 & visual diff have end-state coverage
    try {
      const cap = await inst.cdp.send('Page.captureScreenshot', { format: 'jpeg', quality: rec.quality });
      if (cap && cap.data) {
        const fname = `f-${String(rec.frames.length + 1).padStart(4, '0')}.jpg`;
        const buf = Buffer.from(cap.data, 'base64');
        fs.writeFileSync(path.join(rec.dir, fname), buf);
        rec.frames.push({ file: fname, t: Date.now() - rec.startedAt, bytes: buf.length });
      }
    } catch {}

    const durationMs = Math.max(100, Date.now() - rec.startedAt);
    const identity = await accountIdentity({ name: clean });
    const envNow = envGet({ name: clean });

    // Write ffmpeg concat list
    const listLines = [];
    for (let i = 0; i < rec.frames.length; i++) {
      const cur = rec.frames[i];
      const nextT = i + 1 < rec.frames.length ? rec.frames[i + 1].t : durationMs;
      const durSec = Math.max(0.08, (nextT - cur.t) / 1000).toFixed(3);
      listLines.push(`file '${cur.file}'`);
      listLines.push(`duration ${durSec}`);
    }
    if (rec.frames.length > 0) {
      listLines.push(`file '${rec.frames[rec.frames.length - 1].file}'`);
    }
    fs.writeFileSync(path.join(rec.dir, 'frames.txt'), listLines.join('\n') + '\n');

    let mp4Path = null;
    if (assembleMp4 && rec.frames.length > 0) {
      const ffmpegBin = resolveFfmpegBin();
      if (ffmpegBin) {
        const outMp4 = path.join(rec.dir, 'capture.mp4');
        const r = spawnSync(
          ffmpegBin,
          [
            '-y', '-f', 'concat', '-safe', '0', '-i', path.join(rec.dir, 'frames.txt'),
            '-vf', 'scale=trunc(iw/2)*2:trunc(ih/2)*2',
            '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-movflags', '+faststart',
            outMp4,
          ],
          { stdio: 'pipe', timeout: 30000 }
        );
        if (r.status === 0 && fs.existsSync(outMp4)) {
          mp4Path = outMp4;
        }
      }
    }

    const manifestPath = path.join(rec.dir, 'recording-manifest.json');
    const manifest = {
      schema: 'qa-gui/recording-manifest/v1',
      workspace: clean,
      dir: rec.dir,
      frameCount: rec.frames.length,
      durationMs,
      frames: rec.frames,
      mp4Path,
      env: { atDefault: envNow.atDefault, conditions: envNow.conditions },
      accountIdentity: identity.ok ? identity : null,
      stoppedAt: new Date().toISOString(),
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o600 });

    return {
      ok: true,
      workspace: clean,
      dir: rec.dir,
      frameCount: rec.frames.length,
      durationMs,
      manifestPath,
      mp4Path,
      accountIdentity: identity.ok ? identity : null,
    };
  }

  function shutdown() {
    for (const [k, inst] of live.entries()) {
      inst.cdp.close();
      try { inst.proc.kill('SIGTERM'); } catch {}
      live.delete(k);
    }
    try { db.close(); } catch {}
  }

  return {
    create,
    list,
    get,
    start,
    stop,
    navigate,
    evalJs,
    click,
    screenshot,
    flushStorageState,
    snapshot,
    snapshotLive,
    fork,
    rollback,
    archive,
    coBrowse,
    accountIdentity,
    envSet,
    envGet,
    envReset,
    captureEvidence,
    startRecording,
    stopRecording,
    shutdown,
  };
}

module.exports = {
  createLivingWorkspaces,
  hashDirectoryManifest,
  resolveChromeBin,
};
