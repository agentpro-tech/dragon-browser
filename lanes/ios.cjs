'use strict';
// BA-1.9 M4 — the iOS lane: real Safari in the iOS Simulator.
//   screen + touch : serve-sim's helper (HID over its /ws channel: [tag][JSON], tag 3 touch, 5 two-finger, 6 key, 12 soft keyboard)
//   page DOM/script: Chrome DevTools Protocol through inspect-webkit's bridge to Safari's Web Inspector
//   text           : the simulator pasteboard (simctl pbcopy) + Cmd-V, so Vietnamese goes in whole
// Page coordinates are mapped to screen touches by calibration (FR-M4.4): an invisible layer records
// where two known taps land, which gives scale and offset; it is redone when the page's viewport moves
// (Safari's toolbar collapses on scroll), never assumed.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { spawn, execFile } = require('node:child_process');
const setup = require('../device-setup.cjs');

const calibration = require('./calibration.cjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const HID = { touch: 0x03, button: 0x04, multi: 0x05, key: 0x06, softKeyboard: 0x0c };
// The height of the view the page shows, in screen points: the keyboard takes it away. Scaled by the
// zoom, so it does not depend on the page: the lane's start page lays out 980 px wide and read 1733 CSS
// px with no keyboard where a device-width page reads 695; both are 695 points.
const VIEW_HEIGHT = '(() => { const vv = window.visualViewport; return vv ? vv.height * vv.scale : innerHeight; })()';
// A field that brings up the text keyboard: not a checkbox, radio, date or other picker, not read-only.
const FIELD_FOCUSED = "(() => { const a = document.activeElement; if (!a || a.disabled || a.readOnly) return false; if (a.isContentEditable || a.tagName === 'TEXTAREA') return true; return a.tagName === 'INPUT' && /^(text|search|email|tel|url|password|number|)$/.test((a.getAttribute('type') || '').toLowerCase()); })()";
// The full keyboard takes ~300 px of the view; the shortcut bar left after folding ~55 or none, and the
// address bar showing or not moves the view by up to ~80. Less than this below the no-keyboard height
// is no keyboard.
const KEYBOARD_UP_PX = 150;
const USAGE = { Enter: 0x28, Escape: 0x29, Backspace: 0x2a, Tab: 0x2b, a: 0x04, v: 0x19, Meta: 0xe3 };

function run(cmd, args, { timeoutMs = 60000, input = null, encoding = 'utf8' } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(cmd, args, { env: setup.toolEnv(), timeout: timeoutMs, encoding, maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (error) return reject(Object.assign(new Error(cmd + ' ' + args.join(' ') + ': ' + String(stderr || error.message).trim().slice(0, 400)), { stderr: String(stderr || '') }));
      resolve(stdout);
    });
    if (input != null) { child.stdin.end(input); }
  });
}
const simctl = (args, o) => run('xcrun', ['simctl', ...args], o);
function freePort() { return new Promise((resolve, reject) => { const s = net.createServer(); s.on('error', reject); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); }); }
const serveSimBin = () => path.join(setup.ROOT(), 'node_modules', '.bin', 'serve-sim');
const inspectWebkitBin = () => path.join(setup.ROOT(), 'node_modules', '.bin', 'inspect-webkit');
const { CdpClient } = require('./cdp-client.cjs');

// A data: URL's payload as bytes, the way browsers read it: %XX is a byte, anything else (a lone %
// as in "width:90%" included) is itself.
function percentDecode(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '%' && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 1, i + 3))) { out.push(Buffer.from([parseInt(s.slice(i + 1, i + 3), 16)])); i += 2; }
    else { let j = i; while (j < s.length && s[j] !== '%') j++; out.push(Buffer.from(s.slice(i, j === i ? i + 1 : j), 'utf8')); i = (j === i ? i : j - 1); }
  }
  return Buffer.concat(out);
}

// data: pages for Safari: one loopback server per bridge, each page under a random path, kept 10 min.
let dataServer = null; const dataPages = new Map();
async function serveData(url) {
  const m = /^data:([^,;]*)((?:;[^,;]*)*),(.*)$/is.exec(url);
  if (!m) throw Object.assign(new Error('not a data: URL'), { code: 'NAVIGATION_FAILED' });
  const raw = percentDecode(m[3]);
  const body = /;base64/i.test(m[2]) ? Buffer.from(raw.toString('latin1'), 'base64') : raw;
  const type = (m[1] || 'text/plain') + (/charset=/i.test(m[2]) ? m[2].replace(/;base64/i, '') : '; charset=utf-8');
  if (!dataServer) {
    dataServer = require('node:http').createServer((req, res) => {
      const page = dataPages.get(req.url.split('?')[0]);
      if (!page) { res.writeHead(404); return res.end(); }
      res.writeHead(200, { 'Content-Type': page.type, 'Cache-Control': 'no-store' }); res.end(page.body);
    });
    await new Promise((r) => dataServer.listen(0, '127.0.0.1', r)); dataServer.unref();
  }
  const key = '/dragon-data/' + require('node:crypto').randomBytes(8).toString('hex');
  dataPages.set(key, { body, type }); setTimeout(() => dataPages.delete(key), 600000).unref();
  return 'http://127.0.0.1:' + dataServer.address().port + key;
}

function evalFailed(d) {
  d = d || {};
  return Object.assign(new Error('page script failed: ' + ((d.exception && d.exception.description) || d.text || 'error')), { code: 'EVAL_FAILED' });
}

class IosLane {
  // Ordinary sessions run on their own clone; keep:true sessions share dragon-<device>-keep, one at a time.
  static resourceKey(profile, opts = {}) { return opts.keep ? 'ios-keep:' + profile.device.id : null; }
  constructor(profile, opts = {}) { this.profile = profile; this.opts = opts; this.lane = 'ios'; this.engine = 'webkit-ios'; this.cal = null; this.last = null; }

  async runtimeId() {
    const type = this.profile.native && this.profile.native.ios && this.profile.native.ios.deviceType;
    const all = JSON.parse(await simctl(['list', 'runtimes', '-j'])).runtimes.filter((r) => /iOS/.test(r.name) && r.isAvailable);
    if (!all.length) throw Object.assign(new Error('no iOS Simulator runtime installed'), { code: 'DEVICE_LANE_NOT_READY' });
    const rts = type ? all.filter((r) => !Array.isArray(r.supportedDeviceTypes) || r.supportedDeviceTypes.some((t) => t.identifier === type)) : all;
    if (!rts.length) throw Object.assign(new Error('no installed iOS runtime supports ' + type), { code: 'DEVICE_LANE_UNSUPPORTED' });
    const want = this.profile.native && this.profile.native.ios && this.profile.native.ios.runtime;
    const pick = want && want !== 'latest' ? rts.find((r) => r.identifier === want || r.version === want) : rts.sort((a, b) => String(b.version).localeCompare(String(a.version), undefined, { numeric: true }))[0];
    return pick || rts[0];
  }
  // The base simulator is a template no session runs on, so every clone starts clean. A session with
  // keep:true runs on its own device (dragon-<id>-keep, cloned from the base once). A base that an
  // earlier build ran sessions on has no marker yet: it is erased once, then marked.
  async baseDevice(rt) {
    const name = 'dragon-' + this.profile.device.id;
    const list = JSON.parse(await simctl(['list', 'devices', '-j'])).devices[rt.identifier] || [];
    const found = list.find((d) => d.name === name && d.isAvailable !== false);
    let udid = found && found.udid;
    if (!udid) {
      const type = (this.profile.native && this.profile.native.ios && this.profile.native.ios.deviceType) || null;
      if (!type) throw Object.assign(new Error('device ' + this.profile.device.id + ' names no iOS simulator type'), { code: 'DEVICE_LANE_UNSUPPORTED' });
      udid = (await simctl(['create', name, type, rt.identifier])).trim();
    }
    const marker = path.join(setup.ROOT(), 'ios-base', udid + '.json');
    if (!fs.existsSync(marker)) {
      if (found) { await simctl(['shutdown', udid]).catch(() => {}); await simctl(['erase', udid], { timeoutMs: 180000 }); }
      fs.mkdirSync(path.dirname(marker), { recursive: true });
      fs.writeFileSync(marker, JSON.stringify({ name, udid, pristineSince: new Date().toISOString() }) + '\n');
    }
    return udid;
  }
  async deviceState() {
    const all = Object.values(JSON.parse(await simctl(['list', 'devices', '-j'])).devices).flat();
    const d = all.find((x) => x.udid === this.udid); return d ? d.state : 'Missing';
  }
  // Boots this.udid and waits until it is up. A device still shutting down from the previous session
  // (keep:true reuses one) ends a boot in Shutdown: wait for it to settle, then boot again.
  async bootDevice() {
    for (let i = 0; ; i++) {
      for (let w = 0; w < 60 && (await this.deviceState()) === 'Shutting Down'; w++) await sleep(500);
      await simctl(['boot', this.udid]).catch((e) => { if (!/Booted/.test(e.message)) throw e; });
      await simctl(['bootstatus', this.udid, '-b'], { timeoutMs: 240000 });
      if ((await this.deviceState()) === 'Booted') return;
      if (i >= 2) throw Object.assign(new Error('simulator ' + this.udid + ' did not stay booted'), { code: 'DEVICE_BOOT_FAILED' });
      await sleep(2000);
    }
  }
  async keepDevice(rt, base) {
    const name = 'dragon-' + this.profile.device.id + '-keep';
    const list = JSON.parse(await simctl(['list', 'devices', '-j'])).devices[rt.identifier] || [];
    const found = list.find((d) => d.name === name && d.isAvailable !== false);
    if (found) return found.udid;
    await simctl(['shutdown', base]).catch(() => {});
    return (await simctl(['clone', base, name], { timeoutMs: 180000 })).trim();
  }
  // Clones a session left behind (its process was killed before stop) are deleted before the next
  // clone: only shut-down ones named dragon-<device>-<time> and older than 15 min, so a session that is
  // cloning or running right now is never touched.
  async pruneClones(rt) {
    const list = JSON.parse(await simctl(['list', 'devices', '-j'])).devices[rt.identifier] || [];
    const prefix = 'dragon-' + this.profile.device.id + '-';
    for (const d of list) {
      if (!d.name.startsWith(prefix) || d.state !== 'Shutdown') continue;
      // The suffix must be a clone time (Date.now() in base 36, within the last year): a longer device
      // name (dragon-iphone-16-pro for iphone-16) is another device, not a clone.
      const suffix = d.name.slice(prefix.length);
      const born = /^[0-9a-z]{8,9}$/.test(suffix) ? parseInt(suffix, 36) : NaN;
      if (!(born > Date.now() - 365 * 86400000) || Date.now() - born < 15 * 60000) continue;
      await simctl(['delete', d.udid]).catch(() => {});
    }
  }
  async start() {
    const t0 = Date.now();
    const rt = await this.runtimeId();
    const base = await this.baseDevice(rt);
    if (this.opts.keep) this.udid = await this.keepDevice(rt, base);
    else {
      await simctl(['shutdown', base]).catch(() => {});
      await this.pruneClones(rt).catch(() => {});
      this.udid = (await simctl(['clone', base, 'dragon-' + this.profile.device.id + '-' + Date.now().toString(36)], { timeoutMs: 180000 })).trim(); this.cloned = true;
    }
    await this.bootDevice();
    this.bootMs = Date.now() - t0;
    if (this.opts.visible) spawn('open', ['-a', 'Simulator', '--args', '-CurrentDeviceUDID', this.udid], { detached: true, stdio: 'ignore' }).unref();
    // Safari's about:blank runs no script the inspector can reach: start on a real (empty) page.
    // Right after boot SpringBoard may not take URLs yet ("Operation timed out"): try a few times.
    const first = await serveData('data:text/html,<meta name=viewport content="width=device-width,initial-scale=1"><title>Dragon</title>');
    for (let i = 0; ; i++) { try { await simctl(['openurl', this.udid, first], { timeoutMs: 40000 }); break; } catch (e) { if (i >= 3) throw e; await sleep(3000); } }
    await this.startServeSim();
    await this.startInspector();
    // The simulator drops the first touches after serve-sim connects (measured: a session's first
    // calibration landed 0 of 2 taps, every later one landed). Calibrating on the start page takes them.
    await this.calibrate().catch(() => {});
    await this.ensureSoftKeyboard().catch(() => { this.softKeyboard = false; });
    await this.measureNoKeyboard({ clearFocus: true });
    return { udid: this.udid, bootMs: this.bootMs, runtime: rt.identifier, softKeyboard: this.softKeyboard };
  }
  async startServeSim() {
    const bin = serveSimBin();
    await run(bin, ['--detach', '-q', this.udid], { timeoutMs: 60000 });
    const stateFile = path.join(os.tmpdir(), 'serve-sim', 'server-' + this.udid + '.json');
    for (let i = 0; i < 40 && !fs.existsSync(stateFile); i++) await sleep(250);
    this.sim = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    this.hid = new WebSocket(this.sim.wsUrl); this.hid.binaryType = 'arraybuffer';
    await new Promise((resolve, reject) => { this.hid.addEventListener('open', resolve); this.hid.addEventListener('error', () => reject(Object.assign(new Error('serve-sim control socket failed'), { code: 'DEVICE_INSPECTOR_LOST' }))); });
    try { this.screen = await (await fetch(this.sim.wsUrl.replace(/^ws/, 'http').replace(/\/ws(\?.*)?$/, '/config'))).json(); } catch { this.screen = null; }
  }
  sendHid(tag, obj) { const body = Buffer.from(JSON.stringify(obj), 'utf8'); const buf = Buffer.alloc(body.length + 1); buf[0] = tag; body.copy(buf, 1); this.hid.send(buf); }
  // The page channel: inspect-webkit (installed with serve-sim) speaks Safari's Web Inspector on one
  // side and Chrome DevTools Protocol on the other. Each simulator's pages carry the pid of that
  // simulator's launchd_sim in their id ("sim:<pid>:..."), so a session only ever attaches to its own.
  async simPid() {
    const out = await run('ps', ['-axo', 'pid=,command='], { timeoutMs: 10000 });
    const line = out.split('\n').find((l) => /launchd_sim/.test(l) && l.includes(this.udid));
    return line ? Number(line.trim().split(/\s+/)[0]) : null;
  }
  async startInspector() {
    this.iwPort = await freePort();
    // DRAGON_IW_LOG=<file>: keep the bridge's protocol trace (diagnostics only).
    const traceFile = process.env.DRAGON_IW_LOG;
    const stdio = traceFile ? ['ignore', fs.openSync(traceFile, 'a'), fs.openSync(traceFile, 'a')] : 'ignore';
    this.iw = spawn(process.execPath, [inspectWebkitBin(), '--port', String(this.iwPort)], { env: setup.toolEnv(traceFile ? { INSPECT_WEBKIT_DEBUG: '1' } : {}), detached: true, stdio }); this.iw.unref();
    this.sid = await this.simPid();
    await this.attach();
  }
  // One inspector session at a time. Web Inspector serves one frontend per page: opening a second
  // connection silences the first, and closing any connection silences the one that is left (both
  // measured on Safari through inspect-webkit). So the lane keeps one session for its whole life (the
  // bridge follows navigations itself, Target.didCommitProvisionalTarget) and replaces it only once it
  // is proven dead: the old socket is closed first, then the new one opened.
  async attach(urlHint) {
    if (this.cdp) { const old = this.cdp; this.cdp = null; try { old.close(); } catch {} await sleep(300); }
    const deadline = Date.now() + 30000; let page = null;
    while (Date.now() < deadline && !page) {
      try {
        const list = await (await fetch('http://127.0.0.1:' + this.iwPort + '/json/list')).json();
        const mine = list.filter((x) => x.type === 'page' && x.webSocketDebuggerUrl && (!this.sid || String(x.id).startsWith('sim:' + this.sid + ':')));
        page = (urlHint && mine.find((x) => x.url === urlHint)) || mine[mine.length - 1] || null;
      } catch {}
      if (!page) await sleep(400);
    }
    if (!page) throw Object.assign(new Error('Safari exposed no page to the Web Inspector'), { code: 'DEVICE_INSPECTOR_LOST' });
    this.cdp = await new CdpClient(page.webSocketDebuggerUrl).connect(); this.pageId = page.id;
    this.bootstrapSent = false; if (this.bootstrap) await this.applyBootstrap().catch(() => {});
  }
  async applyBootstrap() {
    if (!this.cdp) return;
    if (this.bootstrap || this.bootstrapSent) {
      await this.cdp.send('Page.enable', {}, 5000);
      await this.cdp.send('Page.setBootstrapScript', this.bootstrap ? { source: this.bootstrap } : {}, 5000);
      this.bootstrapSent = !!this.bootstrap;
    }
  }
  // Does the session still answer? A trivial script, which an awaited page promise does not hold up.
  async alive(timeoutMs = 3000) {
    if (!this.cdp || this.cdp.closed) return false;
    try { const r = await this.cdp.send('Runtime.evaluate', { expression: '1', returnByValue: true }, timeoutMs); return !!(r && r.result && r.result.value === 1); } catch { return false; }
  }
  // A failed call is retried once on a new session, but only when the session is dead: a slow script
  // on a live session fails as it is (replacing the session would not make it faster).
  async evaluate(expression, retried = false, timeoutMs = 4000) {
    try {
      if (!this.cdp) await this.attach();
      const r = await this.cdp.send('Runtime.evaluate', { expression, returnByValue: false, objectGroup: 'dragon' }, timeoutMs);
      if (r.exceptionDetails) throw evalFailed(r.exceptionDetails);
      return await this.byValue(r.result, timeoutMs);
    } catch (e) {
      if (retried || e.code === 'EVAL_FAILED' || (await this.alive())) throw e;
      await this.attach(); return this.evaluate(expression, true, timeoutMs);
    }
  }
  // Safari's Runtime.evaluate neither awaits a promise nor gives an object by value when asked to wait
  // for it: the result comes back as a handle, a promise is awaited with Runtime.awaitPromise and any
  // other object read by value; plain values come back as they are.
  async byValue(obj, timeoutMs) {
    if (!obj || obj.type !== 'object' || !obj.objectId) return obj ? obj.value : undefined;
    try {
      if (obj.className === 'Promise' || obj.subtype === 'promise') {
        const a = await this.cdp.send('Runtime.awaitPromise', { promiseObjectId: obj.objectId, returnByValue: true }, timeoutMs);
        if (a.wasThrown || a.exceptionDetails) throw evalFailed(a.exceptionDetails || { text: a.result && a.result.description });
        return a.result ? a.result.value : undefined;
      }
      const c = await this.cdp.send('Runtime.callFunctionOn', { objectId: obj.objectId, functionDeclaration: 'function () { return this; }', returnByValue: true }, timeoutMs);
      return c.result ? c.result.value : undefined;
    } finally { this.cdp.send('Runtime.releaseObjectGroup', { objectGroup: 'dragon' }, 5000).catch(() => {}); }
  }
  async ensureChannel() {
    if (!(await this.alive())) await this.attach().catch(() => {});
  }
  async navigate(url) {
    const mark = 'n' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    await this.evaluate('window.__dragonNavMark = ' + JSON.stringify(mark)).catch(() => {});
    // Safari's inspector has no Page.navigate; the page navigates itself. Safari opens no data: URL at
    // top level, so a data: page is served from the bridge's loopback (the simulator shares the Mac's
    // network) and opened like any page: its viewport and scripts behave as they would on a site.
    const target = /^data:/i.test(url) ? await serveData(url) : url;
    await this.evaluate('(location.href = ' + JSON.stringify(target) + ', true)').catch(() => {});
    const deadline = Date.now() + 30000; let done = false;
    while (Date.now() < deadline && !done) {
      try { done = (await this.evaluate('window.__dragonNavMark !== ' + JSON.stringify(mark) + ' && document.readyState', false, 2000)) === 'complete'; } catch {}
      if (!done) await sleep(250);
    }
    this.cal = null;
    return { url: await this.evaluate('location.href'), ...(done ? {} : { loadComplete: false }), ...(target !== url ? { requestedUrl: url.slice(0, 80), servedFrom: 'bridge loopback (Safari opens no data: URL)' } : {}) };
  }
  // ── page CSS px <-> screen (normalized) mapping ──────────────────────────────
  // serve-sim takes normalized 0..1 screen coordinates.
  async calibrate() {
    this.cal = await calibration.calibrate(this, [{ x: 0.35, y: 0.4 }, { x: 0.65, y: 0.62 }], async (p) => {
      this.sendHid(HID.touch, { type: 'begin', x: p.x, y: p.y }); await sleep(60); this.sendHid(HID.touch, { type: 'end', x: p.x, y: p.y });
    });
    return this.cal;
  }
  async ensureCalibrated() {
    if (this.calibrating) return this.calibrating;
    this.calibrating = (async () => { if (!this.cal || this.cal.key !== (await this.evaluate(calibration.VIEWPORT_KEY))) await this.calibrate(); })().finally(() => { this.calibrating = null; });
    return this.calibrating;
  }
  toScreen(p) { return calibration.toScreen(this.cal, p); }
  invalidateCalibration() { this.cal = null; }
  async touch(type, points) {
    if (type === 'touchStart') await this.ensureCalibrated();
    const pts = (points && points.length ? points : this.last || []).map((p) => this.toScreen(p));
    const t = type === 'touchStart' ? 'begin' : type === 'touchMove' ? 'move' : 'end';
    if (pts.length >= 2) this.sendHid(HID.multi, { type: t, x1: pts[0].x, y1: pts[0].y, x2: pts[1].x, y2: pts[1].y });
    else if (pts.length === 1) this.sendHid(HID.touch, { type: t, x: pts[0].x, y: pts[0].y });
    if (points && points.length) this.last = points;
    if (t === 'end') { this.last = null; await sleep(250); await this.ensureChannel(); }
    await sleep(8);
  }
  async key(key) {
    const u = USAGE[key]; if (!u) throw Object.assign(new Error('key ' + key + ' has no HID usage on the iOS lane'), { code: 'KEY_UNSUPPORTED' });
    this.sendHid(HID.key, { type: 'down', usage: u }); await sleep(40); this.sendHid(HID.key, { type: 'up', usage: u }); await sleep(200); await this.ensureChannel();
  }
  async insertText(text) {
    // serve-sim's own typing is a US keyboard; the pasteboard carries any text, Vietnamese included.
    await simctl(['pbcopy', this.udid], { input: String(text) });
    await this.chord(USAGE.v); await sleep(250); await this.ensureChannel();
  }
  // Cmd+key as one quick press: a key held while the simulator lags would auto-repeat (a second paste).
  async chord(usage) {
    this.sendHid(HID.key, { type: 'down', usage: USAGE.Meta }); this.sendHid(HID.key, { type: 'down', usage });
    this.sendHid(HID.key, { type: 'up', usage }); this.sendHid(HID.key, { type: 'up', usage: USAGE.Meta });
  }
  // Select the focused field's text the way a person with a keyboard does (Cmd-A).
  async selectAll() { await this.chord(USAGE.a); await sleep(150); }
  // A phone shows its soft keyboard when a field takes focus; the simulator hides it while a hardware
  // keyboard is attached, and serve-sim's key events are one. The simulator's own toggle (its Cmd-K,
  // HID tag 12) turns it back on. Checked once per session on the start page with a scratch field, so
  // every later focus covers the page the way it does on a phone (FR-M4.5).
  async ensureSoftKeyboard() {
    const ADD = "(() => { const i = document.createElement('input'); i.id = '__dragon_kb'; i.style.cssText = 'position:fixed;left:20px;right:20px;top:35%;height:44px;font-size:16px;z-index:2147483646'; document.body.appendChild(i); window.__dragonKbBase = innerHeight; const r = i.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()";
    // Safari 27 shrinks the layout viewport too: the height is compared with the one before focus.
    const SHOWN = '(() => { const vv = window.visualViewport; return Math.min(vv ? vv.height : innerHeight, innerHeight) < window.__dragonKbBase - 50; })()';
    const at = await this.evaluate(ADD);
    try {
      await this.touch('touchStart', [at]); await sleep(60); await this.touch('touchEnd', []); await sleep(900);
      let shown = await this.evaluate(SHOWN);
      if (!shown) { this.sendHid(HID.softKeyboard, {}); await sleep(900); shown = await this.evaluate(SHOWN); }
      this.softKeyboard = !!shown;
    } finally {
      await this.evaluate("(() => { const i = document.getElementById('__dragon_kb'); if (i) { i.blur(); i.remove(); } return true; })()").catch(() => {});
      await sleep(500);
    }
  }
  // A phone's soft keyboard comes up when a field takes focus and stays up while you type. The
  // simulator hides it whenever a hardware keyboard is in play, and serve-sim's keys are one: the
  // boot-time check (ensureSoftKeyboard) can miss it (the first touches after serve-sim connects are
  // dropped), and Cmd-A/Cmd-V fold it into the shortcut bar (BA-1.9 §11, 1.9.1). So the lane keeps the
  // no-keyboard view height of the session and, around every typing step, checks the keyboard against
  // it: missing once the field has focus, or gone after typing while the field still has focus, gets
  // the simulator's toggle (HID tag 12) once. Never toggled while it is up, so it is never hidden.
  keyboardUp(h) { return typeof this.noKbHeight === 'number' && h < this.noKbHeight - KEYBOARD_UP_PX; }
  async keyboardMark() {
    if (typeof this.noKbHeight !== 'number') return null;
    await sleep(150);
    let h = await this.evaluate(VIEW_HEIGHT);
    if (!this.keyboardUp(h) && await this.evaluate(FIELD_FOCUSED)) {
      this.sendHid(HID.softKeyboard, {}); await sleep(900);
      h = await this.evaluate(VIEW_HEIGHT);
    }
    return { h, upBefore: this.keyboardUp(h) };
  }
  async keyboardRestore(mark) {
    if (!mark || process.env.DRAGON_PHONE_NO_KB_RESTORE === '1') return null;
    await sleep(350);
    if (this.keyboardUp(await this.evaluate(VIEW_HEIGHT))) return 'kept';
    if (!(await this.evaluate(FIELD_FOCUSED))) return 'field-blurred';
    this.sendHid(HID.softKeyboard, {}); await sleep(900);
    return this.keyboardUp(await this.evaluate(VIEW_HEIGHT)) ? 'restored' : 'lost';
  }
  // The view with no field focused: the reference keyboardUp compares with (again after a rotation).
  // At start the lane owns the page and clears focus first; after a rotation a field may hold the
  // caller's focus, so it measures only when nothing does, and otherwise leaves the reference unset
  // (typing then reports softKeyboard:"unmeasured" instead of guessing).
  async measureNoKeyboard({ clearFocus = false } = {}) {
    try {
      if (clearFocus) {
        await this.evaluate("(() => { const a = document.activeElement; if (a && a !== document.body && a.blur) a.blur(); return true; })()");
        await sleep(600);
      } else if (await this.evaluate(FIELD_FOCUSED)) { this.noKbHeight = null; return; }
      this.noKbHeight = await this.evaluate(VIEW_HEIGHT);
    } catch { this.noKbHeight = null; }
  }

  async screenshot() {
    const file = path.join(os.tmpdir(), 'dragon-ios-' + this.udid + '-' + Date.now() + '.png');
    await simctl(['io', this.udid, 'screenshot', '--type=png', file], { timeoutMs: 20000 });
    const b = fs.readFileSync(file); fs.rmSync(file, { force: true });
    return 'data:image/png;base64,' + b.toString('base64');
  }
  // Screen size in pixels (the simulator's screenshot), for rectangles in screen pixels; a rotation
  // changes it.
  async screenPixels() {
    if (this.px) return this.px;
    const b = Buffer.from((await this.screenshot()).split(',')[1], 'base64');
    this.px = { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
    return this.px;
  }
  // A page rectangle (CSS px) on the screen, in screen pixels (calibration gives normalized 0..1).
  async screenRect(r) {
    await this.ensureCalibrated(); const px = await this.screenPixels();
    const a = this.toScreen({ x: r.x, y: r.y }), b = this.toScreen({ x: r.x + r.w, y: r.y + r.h });
    return { x: Math.round(a.x * px.w), y: Math.round(a.y * px.h), w: Math.round((b.x - a.x) * px.w), h: Math.round((b.y - a.y) * px.h) };
  }
  // Where the page sits on the screen, in screen pixels.
  async contentRect() {
    const m = await this.evaluate('({ w: innerWidth, h: innerHeight })');
    return this.screenRect({ x: 0, y: 0, w: m.w, h: m.h });
  }
  // Runs `source` in every new document before the page's own scripts (null removes it), and now:
  // Web Inspector's Page.setBootstrapScript, which the bridge passes through to Safari. It takes
  // effect only with the Page domain on (measured), and a new session gets it again (attach).
  async maskEveryDocument(source) {
    this.bootstrap = source || null;
    await this.applyBootstrap();
    if (!source) { await this.evaluate('(() => { const st = document.getElementById("__dragon_dl_mask_rec"); if (st) st.remove(); return true; })()').catch(() => {}); return; }
    await this.evaluate(source);
  }
  // The simulator's own recorder (simctl io recordVideo, H.264), stopped with SIGINT as with Ctrl-C.
  async recordStart({ dir, maxMs }) {
    this.recFile = path.join(dir, 'device.mp4');
    const child = spawn('xcrun', ['simctl', 'io', this.udid, 'recordVideo', '--codec=h264', '--force', this.recFile], { env: setup.toolEnv(), stdio: ['ignore', 'pipe', 'pipe'] });
    this.recChild = child;
    await new Promise((resolve) => {
      let said = ''; const done = () => { clearTimeout(timer); resolve(); };
      const timer = setTimeout(resolve, 6000);
      const hear = (d) => { said += d; if (/Recording started/i.test(said)) done(); };
      child.stdout.on('data', hear); child.stderr.on('data', hear); child.once('exit', done);
    });
    this.recTimer = setTimeout(() => { try { child.kill('SIGINT'); } catch {} }, maxMs); this.recTimer.unref();
  }
  async recordStop() {
    clearTimeout(this.recTimer);
    const child = this.recChild; this.recChild = null;
    if (child && child.exitCode === null) {
      const exited = new Promise((r) => child.once('exit', r));
      child.kill('SIGINT'); await Promise.race([exited, sleep(20000)]);
    }
    if (!fs.existsSync(this.recFile)) throw Object.assign(new Error('the simulator recorder wrote no file'), { code: 'RECORDING_FAILED' });
    return this.recFile;
  }
  async rotate(to) { await run(serveSimBin(), ['rotate', to === 'landscape' ? 'landscape_right' : 'portrait', '-d', this.udid], { timeoutMs: 20000 }); await sleep(1200); this.cal = null; this.px = null; await this.measureNoKeyboard(); }
  // Last resort when the bridge exits without time to await stop(): stop helpers, delete the clone.
  stopSync() {
    const { execFileSync } = require('node:child_process');
    for (const c of [this.recChild, this.iw]) { try { if (c && c.pid) process.kill(c.pid, 'SIGKILL'); } catch {} }
    try { if (this.udid) execFileSync(serveSimBin(), ['--kill', this.udid], { timeout: 10000, stdio: 'ignore' }); } catch {}
    try { if (this.udid) execFileSync('xcrun', ['simctl', 'shutdown', this.udid], { timeout: 20000, stdio: 'ignore' }); } catch {}
    try { if (this.udid && this.cloned) execFileSync('xcrun', ['simctl', 'delete', this.udid], { timeout: 20000, stdio: 'ignore' }); } catch {}
  }
  async stop() {
    if (this.recChild) await this.recordStop().catch(() => {});
    try { if (this.cdp) this.cdp.close(); } catch {}
    try { if (this.hid) this.hid.close(); } catch {}
    try { if (this.iw && this.iw.pid) process.kill(this.iw.pid, 'SIGTERM'); } catch {}
    try { if (this.udid) await run(serveSimBin(), ['--kill', this.udid], { timeoutMs: 20000 }); } catch {}
    try { if (this.udid) await simctl(['shutdown', this.udid]); } catch {}
    try { if (this.udid && this.cloned) await simctl(['delete', this.udid]); } catch {}
  }
}
module.exports = { IosLane, percentDecode };
