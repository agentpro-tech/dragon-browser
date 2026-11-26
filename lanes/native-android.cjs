'use strict';
// BA-1.10 — the Android native driver (native-lane.cjs interface) for one AndroidLane session.
//   reading + touch: Dragon UI server (lanes/android-native/uiserver), a UiAutomation
//     instrumentation on the abstract socket "dragon_ui": no idle wait (`uiautomator dump` took
//     ~2 s and failed on an animated screen in the N0 bench), touches injected in-process;
//   typing: Dragon IME (lanes/android-native/ime), because `adb shell input text` cannot send
//     Unicode; text travels as base64 in a broadcast and is committed into the focused field;
//   apps: adb install / am start / pm. Package and version come from the APK itself (apk-info).
const fs = require('node:fs');
const net = require('node:net');
const crypto = require('node:crypto');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { adb, adbEnv, adbBin } = require('./android.cjs');
const { apkInfo } = require('./apk-info.cjs');

const NATIVE_DIR = path.join(__dirname, 'android-native');
const UISERVER = 'app.dragon.uiserver';
const IME_PKG = 'app.dragon.ime';
const IME = IME_PKG + '/.DragonIme';
const KEYS = { back: 4, home: 3, appSwitch: 187, enter: 66, Enter: 66, delete: 67, Backspace: 67, tab: 61, Tab: 61, escape: 111, Escape: 111, search: 84 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const WINDOW_SKIP_PKGS = new Set(['com.android.systemui']);
// AccessibilityWindowInfo types: 1 application, 2 input method, 3 system, 4 accessibility overlay, 5 split divider.
const WINDOW_KEEP_TYPES = new Set([1, 3]);

class AndroidNative {
  constructor(lane) {
    this.lane = lane; this.platform = 'android'; this.sock = null; this.buf = ''; this.waiters = []; this.child = null; this.prevIme = null;
    // 1.11: the UI server answers only a connection that opens with this session's token.
    this.token = crypto.randomBytes(24).toString('base64url');
  }
  get fastRead() { return true; }
  get serial() { return this.lane.serial; }
  sh(cmd, timeoutMs = 20000) { return adb(['-s', this.serial, 'shell', cmd], { timeoutMs }); }

  // ── the UI server ────────────────────────────────────────────────────────
  // One start at a time: a recording's sampler and a step may both find the server down (Neon 19/11).
  ensureServer() {
    if (this.sock && !this.sock.destroyed) return Promise.resolve();
    if (!this.starting) this.starting = this.startServer().finally(() => { this.starting = null; });
    return this.starting;
  }
  // Window and activity transitions off while Dragon drives native apps (what Espresso asks for):
  // the accessibility tree gives a sliding window's final place at once, and a tap during the slide
  // landed on the button below ("Don't allow", 19/11). App animations (animator scale) stay on.
  // The old values come back at cleanup.
  async quietTransitions() {
    if (this.prevAnim) return;
    const keys = ['window_animation_scale', 'transition_animation_scale'];
    this.prevAnim = {};
    for (const k of keys) { this.prevAnim[k] = String(await this.sh('settings get global ' + k).catch(() => '')).trim(); await this.sh('settings put global ' + k + ' 0').catch(() => {}); }
  }
  async restoreTransitions() {
    if (!this.prevAnim) return;
    for (const [k, v] of Object.entries(this.prevAnim)) await this.sh('settings put global ' + k + ' ' + (v && v !== 'null' ? v : '1')).catch(() => {});
    this.prevAnim = null;
  }
  async startServer() {
    this.watching = false;
    await this.quietTransitions();
    // Installed once per session from the APK shipped with this Dragon (an emulator kept with keep:true
    // may hold an older one).
    if (!this.serverInstalled) { await this.installHelper('dragon-uiserver.apk', UISERVER); this.serverInstalled = true; }
    await this.sh('am force-stop ' + UISERVER).catch(() => {});
    // The token goes in through the shell's stdin, so it is in no command line on the Mac (Astra
    // 19/11); on the device only the shell user sees the am process's arguments.
    this.child = spawn(adbBin(), ['-s', this.serial, 'shell'], { env: adbEnv(), stdio: ['pipe', 'ignore', 'ignore'] });
    this.child.stdin.on('error', () => {});
    this.child.stdin.write('exec am instrument -w -r -e token ' + this.token + ' ' + UISERVER + '/.Server\n');
    this.child.on('exit', () => { this.child = null; });
    if (this.port) { try { await adb(['-s', this.serial, 'forward', '--remove', 'tcp:' + this.port], { timeoutMs: 5000 }); } catch {} }
    this.port = Number(String(await adb(['-s', this.serial, 'forward', 'tcp:0', 'localabstract:dragon_ui'])).trim());
    let lastErr = null;
    for (let i = 0; i < 40; i++) {
      try { await this.connect(); const r = await this.request({ cmd: 'ping' }, 3000); if (r.ok) return; } catch (e) { lastErr = e; }
      try { if (this.sock) this.sock.destroy(); } catch {} this.sock = null;
      await sleep(250);
    }
    throw Object.assign(new Error('the Dragon UI server did not answer: ' + (lastErr && lastErr.message)), { code: 'NATIVE_DRIVER_FAILED' });
  }
  // Helper APKs (UI server, keyboard) are signed with Dragon's fixed helper key (1.11). An emulator
  // kept from before may hold one signed with an older key, which `install -r` refuses: only Dragon's
  // own helper is removed and installed again, never an app of the user's.
  async installHelper(apk, pkg) {
    const file = path.join(NATIVE_DIR, apk);
    try { await adb(['-s', this.serial, 'install', '-r', '-d', '-t', file], { timeoutMs: 120000 }); }
    catch (e) {
      // Another key, or a newer helper that a user build of Android will not downgrade (-d needs a
      // debuggable package): Dragon's own helper is put back to the version this Dragon speaks.
      if (!/INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match|INSTALL_FAILED_VERSION_DOWNGRADE/i.test(String(e.message))) throw e;
      // Removed only when the installed package is Dragon's helper (it declares Dragon's own component):
      // a package that merely shares the name is left alone (Astra 19/11).
      const own = pkg === UISERVER ? /^instrumentation:app\.dragon\.uiserver\/\.Server\b/m.test(String(await this.sh('pm list instrumentation').catch(() => '')))
        : /^app\.dragon\.ime\/\.DragonIme\s*$/m.test(String(await this.sh('ime list -a -s').catch(() => '')));
      if (!own) throw Object.assign(new Error(pkg + ' on this emulator is not Dragon\'s helper and is signed by another key; Dragon leaves it alone'), { code: 'NATIVE_HELPER_CONFLICT' });
      await adb(['-s', this.serial, 'uninstall', pkg], { timeoutMs: 60000 }).catch(() => {});
      await adb(['-s', this.serial, 'install', '-t', file], { timeoutMs: 120000 });
    }
  }
  connect() {
    return new Promise((resolve, reject) => {
      const sock = net.connect(this.port, '127.0.0.1');
      sock.setEncoding('utf8');
      // The first line is the hello with this session's token; the server answers it before anything else.
      // The socket is handed to callers only once the hello is answered (Neon 19/11), within 3 s.
      sock.once('connect', () => {
        this.buf = '';
        const hs = setTimeout(() => { try { sock.destroy(); } catch {} reject(Object.assign(new Error('the UI server did not answer the hello'), { code: 'NATIVE_DRIVER_TIMEOUT' })); }, 3000);
        const w = { resolve: (line) => { clearTimeout(hs); let m = null; try { m = JSON.parse(line); } catch {} if (m && m.ok && m.hello) { this.sock = sock; resolve(); } else { try { sock.destroy(); } catch {} reject(Object.assign(new Error('the UI server refused the session token'), { code: 'NATIVE_DRIVER_AUTH' })); } }, reject: (e) => { clearTimeout(hs); reject(e); } };
        this.waiters.push(w);
        sock.write(JSON.stringify({ cmd: 'hello', token: this.token }) + '\n');
      });
      sock.once('error', reject);
      sock.on('data', (chunk) => { this.buf += chunk; let i; while ((i = this.buf.indexOf('\n')) >= 0) { const line = this.buf.slice(0, i); this.buf = this.buf.slice(i + 1); const w = this.waiters.shift(); if (w) w.resolve(line); } });
      sock.on('close', () => { for (const w of this.waiters.splice(0)) w.reject(Object.assign(new Error('UI server connection closed'), { code: 'NATIVE_DRIVER_FAILED' })); if (this.sock === sock) this.sock = null; });
    });
  }
  request(obj, timeoutMs = 15000) {
    if (!this.sock) return Promise.reject(Object.assign(new Error('UI server not connected'), { code: 'NATIVE_DRIVER_FAILED' }));
    this.chain = (this.chain || Promise.resolve()).then(() => new Promise((resolve, reject) => {
      // A late answer would be read as the next request's: on a timeout the connection is dropped.
      const t = setTimeout(() => { const i = this.waiters.indexOf(w); if (i >= 0) this.waiters.splice(i, 1); try { if (this.sock) this.sock.destroy(); } catch {} this.sock = null; reject(Object.assign(new Error('UI server timed out on ' + obj.cmd), { code: 'NATIVE_DRIVER_TIMEOUT' })); }, timeoutMs);
      const w = { resolve: (line) => { clearTimeout(t); try { resolve(JSON.parse(line)); } catch (e) { reject(e); } }, reject: (e) => { clearTimeout(t); reject(e); } };
      this.waiters.push(w);
      this.sock.write(JSON.stringify(obj) + '\n');
    }));
    const p = this.chain; this.chain = p.catch(() => {}); return p;
  }
  // A lost connection is retried only for reads: a touch that timed out may already have happened,
  // and sending it again would tap twice (Fable 19/11).
  async call(obj, timeoutMs) {
    if (this.stopped) throw Object.assign(new Error('the native driver of this session is stopped'), { code: 'NATIVE_DRIVER_STOPPED' });
    await this.ensureServer();
    try { return await this.request(obj, timeoutMs); }
    catch (e) {
      try { if (this.sock) this.sock.destroy(); } catch {} this.sock = null;
      if (obj.cmd !== 'dump' && obj.cmd !== 'ping') throw e;
      await this.ensureServer(); return this.request(obj, timeoutMs);
    }
  }

  // ── reading ──────────────────────────────────────────────────────────────
  async tree() {
    let r = await this.call({ cmd: 'dump' }, 20000);
    for (let i = 0; i < 4 && r.ok && !(r.windows || []).some((w) => w.nodes && w.nodes.length); i++) { await sleep(150); r = await this.call({ cmd: 'dump' }, 20000); }
    if (!r.ok) throw Object.assign(new Error('UI server: ' + r.error), { code: 'NATIVE_DRIVER_FAILED' });
    const nodes = []; let screen = r.screen && r.screen.w ? { w: r.screen.w, h: r.screen.h } : null;
    const fg = r.foreground || null;
    const appPkg = this.appId || fg;
    // Higher layers are drawn on top: list them first so a dialog's buttons win a text match.
    const wins = (r.windows || []).filter((w) => WINDOW_KEEP_TYPES.has(w.type) && !WINDOW_SKIP_PKGS.has(w.pkg)).sort((a, b) => b.layer - a.layer);
    if (!screen) for (const w of r.windows || []) { const [l, t, rr, b] = w.b; if (!screen || (rr - l) * (b - t) > screen.w * screen.h) screen = { w: rr - l, h: b - t }; }
    // 1.11 masking inputs, not elements: the keyboard's window (type 2), and the texts the system UI
    // shows (a notification with a one-time code); native-lane decides what gets painted.
    const ime = (r.windows || []).find((w) => w.type === 2 && w.b && w.b[3] > w.b[1]);
    const keyboard = ime ? { x: ime.b[0], y: ime.b[1], w: ime.b[2] - ime.b[0], h: ime.b[3] - ime.b[1] } : null;
    const systemTexts = [];
    for (const w of r.windows || []) {
      if (!WINDOW_SKIP_PKGS.has(w.pkg) && w.type !== 3) continue;
      for (const n of w.nodes || []) { const t = [n.text, n.desc].filter(Boolean).join(' '); if (t && n.b) systemTexts.push({ text: t, x: n.b[0], y: n.b[1], w: n.b[2] - n.b[0], h: n.b[3] - n.b[1], win: { x: w.b[0], w: w.b[2] - w.b[0] } }); }
    }
    for (const w of wins) {
      const base = nodes.length;
      for (const n of w.nodes) {
        const [l, t, rr, b] = n.b;
        nodes.push({
          kind: n.cls || '', label: n.desc || '', text: n.editable || n.ed ? '' : (n.text || ''), value: n.ed ? (n.text && n.text !== n.hint ? n.text : '') : undefined, hint: n.hint || '',
          id: n.id || '', x: l, y: t, w: rr - l, h: b - t, clickable: !!(n.cl || n.lc), editable: !!n.ed, enabled: n.en !== false, checkable: !!n.ck, checked: !!n.cd,
          selected: !!n.sel, focused: !!n.fd, secure: !!n.pw, scrollable: !!n.sc, visible: n.vis !== false,
          owner: appPkg && n.pkg && n.pkg !== appPkg ? 'system' : 'app',
          parent: n.p >= 0 ? base + n.p : -1,
        });
      }
    }
    return { nodes, foreground: fg, screen, keyboard, systemTexts, seq: r.seq };
  }
  // 1.11: screen changes counted by the UI server (accessibility events); a recording reads the tree
  // again when this number moves.
  async seq() {
    if (!this.watching) { const w = await this.call({ cmd: 'watch', on: true }, 3000); this.watching = !!(w.ok && w.watching); if (!this.watching) return null; }
    const r = await this.call({ cmd: 'seq' }, 3000); return r.ok && r.watching ? r.seq : null;
  }
  async unwatch() { if (!this.watching) return; this.watching = false; await this.call({ cmd: 'watch', on: false }, 3000).catch(() => {}); }
  async a11yScroll(dir, x, y) { return this.call({ cmd: 'a11yscroll', dir, x, y }, 8000); }

  // ── touch and keys ───────────────────────────────────────────────────────
  async tap(x, y, holdMs = 60) { return this.call({ cmd: 'tap', x, y, holdMs }); }
  async swipe(x1, y1, x2, y2, ms = 250, holdEndMs = 0) { return this.call({ cmd: 'swipe', x1, y1, x2, y2, ms, holdEndMs }, 20000); }
  async pinch(cx, cy, scale, ms = 400) { const from = scale >= 1 ? 200 : 600, to = Math.max(60, Math.min(1400, from * scale)); return this.call({ cmd: 'pinch', cx, cy, from, to, ms }, 20000); }
  async key(name) { const code = KEYS[name] != null ? KEYS[name] : Number(name); if (!Number.isFinite(code)) throw Object.assign(new Error('unknown key ' + name), { code: 'KEY_UNKNOWN' }); return this.call({ cmd: 'key', code }); }
  async button(name) { if (!['back', 'home', 'appSwitch'].includes(name)) return { ok: false, code: 'BUTTON_UNKNOWN', hint: 'back | home | appSwitch' }; return this.key(name); }

  // ── typing through Dragon IME ────────────────────────────────────────────
  async ensureIme() {
    if (this.imeReady) return;
    await this.installHelper('dragon-ime.apk', IME_PKG);
    if (this.prevIme == null) {
      this.prevIme = String(await this.sh('settings get secure default_input_method').catch(() => '')).trim() || '';
      // A session that ended without its cleanup (a killed bridge) leaves Dragon's keyboard as the
      // default; the keyboard to give back is then the emulator's own (19/11: Chrome's keyboard stayed
      // hidden in the next phone session).
      if (!this.prevIme || this.prevIme === IME || this.prevIme === 'null') {
        const list = String(await this.sh('ime list -s').catch(() => '')).split('\n').map((l) => l.trim()).filter((l) => l && l !== IME);
        this.prevIme = list.find((l) => /latin/i.test(l)) || list[0] || '';
      }
    }
    await this.sh('ime enable ' + IME + ' >/dev/null && ime set ' + IME);
    await sleep(300);
    this.imeReady = true;
  }
  async prepareTyping() { await this.ensureIme(); }
  async leaveNative() {
    if (!this.imeReady) return;
    this.imeReady = false;
    if (this.prevIme && this.prevIme !== IME && this.prevIme !== 'null') await this.sh('ime set ' + this.prevIme).catch(() => {});
  }
  // The adb error of a failed broadcast repeats the command line, which carries the typed text
  // (base64): it never leaves this function (Fable 19/11).
  async broadcast(action, extra = '') {
    let out;
    try { out = await this.sh('am broadcast -p ' + IME_PKG + ' -a ' + action + ' ' + extra); }
    catch (e) { throw Object.assign(new Error('Dragon IME broadcast failed (' + action.split('.').pop() + ')'), { code: e.code || 'NATIVE_DRIVER_FAILED' }); }
    const m = /data="([^"]*)"/.exec(out);
    return m ? m[1] : null;
  }
  // The keyboard's service (and so its receiver) exists only while a field is bound to it: right after
  // a tap on a field of a freshly started app it can take a moment (19/11: one fill in 20 got no
  // answer at all). No answer or "no-field" is retried for up to ~2 s.
  async imeSend(action, extra = '') {
    let r = null;
    for (let i = 0; i < 5; i++) { r = await this.broadcast(action, extra); if (r && r.startsWith('ok')) return r; await sleep(200); }
    return r;
  }
  // Dragon IME first (keystroke-like commits); when the keyboard service does not answer (1 fill in
  // 20 on the 19/11 runs), the UI server sets the focused field's text through accessibility.
  async typeText(text) {
    await this.ensureIme();
    const r = await this.imeSend('app.dragon.ime.COMMIT', '--es b64 ' + Buffer.from(String(text), 'utf8').toString('base64'));
    if (r && r.startsWith('ok')) { this.lastInput = 'ime'; return; }
    const f = await this.call({ cmd: 'settext', text: String(text), append: true });
    if (!f.ok) throw Object.assign(new Error('no focused text field took the text (keyboard: ' + r + ', accessibility: ' + f.error + ')'), { code: 'NO_FOCUSED_FIELD' });
    this.lastInput = 'a11y-set-text';
  }
  async clearField() {
    await this.ensureIme();
    const r = await this.imeSend('app.dragon.ime.CLEAR');
    if (!(r && r.startsWith('ok'))) await this.call({ cmd: 'settext', text: '', append: false });
  }

  // N4: the app's debuggable WebViews (socket webview_devtools_remote_<pid>), as CDP targets with
  // their place on screen (Android puts screenX/screenY/width/height in each target's description).
  async webviews(appId) {
    const pid = String(await this.sh('pidof ' + appId).catch(() => '')).trim().split(/\s+/)[0];
    if (!pid) return [];
    const unix = String(await this.sh('cat /proc/net/unix'));
    const sock = (unix.match(/@(webview_devtools_remote_\d+)/g) || []).map((x) => x.slice(1)).find((x) => x.endsWith('_' + pid));
    if (!sock) return [];
    if (!this.wvPorts) this.wvPorts = new Map();
    let port = this.wvPorts.get(sock);
    if (!port) { port = Number(String(await adb(['-s', this.serial, 'forward', 'tcp:0', 'localabstract:' + sock])).trim()); this.wvPorts.set(sock, port); }
    let list = [];
    try { list = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json(); } catch { return []; }
    return list.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl).map((t) => {
      let d = {}; try { d = JSON.parse(t.description || '{}'); } catch {}
      return { url: t.url, title: t.title, webSocketDebuggerUrl: t.webSocketDebuggerUrl.replace('ws://localhost', 'ws://127.0.0.1'), visible: d.visible !== false, ...(d.width ? { bounds: { x: d.screenX || 0, y: d.screenY || 0, w: d.width, h: d.height } } : {}) };
    }).sort((a, b) => (b.visible ? 1 : 0) - (a.visible ? 1 : 0));
  }

  async screenshot() {
    const png = await adb(['-s', this.serial, 'exec-out', 'screencap', '-p'], { encoding: 'buffer', timeoutMs: 20000 });
    return 'data:image/png;base64,' + Buffer.from(png).toString('base64');
  }

  // ── apps ─────────────────────────────────────────────────────────────────
  async install(file) {
    if (!fs.existsSync(file)) return { ok: false, code: 'APP_NOT_FOUND', path: file };
    if (/\.(ipa|app)$/i.test(file)) return { ok: false, code: 'APP_WRONG_BUILD', platform: 'android', hint: 'this is an iOS build; the Android lane installs .apk files' };
    if (/\.aab$/i.test(file)) return { ok: false, code: 'APP_WRONG_BUILD', platform: 'android', hint: 'an .aab is a Play Store bundle; build an .apk (bundletool build-apks --mode=universal) and install that' };
    let info;
    try { info = apkInfo(file); } catch (e) { return { ok: false, code: 'APP_WRONG_BUILD', error: String(e.message).slice(0, 200), hint: 'the Android lane installs .apk files' }; }
    const abi = String(await this.sh('getprop ro.product.cpu.abilist').catch(() => '')).trim().split(',').filter(Boolean);
    if (info.abis.length && abi.length && !info.abis.some((a) => abi.includes(a))) return { ok: false, code: 'APP_WRONG_BUILD', appId: info.appId, abis: info.abis, device: abi, hint: 'the APK carries native code for ' + info.abis.join(', ') + ' only; this emulator runs ' + abi.join(', ') + ': build for ' + abi[0] + ' (or a universal APK)' };
    try { await adb(['-s', this.serial, 'install', '-r', '-t', file], { timeoutMs: 240000 }); }
    catch (e) {
      const msg = String(e.message || e);
      if (/NO_MATCHING_ABIS|INVALID_APK|OLDER_SDK|PARSE_FAILED/.test(msg)) return { ok: false, code: 'APP_WRONG_BUILD', appId: info.appId, error: msg.slice(0, 300) };
      return { ok: false, code: 'APP_INSTALL_FAILED', appId: info.appId, error: msg.slice(0, 300) };
    }
    return { ok: true, appId: info.appId, version: info.version, versionCode: info.versionCode, platform: 'android' };
  }
  async installed(appId) { return String(await this.sh('pm list packages ' + appId).catch(() => '')).split('\n').some((l) => l.trim() === 'package:' + appId); }
  async launch({ appId, deeplink, args, clean }) {
    if (!(await this.installed(appId))) return { ok: false, code: 'APP_NOT_INSTALLED', appId, installed: (await this.list()).apps.map((a) => a.appId) };
    this.appId = appId;
    if (clean) await this.sh('pm clear ' + appId);
    const t0 = Date.now();
    const extras = args && typeof args === 'object' && !Array.isArray(args) ? Object.entries(args).map(([k, v]) => (typeof v === 'number' && Number.isInteger(v) ? ' --ei ' : typeof v === 'boolean' ? ' --ez ' : ' --es ') + shq(k) + ' ' + shq(String(v))).join('') : '';
    let out;
    if (deeplink) out = await this.sh('am start -W -a android.intent.action.VIEW -d ' + shq(String(deeplink)) + ' -p ' + appId + extras, 30000);
    else {
      const comp = String(await this.sh('cmd package resolve-activity --brief -c android.intent.category.LAUNCHER ' + appId)).trim().split('\n').pop().trim();
      if (!comp.includes('/')) return { ok: false, code: 'APP_NOT_LAUNCHABLE', appId, hint: 'the app has no launcher activity' };
      out = await this.sh('am start -W -S -n ' + comp + extras, 30000);
    }
    if (/^Error:|Error type \d|does not exist|unable to resolve/im.test(out)) return { ok: false, code: 'APP_LAUNCH_FAILED', appId, error: out.trim().slice(0, 300) };
    return { ok: true, appId, launchMs: Date.now() - t0, ...(deeplink ? { deeplink } : {}), context: 'native' };
  }
  async terminate(appId) { await this.sh('am force-stop ' + appId); return { ok: true, appId }; }
  async uninstall(appId) { const out = await adb(['-s', this.serial, 'uninstall', appId], { timeoutMs: 60000 }).catch((e) => String(e.message)); return /Success/.test(out) ? { ok: true, appId } : { ok: false, code: 'APP_NOT_INSTALLED', appId, error: String(out).trim().slice(0, 200) }; }
  async list() {
    const out = String(await this.sh('pm list packages -3 --show-versioncode'));
    const apps = out.split('\n').map((l) => /^package:(\S+)(?:\s+versionCode:(\d+))?/.exec(l.trim())).filter(Boolean).map((m) => ({ appId: m[1], versionCode: m[2] ? Number(m[2]) : null })).filter((a) => ![UISERVER, IME_PKG].includes(a.appId));
    return { ok: true, platform: 'android', apps };
  }
  async grant(appId, perms, name) {
    const done = [], skipped = [];
    for (const p of perms) { try { await this.sh('pm grant ' + appId + ' ' + p); done.push(p); } catch (e) { skipped.push({ permission: p, why: String(e.message).split(':').pop().trim().slice(0, 120) }); } }
    if (!done.length) return { ok: false, code: 'PERMISSION_NOT_GRANTABLE', permission: name, appId, skipped, hint: 'the app does not declare it, or Android does not let it be granted ahead: tap the system dialog by its text' };
    return { ok: true, appId, permission: name, granted: done, ...(skipped.length ? { skipped } : {}) };
  }
  async revoke(appId, perms, name) { for (const p of perms) await this.sh('pm revoke ' + appId + ' ' + p).catch(() => {}); return { ok: true, appId, permission: name, revoked: perms }; }
  async running(appId) { return String(await this.sh('pidof ' + appId).catch(() => '')).trim().length > 0; }
  async crashLog(appId) { const out = String(await this.sh('logcat -d -b crash -t 40', 10000).catch(() => '')); const lines = out.split('\n').filter((l) => l.includes(appId) || /FATAL|Exception|at /.test(l)); return lines.slice(-25).join('\n').slice(0, 3000) || null; }

  // Session end: what Dragon installed or changed in this emulator goes back (FR-N1.4), unless the
  // session keeps its device (keep:true): the apps installed in it, and the keyboard.
  async cleanup(installed, keep) {
    await this.restoreTransitions().catch(() => {});
    if (keep) return;
    for (const id of installed || []) { try { await adb(['-s', this.serial, 'uninstall', id], { timeoutMs: 60000 }); } catch {} }
    await this.leaveNative().catch(() => {});
  }
  async stop() {
    this.stopped = true;
    try { if (this.sock) this.sock.destroy(); } catch {}
    try { if (this.child) this.child.kill('SIGTERM'); } catch {}
    try { if (this.port) await adb(['-s', this.serial, 'forward', '--remove', 'tcp:' + this.port], { timeoutMs: 5000 }); } catch {}
    for (const port of (this.wvPorts || new Map()).values()) { try { await adb(['-s', this.serial, 'forward', '--remove', 'tcp:' + port], { timeoutMs: 5000 }); } catch {} }
  }
}
function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

module.exports = { AndroidNative, KEYS };
