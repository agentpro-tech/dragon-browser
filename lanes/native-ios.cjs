'use strict';
// BA-1.10 — the iOS native driver (native-lane.cjs interface) for one IosLane session.
//   reading + touch: AXe (MIT, `axe describe-ui`, tap, swipe, touch, gesture, key-combo) on the
//     session's simulator; 374 ms a read on the N0 bench, and it keeps working on an animated screen;
//   typing: the simulator's pasteboard (simctl pbcopy, UTF-8) + Cmd-V, as the 1.9 iOS lane types
//     into Safari: AXe's own `type` knows the US layout only (no Vietnamese);
//   apps: xcrun simctl (install, launch, openurl, privacy, listapps).
// AXe uses Apple's private accessibility API for simulators; if an Xcode update breaks it, this file
// is the one to replace (WebDriverAgent behind the same interface), nothing else changes.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const setup = require('../device-setup.cjs');
const axd = require('./ios-axd.cjs');

const HID = { cmd: 227, a: 4, v: 25, enter: 40, Enter: 40, delete: 42, Backspace: 42, tab: 43, Tab: 43, escape: 41, Escape: 41 };
const CLICKABLE = new Set(['Button', 'Link', 'Cell', 'Switch', 'Toggle', 'Slider', 'Tab', 'SegmentedControl', 'Stepper', 'MenuItem', 'PopUpButton', 'Incrementor', 'DisclosureTriangle', 'PickerWheel', 'CheckBox', 'RadioButton', 'DatePicker']);
const EDITABLE = new Set(['TextField', 'SecureTextField', 'TextView', 'SearchField']);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function run(cmd, args, { timeoutMs = 30000, input, env } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(cmd, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, env: env || process.env }, (error, stdout, stderr) => {
      if (error) return reject(Object.assign(new Error(path.basename(cmd) + ' ' + args.slice(0, 2).join(' ') + ': ' + String(stderr || error.message).trim().slice(0, 400)), { stderr: String(stderr || '') }));
      resolve(String(stdout));
    });
    if (input != null) child.stdin.end(input);
  });
}
const axeBin = () => process.env.DRAGON_AXE || setup.which('axe') || 'axe';
const UTF8 = () => ({ ...process.env, LANG: 'en_US.UTF-8', LC_ALL: 'en_US.UTF-8' });

function countNodes(t) { let n = 0; const walk = (x) => { if (!x || typeof x !== 'object') return; n++; for (const c of x.children || []) walk(c); }; for (const r of Array.isArray(t) ? t : [t]) walk(r); return n; }

class IosNative {
  constructor(lane) {
    this.lane = lane; this.platform = 'ios'; this.reportsFocus = false; this.paths = new Map(); this.ph = new Map();
    this.axdClient = null; this.axdFails = 0; this.reader = 'axe';
    axd.ensureBuilt().catch(() => {}); // in the background: reads use AXe until it is ready
  }
  // 1.11: reads go to the resident reader (dragon-axd, ~65 ms) when it is built and healthy, else to
  // AXe (~220 ms). Three failures in a session and the session stays on AXe.
  get fastRead() { return this.reader === 'axd'; }
  // A new app process (launch, terminate, uninstall) gets a fresh reader: the accessibility translator
  // of the old process is not reused.
  resetReader(why) { if (this.axdClient) { this.axdClient.close(); this.axdClient = null; this.axdResets = (this.axdResets || 0) + 1; this.lastReset = why; } }
  async readRaw() {
    if (axd.enabled() && this.axdFails < 3 && axd.state.bin) {
      try {
        if (!this.axdClient || this.axdClient.dead) this.axdClient = new axd.AxdClient(axd.state.bin, this.udid);
        const msg = await this.axdClient.describe();
        // A reader that saw the app's previous process can answer with an empty app (19/11, after an
        // uninstall + install + launch): an empty answer is checked against AXe, and if AXe sees more,
        // the reader is restarted and AXe's tree is used for this read.
        if (countNodes(msg.tree) <= 2) {
          const viaAxe = JSON.parse(await this.axe(['describe-ui']));
          if (countNodes(viaAxe) > countNodes(msg.tree)) { this.resetReader('stale'); this.reader = 'axe'; return viaAxe; }
        }
        this.reader = 'axd';
        return msg.tree;
      } catch (e) {
        this.axdFails++; this.axdError = String(e.message).slice(0, 200);
        if (this.axdFails >= 3 && this.axdClient) { this.axdClient.close(); this.axdClient = null; }
      }
    }
    this.reader = 'axe';
    return JSON.parse(await this.axe(['describe-ui']));
  }
  get udid() { return this.lane.udid; }
  axe(args, o = {}) { return run(axeBin(), [...args, '--udid', this.udid], { timeoutMs: 30000, ...o }); }
  simctl(args, o = {}) { return run('xcrun', ['simctl', ...args], { timeoutMs: 60000, ...o }); }

  async tree() {
    let roots;
    try { roots = await this.readRaw(); }
    catch (e) {
      if (/ENOENT/.test(String(e.message))) throw Object.assign(new Error('AXe is not installed: device.setup {lane:"ios", consent:true} installs it (brew install cameroncooke/axe/axe)'), { code: 'NATIVE_DRIVER_MISSING' });
      throw Object.assign(new Error('AXe could not read the screen: ' + String(e.message).slice(0, 300)), { code: 'NATIVE_DRIVER_FAILED' });
    }
    if (!Array.isArray(roots)) roots = [roots];
    const nodes = []; let screen = null; let fgPid = null; let fgLabel = null;
    const walk = (n, parent) => {
      if (!n || typeof n !== 'object') return;
      const f = n.frame || {};
      const type = String(n.type || '');
      if (type === 'Application') { if (fgPid == null) { fgPid = n.pid; fgLabel = n.AXLabel; } if (!screen && f.width) screen = { w: f.width, h: f.height }; }
      const traits = Array.isArray(n.traits) ? n.traits.map(String) : [];
      // UIKit's scroll indicators show up as sliders ("Vertical scroll bar, 1 page"): not controls.
      if (type === 'Slider' && /scroll bar/i.test(String(n.AXLabel || ''))) { for (const c of n.children || []) walk(c, parent); return; }
      const me = nodes.length;
      nodes.push({
        kind: n.subrole === 'AXSecureTextField' || type === 'SecureTextField' ? 'SecureTextField' : type, label: n.AXLabel || n.title || '', text: '', value: n.AXValue != null ? String(n.AXValue) : undefined,
        id: n.AXUniqueId || '', x: f.x || 0, y: f.y || 0, w: f.width || 0, h: f.height || 0,
        clickable: CLICKABLE.has(type) || (Array.isArray(n.custom_actions) && n.custom_actions.length > 0), editable: EDITABLE.has(type), enabled: n.enabled !== false,
        checkable: type === 'Switch' || type === 'Toggle' || type === 'CheckBox', checked: (type === 'Switch' || type === 'Toggle') ? String(n.AXValue) === '1' : false,
        selected: traits.some((t) => /selected/i.test(t)), focused: false, secure: n.subrole === 'AXSecureTextField' || type === 'SecureTextField', heading: traits.some((t) => /header/i.test(t)) || type === 'Heading',
        scrollable: type === 'ScrollView' || type === 'Table' || type === 'CollectionView', visible: true, pid: n.pid, parent,
      });
      // An empty field reports its placeholder as its value (SwiftUI TextField("Email") has no label,
      // AXValue "Email"). The first value seen for a field after launch is taken as its placeholder:
      // it names the field (as VoiceOver reads it), and the value is empty while it is unchanged.
      const last = nodes[me];
      if (last.editable) {
        const key = last.id || last.kind + '@' + Math.round(last.x) + ',' + Math.round(last.y);
        if (!this.ph.has(key)) this.ph.set(key, last.value || '');
        last.hint = this.ph.get(key);
        if (last.value === last.hint) last.value = '';
      }
      for (const c of n.children || []) walk(c, me);
    };
    for (const r of roots) walk(r, -1);
    if (screen) this.screen = screen;
    const appPid = this.appPid || fgPid;
    for (const n of nodes) n.owner = appPid && n.pid && n.pid !== appPid ? 'system' : 'app';
    // 1.11: the soft keyboard is in the app's tree as one button per key (q, w, e, …, shift, delete),
    // with the QuickType bar (suggested passwords and one-time codes) right above the first row: a
    // masking input, painted while a sensitive field is on screen (iOS does not say which has focus).
    let keyboard = null;
    const keys = nodes.filter((n) => n.kind === 'Button' && n.h > 30 && n.h < 90 && /^(.|\d\b.*|shift|delete|space|return|next keyboard|emoji|dictate|more|numbers|letters|done|go|next|search|send)$/i.test(String(n.label)));
    // Ten keys in the lower part: letters, or the number pad of a PIN / one-time-code field (Astra 19/11);
    // landscape keeps its top row higher (Neon 19/11).
    // Keys on the screen only: a hidden keyboard can stay in the tree below the bottom edge.
    const low = screen ? keys.filter((k) => k.y > screen.h * (screen.w > screen.h ? 0.3 : 0.45) && k.y + k.h <= screen.h + 1) : [];
    if (low.length >= 10 && screen) {
      const top = Math.max(0, Math.min(...low.map((k) => k.y)) - 56); keyboard = { x: 0, y: top, w: screen.w, h: screen.h - top };
      for (const k of low) k.keyboardKey = true;
    }
    // 1.11: a notification banner is SpringBoard's, not in the app's tree. While Dragon paints a capture
    // or a recording (maskReads) and the resident reader is up, the point where banners slide in is
    // read too; texts from another process there are masking inputs like Android's system texts.
    let systemTexts;
    if (this.maskReads && this.reader === 'axd' && screen && this.axdClient && !this.axdClient.dead) {
      try {
        // Two points down the banner's height (title, then body); landscape banners sit higher.
        const ys = screen.w > screen.h ? [30, 60] : [70, 110];
        const appPid = this.appPid || fgPid;
        const texts = [];
        for (const py of ys) {
        const m = await this.axdClient.point(screen.w / 2, py);
        const walkTexts = (n) => { if (!n || typeof n !== 'object') return; const tr = Array.isArray(n.traits) ? n.traits.map(String) : []; if (tr.includes('StatusBarElement')) return; const t = [n.AXLabel, n.AXValue].filter((v) => v != null && v !== '').join(' '); const f = n.frame || {}; if (t && n.pid !== appPid) texts.push({ text: t, x: f.x || 0, y: f.y || 0, w: f.width || 0, h: f.height || 0, win: { x: 0, w: screen.w } }); for (const c of n.children || []) walkTexts(c); };
        for (const r of Array.isArray(m.tree) ? m.tree : [m.tree]) walkTexts(r);
        }
        systemTexts = texts;
      } catch {}
    }
    const readerNote = this.reader === 'axe' && axd.enabled() ? (this.axdError || axd.state.error || (axd.state.bin ? null : 'dragon-axd is being built')) : null;
    return { nodes, screen, keyboard, ...(systemTexts ? { systemTexts } : {}), reader: this.reader, ...(readerNote ? { readerNote } : {}), foreground: fgPid && fgPid === this.appPid ? this.appId : (fgLabel ? 'app:' + fgLabel : null) };
  }

  // Touches go through the lane's serve-sim HID channel when it is open (already connected, no
  // process per gesture; it takes 0..1 screen coordinates), else through AXe.
  hidReady() { return !!(this.screen && this.lane.hid && this.lane.hid.readyState === 1 && this.lane.sendHid); }
  hid(type, x, y) { this.lane.sendHid(3, { type, x: Math.min(1, Math.max(0, x / this.screen.w)), y: Math.min(1, Math.max(0, y / this.screen.h)) }); }
  async tap(x, y, holdMs = 60) {
    if (this.hidReady()) { this.hid('begin', x, y); await sleep(Math.max(40, holdMs)); this.hid('end', x, y); await sleep(60); return; }
    if (holdMs > 300) return this.axe(['touch', '-x', String(Math.round(x)), '-y', String(Math.round(y)), '--down', '--up', '--delay', String(Math.min(holdMs, 10000) / 1000)]);
    return this.axe(['tap', '-x', String(Math.round(x)), '-y', String(Math.round(y))]);
  }
  async swipe(x1, y1, x2, y2, ms = 250, holdEndMs = 0) {
    if (this.hidReady()) {
      const steps = Math.max(4, Math.round(ms / 10));
      this.hid('begin', x1, y1);
      for (let i = 1; i <= steps; i++) { await sleep(ms / steps); this.hid('move', x1 + (x2 - x1) * i / steps, y1 + (y2 - y1) * i / steps); }
      if (holdEndMs) await sleep(holdEndMs);
      this.hid('end', x2, y2); await sleep(30); return;
    }
    return this.axe(['swipe', '--start-x', String(Math.round(x1)), '--start-y', String(Math.round(y1)), '--end-x', String(Math.round(x2)), '--end-y', String(Math.round(y2)), '--duration', String(Math.max(0.05, ms / 1000))]);
  }
  async pinch(cx, cy, scale) { return this.axe(['gesture', 'pinch', '--scale', String(scale === 1 ? 1.01 : scale), '-x', String(Math.round(cx)), '-y', String(Math.round(cy))]); }
  async key(name) { const code = HID[name] != null ? HID[name] : Number(name); if (!Number.isFinite(code)) throw Object.assign(new Error('unknown key ' + name), { code: 'KEY_UNKNOWN' }); return this.axe(['key', String(code)]); }
  async button(name) {
    if (name === 'home') { await this.axe(['button', 'home']); return { ok: true }; }
    if (name === 'back') return { ok: false, code: 'BUTTON_UNSUPPORTED', platform: 'ios', hint: 'an iPhone has no back button: tap the navigation bar\'s back item by its text, or swipe right from the left edge' };
    if (name === 'appSwitch') return { ok: false, code: 'BUTTON_UNSUPPORTED', platform: 'ios', hint: 'no app switcher on the simulator through Dragon; use app.launch to bring an app forward' };
    return { ok: false, code: 'BUTTON_UNKNOWN', hint: 'back | home | appSwitch' };
  }
  async typeText(text) {
    await this.simctl(['pbcopy', this.udid], { input: String(text), env: UTF8() });
    try { await this.axe(['key-combo', '--modifiers', String(HID.cmd), '--key', String(HID.v)]); }
    // The text (a password, maybe) must not stay on the simulator's pasteboard (Fable 19/11).
    finally { await sleep(150); await this.simctl(['pbcopy', this.udid], { input: '', env: UTF8() }).catch(() => {}); }
  }
  async selectAll() { await this.axe(['key-combo', '--modifiers', String(HID.cmd), '--key', String(HID.a)]); }
  async clearField() { await this.axe(['key-combo', '--modifiers', String(HID.cmd), '--key', String(HID.a)]); await this.axe(['key', String(HID.delete)]); }
  async screenshot() {
    const file = path.join(os.tmpdir(), 'dragon-ios-shot-' + process.pid + '-' + Date.now() + '.png');
    try { await this.simctl(['io', this.udid, 'screenshot', '--type=png', file]); return 'data:image/png;base64,' + fs.readFileSync(file).toString('base64'); }
    finally { try { fs.unlinkSync(file); } catch {} }
  }

  // ── apps ─────────────────────────────────────────────────────────────────
  async bundleInfo(dir) {
    const plist = path.join(dir, 'Info.plist');
    if (!fs.existsSync(plist)) return null;
    try { return JSON.parse(await run('plutil', ['-convert', 'json', '-o', '-', plist])); } catch { return null; }
  }
  async install(file) {
    if (!fs.existsSync(file)) return { ok: false, code: 'APP_NOT_FOUND', path: file };
    if (/\.ipa$/i.test(file)) return { ok: false, code: 'APP_WRONG_BUILD', platform: 'ios', hint: 'an .ipa is built for a real iPhone; the iOS Simulator runs a simulator build: a folder ending in .app (Xcode: build for an iOS Simulator destination, Products/<name>.app)' };
    if (/\.apk$/i.test(file)) return { ok: false, code: 'APP_WRONG_BUILD', platform: 'ios', hint: 'this is an Android build; the iOS lane installs a simulator .app folder' };
    const info = fs.statSync(file).isDirectory() ? await this.bundleInfo(file) : null;
    if (!info) return { ok: false, code: 'APP_WRONG_BUILD', platform: 'ios', hint: 'expected a simulator build: a folder ending in .app with an Info.plist' };
    const platforms = info.CFBundleSupportedPlatforms || [];
    if (platforms.length && !platforms.includes('iPhoneSimulator')) return { ok: false, code: 'APP_WRONG_BUILD', appId: info.CFBundleIdentifier, platforms, hint: 'this .app is built for ' + platforms.join(', ') + '; build it for an iOS Simulator destination' };
    try { await this.simctl(['install', this.udid, file], { timeoutMs: 240000 }); }
    catch (e) { return { ok: false, code: 'APP_INSTALL_FAILED', appId: info.CFBundleIdentifier, error: String(e.message).slice(0, 300) }; }
    this.paths.set(info.CFBundleIdentifier, file);
    return { ok: true, appId: info.CFBundleIdentifier, version: info.CFBundleShortVersionString || null, build: info.CFBundleVersion || null, platform: 'ios' };
  }
  async installed(appId) { try { await this.simctl(['get_app_container', this.udid, appId]); return true; } catch { return false; } }
  async pidOf(appId) {
    const out = await this.simctl(['spawn', this.udid, 'launchctl', 'list']).catch(() => '');
    const line = out.split('\n').find((l) => l.includes('UIKitApplication:' + appId + '['));
    const pid = line ? Number(line.trim().split(/\s+/)[0]) : NaN;
    return Number.isFinite(pid) ? pid : null;
  }
  async launch({ appId, deeplink, args, clean }) {
    this.resetReader('launch');
    if (!(await this.installed(appId))) return { ok: false, code: 'APP_NOT_INSTALLED', appId, installed: (await this.list()).apps.map((a) => a.appId) };
    this.appId = appId; this.ph = new Map();
    if (clean) {
      await this.simctl(['terminate', this.udid, appId]).catch(() => {});
      const src = this.paths.get(appId);
      if (src) { await this.simctl(['uninstall', this.udid, appId]); await this.simctl(['install', this.udid, src], { timeoutMs: 240000 }); }
      else return { ok: false, code: 'APP_CLEAN_UNSUPPORTED', appId, hint: 'clean:true reinstalls the build this session installed; install it with app.install first' };
    }
    const t0 = Date.now();
    let confirmedPrompt = false;
    if (deeplink) {
      if (!(await this.pidOf(appId))) { await this.simctl(['launch', this.udid, appId]); await sleep(800); }
      this.appPid = await this.pidOf(appId); // so the system's prompt reads as owner:"system"
      await this.simctl(['openurl', this.udid, String(deeplink)]);
      // iOS may ask "Open in '<app>'?" for a custom scheme; it is the person's own link, so confirm it.
      for (let i = 0; i < 6; i++) {
        await sleep(300);
        const t = await this.tree().catch(() => null);
        // Only the system's own prompt (another process than the app), labelled Open / Mở.
        const open = t && t.nodes.find((n) => /^(open|mở)$/i.test(n.label) && n.clickable && n.owner === 'system');
        if (open) { await this.tap(open.x + open.w / 2, open.y + open.h / 2); confirmedPrompt = true; break; }
        if (t && t.nodes.some((n) => n.pid && n.kind === 'Application' && /./.test(n.label)) && i >= 2) break;
      }
    } else {
      const extra = Array.isArray(args) ? args.map(String) : args && typeof args === 'object' ? Object.entries(args).flatMap(([k, v]) => ['-' + k, String(v)]) : [];
      await this.simctl(['launch', '--terminate-running-process', this.udid, appId, ...extra]);
    }
    this.appPid = await this.pidOf(appId);
    await sleep(600);
    return { ok: true, appId, launchMs: Date.now() - t0, ...(deeplink ? { deeplink } : {}), ...(confirmedPrompt ? { confirmedPrompt: 'Open in app' } : {}), context: 'native' };
  }
  async terminate(appId) { this.resetReader('terminate'); await this.simctl(['terminate', this.udid, appId]).catch(() => {}); return { ok: true, appId }; }
  async uninstall(appId) { this.resetReader('uninstall'); try { await this.simctl(['uninstall', this.udid, appId]); this.paths.delete(appId); return { ok: true, appId }; } catch (e) { return { ok: false, code: 'APP_NOT_INSTALLED', appId, error: String(e.message).slice(0, 200) }; } }
  async list() {
    const plist = await this.simctl(['listapps', this.udid]);
    let apps = {};
    try { apps = JSON.parse(await run('plutil', ['-convert', 'json', '-o', '-', '-'], { input: plist })); } catch {}
    return { ok: true, platform: 'ios', apps: Object.entries(apps).filter(([, a]) => a.ApplicationType === 'User').map(([id, a]) => ({ appId: id, version: a.CFBundleShortVersionString || null, name: a.CFBundleDisplayName || a.CFBundleName || null })) };
  }
  async grant(appId, service, name) { try { await this.simctl(['privacy', this.udid, 'grant', service, appId]); return { ok: true, appId, permission: name, granted: [service] }; } catch (e) { return { ok: false, code: 'PERMISSION_NOT_GRANTABLE', appId, permission: name, error: String(e.message).slice(0, 200) }; } }
  // Revoke returns the permission to "not asked yet" (simctl privacy reset): the app can ask again, as
  // after `pm revoke` on Android. A plain `simctl privacy revoke` means "denied", and iOS then never
  // shows the dialog again (measured 19/11: the location prompt did not appear after revoke).
  async revoke(appId, service, name) { await this.simctl(['privacy', this.udid, 'reset', service, appId]).catch(() => {}); return { ok: true, appId, permission: name, revoked: [service], state: 'not-asked' }; }
  async running(appId) { return (await this.pidOf(appId)) != null; }
  async crashLog(appId) {
    const dir = path.join(os.homedir(), 'Library', 'Logs', 'DiagnosticReports');
    const src = this.paths.get(appId); const exe = src ? ((await this.bundleInfo(src)) || {}).CFBundleExecutable : null;
    try {
      const files = fs.readdirSync(dir).filter((f) => f.endsWith('.ips') && (!exe || f.startsWith(exe))).map((f) => ({ f, t: fs.statSync(path.join(dir, f)).mtimeMs })).filter((x) => Date.now() - x.t < 180000).sort((a, b) => b.t - a.t);
      return files.length ? fs.readFileSync(path.join(dir, files[0].f), 'utf8').slice(0, 3000) : null;
    } catch { return null; }
  }
  // N4: the app's inspectable WKWebViews, from the lane's Web Inspector bridge (inspect-webkit). The
  // simulator's Safari page is the browser context; any other page of this simulator belongs to an app.
  async webviews(appId) {
    if (!this.lane.iwPort) return [];
    let list = [];
    try { list = await (await fetch('http://127.0.0.1:' + this.lane.iwPort + '/json/list')).json(); } catch { return []; }
    const sid = this.lane.sid;
    return list.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl && (!sid || String(t.id).startsWith('sim:' + sid + ':')) && t.id !== this.lane.pageId && !/safari/i.test(String(t.appName || t.description || '')))
      .map((t) => ({ url: t.url, title: t.title, webSocketDebuggerUrl: t.webSocketDebuggerUrl, id: t.id }));
  }
  async stop() { if (this.axdClient) { this.axdClient.close(); this.axdClient = null; } }
  stopSync() { if (this.axdClient) { try { this.axdClient.close(); } catch {} this.axdClient = null; } }
}

module.exports = { IosNative, HID };
