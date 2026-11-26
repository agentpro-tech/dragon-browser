'use strict';
// BA-1.9 M3 — the Android lane: real Chrome inside the Android Emulator, driven over CDP through
// `adb forward ... localabstract:chrome_devtools_remote`. One adapter instance = one booted AVD
// owned by one Dragon session. Everything Android-specific lives here; device-lane.cjs is shared.
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { spawn, execFile, execFileSync } = require('node:child_process');
const setup = require('../device-setup.cjs');
const { CdpClient } = require('./cdp-client.cjs');
const calibration = require('./calibration.cjs');
// Records where the last finger touched the page (capture phase, passive: the page sees nothing different).
const TOUCH_SPY = '(() => { if (!window.__dragonTouchSpy) { window.__dragonTouchSpy = true; addEventListener("touchstart", (e) => { const t = e.touches[0]; if (t) window.__dragonLastTouch = { x: t.clientX, y: t.clientY }; }, { capture: true, passive: true }); } window.__dragonLastTouch = null; return true; })()';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const CHROME = 'com.android.chrome';
const CHROME_FLAGS = '_ --disable-fre --no-default-browser-check --no-first-run --disable-signin-promo --disable-features=PrivacySandboxSettings4,Translate,TranslateUI';

function env() { return setup.toolEnv({ ANDROID_EMULATOR_WAIT_TIME_BEFORE_KILL: '3', ...setup.androidEnv() }); }
const bin = (rel) => path.join(setup.SDK(), rel);
function adb(args, { timeoutMs = 20000, encoding = 'utf8' } = {}) {
  return new Promise((resolve, reject) => {
    execFile(bin('platform-tools/adb'), args, { env: env(), timeout: timeoutMs, encoding, maxBuffer: 64 * 1024 * 1024 }, (error, stdout, stderr) => {
      if (error) return reject(Object.assign(new Error('adb ' + args.join(' ') + ': ' + String(stderr || error.message).trim().slice(0, 400)), { stderr: String(stderr || '') }));
      resolve(stdout);
    });
  });
}
function freePort() { return new Promise((resolve, reject) => { const s = net.createServer(); s.on('error', reject); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); }); }

// The emulator puts the adb public key of ANDROID_USER_HOME into the guest at boot, so the key must
// exist before the first boot and the adb server must run with the same ANDROID_USER_HOME, or the
// device shows up "unauthorized".
async function ensureAdbServer() {
  const userHome = process.env.ANDROID_USER_HOME || path.join(require('node:os').homedir(), '.android'); fs.mkdirSync(userHome, { recursive: true });
  if (!fs.existsSync(path.join(userHome, 'adbkey'))) await adb(['keygen', path.join(userHome, 'adbkey')]).catch(() => {});
  try { await adb(['devices'], { timeoutMs: 6000 }); return; } catch {}
  const child = spawn(bin('platform-tools/adb'), ['start-server'], { env: env(), detached: true, stdio: 'ignore' }); child.unref();
  for (let i = 0; i < 20; i++) { await sleep(500); try { await adb(['devices'], { timeoutMs: 4000 }); return; } catch {} }
  throw Object.assign(new Error('the adb server did not start'), { code: 'DEVICE_BOOT_TIMEOUT' });
}
// The pids of emulator processes running this AVD (the launcher and its qemu child).
function avdPids(avd) {
  return new Promise((resolve) => execFile('pgrep', ['-f', '--', '-avd ' + avd + ' '], (e, out) => resolve(String(out || '').split('\n').map(Number).filter(Boolean))));
}
async function waitAvdGone(avd, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) { if (!(await avdPids(avd)).length) return true; await sleep(500); }
  for (const pid of await avdPids(avd)) { try { process.kill(pid, 'SIGKILL'); } catch {} }
  await sleep(1000); return false;
}
async function serials() { const out = await adb(['devices']); return out.split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((p) => p[0]).map(([serial, state]) => ({ serial, state })); }

class AndroidLane {
  // One emulator per AVD: device-lane queues or refuses a second session on the same AVD (1.9.2).
  static resourceKey(profile) { return 'android-avd:' + setup.avdName(profile.device.id); }
  constructor(profile, opts = {}) {
    this.profile = profile; this.opts = opts; this.lane = 'android'; this.engine = 'blink-android';
    this.avd = setup.avdName(profile.device.id);
  }
  async start(coldBoot = false) {
    const t0 = Date.now();
    await ensureAdbServer();
    await waitAvdGone(this.avd, 40000);
    // Session params carry the oriented viewport; the AVD hardware comes from the stored profile.
    setup.reconcileAvdConfig(require('../devices.cjs').get(this.profile.device.id) || this.profile);
    const used = new Set((await serials()).map((s) => s.serial));
    let port = 5580; while (used.has('emulator-' + port) || port > 5680) port += 2;
    this.serial = 'emulator-' + port;
    const log = path.join(setup.ROOT(), 'emulator-' + this.avd + '.log');
    const args = ['-avd', this.avd, '-port', String(port), '-no-audio', '-no-boot-anim', '-no-metrics', '-gpu', 'host', '-no-snapshot-save', ...(coldBoot ? ['-no-snapshot-load', '-wipe-data'] : [])];
    if (!this.opts.visible) args.push('-no-window');
    this.child = spawn(bin('emulator/emulator'), args, { env: env(), detached: true, stdio: ['ignore', fs.openSync(log, 'a'), fs.openSync(log, 'a')] });
    this.child.unref();
    const deadline = Date.now() + (this.opts.bootTimeoutMs || 240000);
    for (;;) {
      if (Date.now() > deadline) { await this.stop(); throw Object.assign(new Error('the Android emulator did not finish booting; see ' + log), { code: 'DEVICE_BOOT_TIMEOUT', log }); }
      try { if ((await adb(['-s', this.serial, 'shell', 'getprop', 'sys.boot_completed'], { timeoutMs: 5000 })).trim() === '1') break; } catch {}
      // An AVD whose data was created with another adb key stays "unauthorized" for good: boot it cold
      // with its data wiped once, which installs this Dragon's key, instead of waiting out the timeout.
      if (!coldBoot && Date.now() - t0 > 30000) {
        const me = (await serials().catch(() => [])).find((s) => s.serial === this.serial);
        if (me && me.state === 'unauthorized') { await this.stop(); await sleep(2000); return this.start(true); }
      }
      await sleep(1500);
    }
    this.bootMs = Date.now() - t0; this.coldBoot = coldBoot;
    await this.prepareChrome();
    return { serial: this.serial, bootMs: this.bootMs };
  }
  async shell(cmd, timeoutMs) { return adb(['-s', this.serial, 'shell', cmd], { timeoutMs }); }
  async prepareChrome() {
    // Clean state per session (cookies, storage), Chrome's first-run screens off, then a page target.
    if (!this.opts.keep) await this.shell('pm clear ' + CHROME).catch(() => {});
    await this.shell('pm grant ' + CHROME + ' android.permission.POST_NOTIFICATIONS').catch(() => {});
    await this.shell("echo '" + CHROME_FLAGS + "' > /data/local/tmp/chrome-command-line && chmod 644 /data/local/tmp/chrome-command-line");
    await this.shell('am set-debug-app --persistent ' + CHROME);
    await this.shell('settings put system screen_off_timeout 2147483647; svc power stayon true; settings put secure show_ime_with_hard_keyboard 1').catch(() => {});
    // Dragon's keyless keyboard is for native apps only; one left as the default by a session that never
    // cleaned up would hide Chrome's keyboard (19/11). The emulator's own keyboard comes back.
    const ime = String(await this.shell('settings get secure default_input_method').catch(() => '')).trim();
    if (ime.startsWith('app.dragon.ime/')) {
      const list = String(await this.shell('ime list -s').catch(() => '')).split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('app.dragon.ime/'));
      const own = list.find((l) => /latin/i.test(l)) || list[0];
      if (own) await this.shell('ime set ' + own).catch(() => {});
    }
    await this.shell('am start -a android.intent.action.VIEW -d about:blank -n ' + CHROME + '/com.google.android.apps.chrome.Main');
    this.cdpPort = await freePort();
    await adb(['-s', this.serial, 'forward', 'tcp:' + this.cdpPort, 'localabstract:chrome_devtools_remote']);
    const deadline = Date.now() + 60000; let page = null;
    while (Date.now() < deadline && !page) {
      try { const list = await (await fetch('http://127.0.0.1:' + this.cdpPort + '/json/list')).json(); page = list.find((t) => t.type === 'page'); } catch {}
      if (!page) await sleep(1000);
    }
    if (!page) throw Object.assign(new Error('Chrome on the emulator exposed no page to DevTools'), { code: 'DEVICE_INSPECTOR_LOST' });
    this.cdp = await new CdpClient(page.webSocketDebuggerUrl).connect();
    await this.cdp.send('Page.enable'); await this.cdp.send('Runtime.enable');
  }
  async evaluate(expression) {
    const r = await this.cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw Object.assign(new Error('page script failed: ' + (r.exceptionDetails.exception && r.exceptionDetails.exception.description || r.exceptionDetails.text)), { code: 'EVAL_FAILED' });
    return r.result ? r.result.value : undefined;
  }
  // The emulator reaches the Mac's loopback as 10.0.2.2: a localhost URL is rewritten, and the result says so.
  hostUrl(url) { try { const u = new URL(url); if (u.hostname === '127.0.0.1' || u.hostname === 'localhost') { u.hostname = '10.0.2.2'; return u.toString(); } } catch {} return url; }
  async navigate(url, attempt = 0) {
    const target = this.hostUrl(url);
    const mark = 'n' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    await this.evaluate('window.__dragonNavMark = ' + JSON.stringify(mark)).catch(() => {});
    await this.cdp.send('Page.navigate', { url: target });
    const deadline = Date.now() + 30000;
    await sleep(300);
    while (Date.now() < deadline) { try { if ((await this.evaluate('window.__dragonNavMark !== ' + JSON.stringify(mark) + ' && document.readyState')) === 'complete') break; } catch {} await sleep(200); }
    const href = await this.evaluate('location.href');
    // Right after boot the emulator's network can lag a few seconds: a connection error page is retried,
    // then reported, never handed back as a loaded page.
    if (/^chrome-error:/.test(href)) {
      if (attempt < 5) { await sleep(1000 + attempt * 500); return this.navigate(url, attempt + 1); }
      throw Object.assign(new Error('the phone could not load ' + target), { code: 'NAVIGATION_FAILED', url: target });
    }
    return { url: href, ...(attempt ? { retries: attempt } : {}), ...(target !== url ? { requestedUrl: url, urlRewritten: 'host loopback is 10.0.2.2 inside the Android emulator' } : {}) };
  }

  async screenSize() {
    const out = await this.shell('wm size'); const m = /(?:Override|Physical) size: (\d+)x(\d+)/.exec(out.split('\n').reverse().join('\n'));
    const w = m ? Number(m[1]) : 1080, h = m ? Number(m[2]) : 2400;
    const landscape = /landscape/.test(String(await this.evaluate('screen.orientation ? screen.orientation.type : ""')));
    return landscape === (w > h) ? { w, h } : { w: h, h: w };
  }
  async screenTap(x, y, holdMs = 60) {
    const X = Math.round(x), Y = Math.round(y);
    await this.shell(holdMs > 300 ? 'input swipe ' + [X, Y, X, Y, Math.round(holdMs)].join(' ') : 'input tap ' + X + ' ' + Y);
  }
  // Waits until the viewport (and the soft keyboard's visual-viewport height) holds still, returns the key.
  async stableViewportKey(maxMs = 2500) {
    const probe = 'JSON.stringify([' + calibration.VIEWPORT_KEY + ', window.visualViewport ? Math.round(visualViewport.height) : 0])';
    let cur = await this.evaluate(probe); const deadline = Date.now() + maxMs;
    while (Date.now() < deadline) { await sleep(200); const next = await this.evaluate(probe); if (next === cur) break; cur = next; }
    return JSON.parse(cur)[0];
  }
  invalidateCalibration() { this.cal = null; }
  async ensureCalibrated() {
    if (this.calibrating) return this.calibrating;
    this.calibrating = this.ensureCalibratedOnce().finally(() => { this.calibrating = null; });
    return this.calibrating;
  }
  async ensureCalibratedOnce() {
    if (this.cal && this.cal.key === (await this.stableViewportKey())) return;
    const s = await this.screenSize();
    const m = await this.evaluate('({ iw: innerWidth, ih: innerHeight, dpr: devicePixelRatio, vt: window.visualViewport ? visualViewport.offsetTop : 0, vh: window.visualViewport ? visualViewport.height : innerHeight })');
    const top = Math.max(0, s.h - m.ih * m.dpr - 0.03 * s.h), left = Math.max(0, (s.w - m.iw * m.dpr) / 2);
    const at = (fx, fy) => ({ x: left + m.iw * m.dpr * fx, y: top + (m.vt + m.vh * fy) * m.dpr });
    try { this.cal = await calibration.calibrate(this, [at(0.3, 0.3), at(0.7, 0.62)], (p) => this.screenTap(p.x, p.y)); }
    catch (e) {
      e.foreground = String(await this.shell("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' | head -2").catch(() => '')).trim().replace(/\s+/g, ' ').slice(0, 300);
      if (process.env.DRAGON_LANE_DEBUG_DIR) { try { const png = await this.screenshot('device'); fs.writeFileSync(path.join(process.env.DRAGON_LANE_DEBUG_DIR, 'cal-fail-' + Date.now() + '.png'), Buffer.from(png.split(',')[1], 'base64')); } catch {} }
      throw e;
    }
  }
  async tap(x, y, holdMs = 60) {
    await this.ensureCalibrated();
    await this.evaluate(TOUCH_SPY);
    const p = calibration.toScreen(this.cal, { x, y });
    await this.screenTap(p.x, p.y, holdMs);
    let got = null;
    for (let i = 0; i < 8 && !got; i++) { got = await this.evaluate('window.__dragonLastTouch || null'); if (!got) await sleep(60); }
    const screen = { x: Math.round(p.x), y: Math.round(p.y) };
    if (!got) {
      const inFrame = await this.evaluate('(() => { const e = document.elementFromPoint(' + Number(x) + ', ' + Number(y) + '); return !!(e && e.tagName === "IFRAME"); })()').catch(() => false);
      if (inFrame) return { input: 'android-screen', screen, landed: 'iframe' };
      await this.shell('input keyevent 4'); await sleep(500); this.cal = null;
      return { input: 'android-screen', screen, missed: 'browser-ui' };
    }
    this.cal = { ...this.cal, bx: got.x - this.cal.ax * p.x, by: got.y - this.cal.ay * p.y };
    return { input: 'android-screen', screen, landed: { x: Math.round(got.x), y: Math.round(got.y) } };
  }
  async touch(type, points) { await this.cdp.send('Input.dispatchTouchEvent', { type, touchPoints: (points || []).map((p) => ({ x: Math.round(p.x), y: Math.round(p.y) })) }); }
  async insertText(text) { await this.cdp.send('Input.insertText', { text: String(text) }); }
  async key(key) {
    const map = { Enter: { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' }, Tab: { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 }, Backspace: { key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 }, Escape: { key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 } };
    const k = map[key] || { key, text: key.length === 1 ? key : undefined };
    await this.cdp.send('Input.dispatchKeyEvent', { type: k.text ? 'keyDown' : 'rawKeyDown', ...k });
    await this.cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: k.key, code: k.code, windowsVirtualKeyCode: k.windowsVirtualKeyCode });
  }
  async screenshot(scope) {
    if (scope === 'device') {
      const png = await adb(['-s', this.serial, 'exec-out', 'screencap', '-p'], { encoding: 'buffer', timeoutMs: 20000 });
      return 'data:image/png;base64,' + Buffer.from(png).toString('base64');
    }
    const s = await this.cdp.send('Page.captureScreenshot', { format: 'png' });
    return 'data:image/png;base64,' + s.data;
  }
  // Android's own screen recorder (up to 3 minutes per file).
  async recordStart({ maxMs }) {
    this.recRemote = '/sdcard/dragon-rec-' + Date.now() + '.mp4';
    this.recChild = spawn(bin('platform-tools/adb'), ['-s', this.serial, 'shell', 'screenrecord', '--bit-rate', '6000000', '--time-limit', String(Math.max(1, Math.round(maxMs / 1000))), this.recRemote], { env: env(), stdio: 'ignore' });
    await sleep(700);
  }
  async recordStop({ dir }) {
    const exited = new Promise((r) => { if (!this.recChild || this.recChild.exitCode !== null) return r(); this.recChild.once('exit', r); });
    await this.shell('pkill -INT screenrecord').catch(() => {});
    await Promise.race([exited, sleep(8000)]); await sleep(500);
    const local = path.join(dir, 'device.mp4');
    await adb(['-s', this.serial, 'pull', this.recRemote, local], { timeoutMs: 120000 });
    await this.shell('rm -f ' + this.recRemote).catch(() => {});
    this.recChild = null;
    return local;
  }
  // Runs `source` in every new document before the page's own scripts (null removes it), and now.
  async maskEveryDocument(source) {
    if (this.maskScriptId) { await this.cdp.send('Page.removeScriptToEvaluateOnNewDocument', { identifier: this.maskScriptId }).catch(() => {}); this.maskScriptId = null; }
    if (!source) { await this.evaluate('(() => { const st = document.getElementById("__dragon_dl_mask_rec"); if (st) st.remove(); return true; })()').catch(() => {}); return; }
    this.maskScriptId = (await this.cdp.send('Page.addScriptToEvaluateOnNewDocument', { source })).identifier;
    await this.evaluate(source);
  }
  // A page rectangle (CSS px) on the screen, in device pixels.
  async screenRect(r) {
    await this.ensureCalibrated();
    const a = calibration.toScreen(this.cal, { x: r.x, y: r.y }), b = calibration.toScreen(this.cal, { x: r.x + r.w, y: r.y + r.h });
    return { x: Math.round(a.x), y: Math.round(a.y), w: Math.round(b.x - a.x), h: Math.round(b.y - a.y) };
  }
  // Where the page sits on the screen, in device pixels (from the calibration map).
  async contentRect() {
    await this.ensureCalibrated();
    const m = await this.evaluate('({ w: innerWidth, h: innerHeight })');
    const a = calibration.toScreen(this.cal, { x: 0, y: 0 }), b = calibration.toScreen(this.cal, { x: m.w, y: m.h });
    return { x: a.x, y: a.y, w: b.x - a.x, h: b.y - a.y };
  }
  async rotate(to) {
    await this.shell('settings put system accelerometer_rotation 0; settings put system user_rotation ' + (to === 'landscape' ? 1 : 0));
    await sleep(1200);
  }
  // Last resort when the bridge exits without time to await stop(): kill this AVD's emulator now.
  stopSync() {
    let pids = [];
    try { pids = String(execFileSync('pgrep', ['-f', '--', '-avd ' + this.avd + ' '], { encoding: 'utf8', timeout: 3000 })).split('\n').map(Number).filter(Boolean); } catch {}
    for (const pid of pids) { try { process.kill(pid, 'SIGKILL'); } catch {} }
  }
  async stop() {
    try { if (this.cdp) this.cdp.close(); } catch {}
    try { if (this.cdpPort) await adb(['-s', this.serial, 'forward', '--remove', 'tcp:' + this.cdpPort], { timeoutMs: 5000 }); } catch {}
    try { if (this.serial) await adb(['-s', this.serial, 'emu', 'kill'], { timeoutMs: 10000 }); } catch {}
    try { if (this.child && this.child.pid) process.kill(this.child.pid, 'SIGTERM'); } catch {}
    this.cdp = null;
    await waitAvdGone(this.avd, 40000);
    // adb lists a dead emulator as "offline" for a moment: closed means gone from `adb devices` too.
    for (let i = 0; i < 20 && this.serial; i++) { const s = await serials().catch(() => []); if (!s.some((d) => d.serial === this.serial)) break; await sleep(500); }
  }
}
module.exports = { AndroidLane, ensureAdbServer, serials, adb, adbEnv: env, adbBin: () => bin('platform-tools/adb') };
