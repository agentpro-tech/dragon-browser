'use strict';
// Dragon Browser 1.9 (BA-1.9 M2) — what each phone lane needs, what is missing, and installing
// what Dragon may install. Everything lands under one folder (DRAGON_MOBILE_DIR, default
// ~/.dragon-browser/mobile) and never touches tools the user installed elsewhere.
//
// Three kinds of fix, named in every missing component:
//   auto     Dragon installs it in device.setup (consent:true for the call)
//   license  needs the user's yes to the vendor's terms first (consent.license:true)
//   user     a step only the person can do (install Xcode from the App Store, type the Mac password)
// Components are data (COMPONENTS below); the doctor and the installer read the same table.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, spawn } = require('node:child_process');
const devices = require('./devices.cjs');

const ROOT = () => process.env.DRAGON_MOBILE_DIR || path.join(os.homedir(), '.dragon-browser', 'mobile');
const SDK = () => path.join(ROOT(), 'android');
const AVD_HOME = () => path.join(ROOT(), 'avd');
const ANDROID_REPO = 'https://dl.google.com/android/repository/';
const XCODE_STORE = 'macappstore://apps.apple.com/app/xcode/id497799835';
// Pinned (1.9.2): the iOS lane speaks serve-sim's private HID protocol (tags 3/5/6/12) and its
// state-file layout; an unpinned `latest` could change both under a running install. Raise the pin
// only after the iOS acceptance e2e passes on the new version.
const SERVE_SIM_VERSION = process.env.DRAGON_SERVE_SIM_VERSION || '0.1.49';
const serveSimInstalled = () => { try { return JSON.parse(fs.readFileSync(path.join(ROOT(), 'node_modules', 'serve-sim', 'package.json'), 'utf8')).version || null; } catch { return null; } };

const run = (cmd, args, opts = {}) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: opts.timeout || 20000, env: { ...process.env, ...(opts.env || {}) }, input: opts.input });
  return { ok: r.status === 0, status: r.status, out: String(r.stdout || ''), err: String(r.stderr || ''), error: r.error ? String(r.error.message) : null };
};
const exists = (p) => { try { fs.accessSync(p); return true; } catch { return false; } };
const which = (bin, extra = []) => {
  for (const dir of [...extra, ...(process.env.PATH || '').split(':'), '/opt/homebrew/bin', '/usr/local/bin']) {
    const p = path.join(dir, bin); if (dir && exists(p)) return p;
  }
  return null;
};

// ── Java (the Android command-line tools need 17 or newer) ─────────────────────
function javaHome() {
  const cands = [];
  if (process.env.JAVA_HOME) cands.push(process.env.JAVA_HOME);
  cands.push(path.join(ROOT(), 'jdk', 'Contents', 'Home'), path.join(ROOT(), 'jdk'));
  for (const v of ['21', '17']) for (const pre of ['/opt/homebrew/opt', '/usr/local/opt']) cands.push(path.join(pre, 'openjdk@' + v, 'libexec', 'openjdk.jdk', 'Contents', 'Home'));
  cands.push('/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home');
  if (process.platform === 'darwin') { const r = run('/usr/libexec/java_home', ['-v', '17+']); if (r.ok) cands.push(r.out.trim()); }
  for (const home of cands) {
    if (!home || !exists(path.join(home, 'bin', 'java'))) continue;
    const r = run(path.join(home, 'bin', 'java'), ['-version']);
    const m = /version "(\d+)/.exec(r.err + r.out);
    if (m && Number(m[1]) >= 17) return home;
  }
  return null;
}

function androidEnv() {
  // ANDROID_USER_HOME stays Android's default (~/.android): the emulator puts that adb key into the guest.
  const env = { ANDROID_SDK_ROOT: SDK(), ANDROID_HOME: SDK(), ANDROID_AVD_HOME: AVD_HOME() };
  const jh = javaHome(); if (jh) env.JAVA_HOME = jh;
  return env;
}
const sdkBin = (rel) => path.join(SDK(), rel);
const androidProfiles = () => devices.list({ platform: 'android' }).devices.map((d) => devices.get(d.id).device).filter((d) => d.android && d.android.systemImage);
const imageDir = (pkg) => path.join(SDK(), ...pkg.split(';'));
const avdName = (id) => 'dragon-' + id;

// The oldest macOS the Mac App Store's current Xcode installs on (Xcode 27 needs 26.6, seen 2026-11-18).
const MIN_MACOS_FOR_XCODE = '26.6';
function versionAtLeast(have, want) {
  const a = String(have || '').trim().split('.').map(Number), b = String(want).split('.').map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) { const x = a[i] || 0, y = b[i] || 0; if (x !== y) return x > y; }
  return true;
}
// ── what each lane needs ───────────────────────────────────────────────────────
const COMPONENTS = {
  android: [
    { id: 'java', name: 'Java 17+ (for the Android command-line tools)', check: () => !!javaHome(),
      fix: () => ({ kind: 'auto', how: which('brew') ? 'brew install openjdk@17' : 'download Temurin 17 into ' + path.join(ROOT(), 'jdk'), approxBytes: 200e6 }) },
    { id: 'cmdline-tools', name: 'Android command-line tools', check: () => exists(sdkBin('cmdline-tools/latest/bin/sdkmanager')),
      fix: () => ({ kind: 'auto', how: 'download from ' + ANDROID_REPO, approxBytes: 160e6 }) },
    { id: 'license', name: 'Android SDK license (Google)', check: () => exists(path.join(SDK(), 'licenses', 'android-sdk-license')),
      fix: () => ({ kind: 'license', terms: 'https://developer.android.com/studio/terms', how: 'device.setup {lane:"android", consent:{license:true}}' }) },
    { id: 'platform-tools', name: 'adb (platform-tools)', check: () => exists(sdkBin('platform-tools/adb')), fix: () => ({ kind: 'auto', approxBytes: 15e6 }) },
    { id: 'emulator', name: 'Android Emulator', check: () => exists(sdkBin('emulator/emulator')), fix: () => ({ kind: 'auto', approxBytes: 450e6 }) },
    { id: 'system-images', name: 'Android system images with Chrome', check: () => androidProfiles().every((d) => exists(path.join(imageDir(d.android.systemImage), 'system.img'))),
      fix: () => ({ kind: 'auto', packages: [...new Set(androidProfiles().map((d) => d.android.systemImage))], approxBytes: 2e9 * new Set(androidProfiles().map((d) => d.android.systemImage)).size }) },
    { id: 'avds', name: 'One virtual device per Android profile', check: () => androidProfiles().every((d) => exists(path.join(AVD_HOME(), avdName(d.id) + '.avd', 'config.ini'))),
      fix: () => ({ kind: 'auto', devices: androidProfiles().map((d) => d.id) }) },
  ],
  ios: [
    { id: 'apple-silicon', name: 'macOS on Apple silicon', check: () => process.platform === 'darwin' && process.arch === 'arm64',
      fix: () => ({ kind: 'unsupported', why: 'the iOS lane needs macOS and an Apple-silicon Mac (serve-sim\'s helper does not run on Intel)' }) },
    // The App Store's Xcode needs a recent macOS; an Xcode already installed is enough on its own.
    { id: 'macos-version', name: 'macOS ' + MIN_MACOS_FOR_XCODE + ' or later (for the App Store\'s Xcode)',
      check: () => run('xcrun', ['simctl', 'help']).ok || versionAtLeast(run('sw_vers', ['-productVersion']).out, MIN_MACOS_FOR_XCODE),
      fix: () => ({ kind: 'user', how: 'update macOS to ' + MIN_MACOS_FOR_XCODE + ' or later (System Settings, General, Software Update), then install Xcode' }) },
    { id: 'xcode', name: 'Xcode', check: () => run('xcrun', ['simctl', 'help']).ok,
      fix: () => ({ kind: 'user', how: 'install Xcode from the Mac App Store; Dragon does the rest once it is there', open: XCODE_STORE }) },
    { id: 'xcode-first-launch', name: 'Xcode license and first-launch setup', check: () => run('xcodebuild', ['-checkFirstLaunchStatus']).ok,
      fix: () => ({ kind: 'user', how: 'macOS asks for the Mac password once (xcodebuild -license accept, -runFirstLaunch)' }) },
    { id: 'ios-runtime', name: 'iOS Simulator runtime', check: () => { const r = run('xcrun', ['simctl', 'list', 'runtimes', '-j']); try { return JSON.parse(r.out).runtimes.some((x) => /iOS/.test(x.name) && x.isAvailable); } catch { return false; } },
      fix: () => ({ kind: 'auto', how: 'xcodebuild -downloadPlatform iOS', approxBytes: 8e9 }) },
    { id: 'serve-sim', name: 'serve-sim helper (screen, touch, and the page inspector bridge)', check: () => exists(path.join(ROOT(), 'node_modules', '.bin', 'serve-sim')) && exists(path.join(ROOT(), 'node_modules', '.bin', 'inspect-webkit')) && serveSimInstalled() === SERVE_SIM_VERSION,
      fix: () => ({ kind: 'auto', how: 'npm install serve-sim@' + SERVE_SIM_VERSION + ' into ' + ROOT(), installed: serveSimInstalled(), pinned: SERVE_SIM_VERSION, approxBytes: 30e6 }) },
    // 1.10 native apps only (native:true: a missing one does not stop the iOS lane's browser).
    { id: 'axe', native: true, name: 'AXe (reads and drives native iOS apps; MIT)', check: () => !!(process.env.DRAGON_AXE || which('axe')),
      fix: () => (which('brew') ? { kind: 'auto', how: 'brew install cameroncooke/axe/axe', approxBytes: 70e6 } : { kind: 'user', how: 'install Homebrew (brew.sh), then device.setup {lane:"ios"} installs AXe' }) },
  ],
};

function freeBytes(dir) {
  try { const s = fs.statfsSync(fs.existsSync(dir) ? dir : os.homedir()); return s.bavail * s.bsize; } catch { return null; }
}

function laneDoctor(lane) {
  if (lane === 'emu') return { lane, state: 'ready', components: [] };
  const comps = (COMPONENTS[lane] || []).map((c) => { let ok = false; try { ok = !!c.check(); } catch { ok = false; } const base = { id: c.id, name: c.name, ...(c.native ? { native: true } : {}) }; return ok ? { ...base, state: 'ready' } : { ...base, state: 'missing', fix: c.fix() }; });
  // Native-app parts (1.10) are reported, and counted in nativeState, not in the lane's state.
  const nativeMissing = comps.filter((c) => c.native && c.state !== 'ready');
  const missing = comps.filter((c) => c.state !== 'ready' && !c.native);
  const unsupported = missing.find((c) => c.fix.kind === 'unsupported');
  const state = unsupported ? 'unsupported' : !missing.length ? 'ready' : missing.some((c) => c.fix.kind === 'user') ? 'needs_user' : 'missing';
  const needBytes = missing.reduce((n, c) => n + (c.fix.approxBytes || 0), 0);
  const nativeState = state !== 'ready' ? state : nativeMissing.length ? (nativeMissing.some((c) => c.fix.kind === 'user') ? 'needs_user' : 'missing') : 'ready';
  return { lane, state, nativeState, components: comps, ...(unsupported ? { why: unsupported.fix.why } : {}), ...(needBytes ? { downloadBytes: needBytes } : {}) };
}

function doctor() {
  const lanes = {}; for (const lane of devices.LANES) lanes[lane] = laneDoctor(lane);
  const job = readJob();
  return { ok: true, root: ROOT(), freeBytes: freeBytes(ROOT()), lanes, setup: job };
}

// ── setup job (one at a time, runs detached, progress in a status file) ────────
const JOB_FILE = () => path.join(ROOT(), 'setup-job.json');
function readJob() { try { return JSON.parse(fs.readFileSync(JOB_FILE(), 'utf8')); } catch { return null; } }
function writeJob(j) { fs.mkdirSync(ROOT(), { recursive: true }); fs.writeFileSync(JOB_FILE(), JSON.stringify({ ...j, updatedAt: new Date().toISOString() }, null, 2)); }
function pidAlive(pid) { try { process.kill(pid, 0); return true; } catch { return false; } }

function startSetup(params = {}) {
  const lane = params.lane;
  if (lane !== 'android' && lane !== 'ios') return { ok: false, code: 'SETUP_LANE_INVALID', error: 'lane is android or ios' };
  if (params.consent !== true && !(params.consent && typeof params.consent === 'object')) return { ok: false, code: 'SETUP_CONSENT_REQUIRED', error: 'device.setup installs software: pass consent:true (and consent:{license:true} for vendor terms)', doctor: laneDoctor(lane) };
  const running = readJob();
  if (running && running.state === 'running' && running.pid && pidAlive(running.pid)) return { ok: false, code: 'SETUP_BUSY', job: running };
  const before = laneDoctor(lane);
  if (before.state === 'unsupported') return { ok: false, code: 'DEVICE_LANE_UNSUPPORTED', error: before.why, doctor: before };
  const need = before.downloadBytes || 0, free = freeBytes(ROOT());
  if (need && free != null && free < need * 1.5) return { ok: false, code: 'SETUP_DISK_LOW', needBytes: need, freeBytes: free };
  const license = params.consent === true ? false : params.consent.license === true;
  fs.mkdirSync(ROOT(), { recursive: true });
  const log = path.join(ROOT(), 'setup-' + lane + '.log');
  const child = spawn(process.execPath, [path.join(__dirname, 'tools', 'device-setup.mjs'), '--lane', lane, ...(license ? ['--accept-license'] : [])],
    { detached: true, stdio: ['ignore', fs.openSync(log, 'a'), fs.openSync(log, 'a')], env: process.env });
  child.unref();
  const job = { lane, state: 'running', pid: child.pid, startedAt: new Date().toISOString(), log, step: 'starting' };
  writeJob(job);
  return { ok: true, job };
}

// The AVD settings Dragon owns, from the device profile. The emulator rewrites config.ini as
// "key = value", so reading accepts spaces around "=".
function avdConfig(profile) {
  const d = profile.device || profile;
  const lcd = (d.android && d.android.lcd) || { width: Math.round(d.viewport.w * d.viewport.dpr), height: Math.round(d.viewport.h * d.viewport.dpr), density: Math.round(d.viewport.dpr * 160) };
  return { 'hw.lcd.width': lcd.width, 'hw.lcd.height': lcd.height, 'hw.lcd.density': lcd.density, 'hw.keyboard': 'no', 'hw.gpu.enabled': 'yes', 'hw.gpu.mode': 'auto', showDeviceFrame: 'no', 'hw.ramSize': 2048, 'disk.dataPartition.size': '4G', ...((d.android && d.android.avdConfig) || {}) };
}
function reconcileAvdConfig(profile) {
  const d = profile.device || profile;
  const cfg = path.join(AVD_HOME(), avdName(d.id) + '.avd', 'config.ini');
  if (!fs.existsSync(cfg)) return { changed: false, missing: true };
  const want = avdConfig(profile); const seen = new Set(); let changed = false;
  const lines = fs.readFileSync(cfg, 'utf8').split('\n').filter((line) => {
    const m = /^\s*([^=#\s]+)\s*=\s*(.*?)\s*$/.exec(line); if (!m || !(m[1] in want)) return line.trim() !== '';
    if (seen.has(m[1]) || String(want[m[1]]) !== m[2]) { changed = true; return false; }
    seen.add(m[1]); return true;
  });
  for (const k of Object.keys(want)) if (!seen.has(k)) { lines.push(k + '=' + want[k]); changed = true; }
  if (changed) fs.writeFileSync(cfg, lines.join('\n') + '\n');
  return { changed };
}

function toolEnv(extra = {}) {
  const dirs = [path.dirname(process.execPath), '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin'];
  const have = String(process.env.PATH || '').split(':').filter(Boolean);
  const utf8 = /utf-?8/i.test(String(process.env.LC_ALL || process.env.LC_CTYPE || process.env.LANG || '')) ? {} : { LANG: 'en_US.UTF-8', LC_CTYPE: 'en_US.UTF-8' };
  return { ...process.env, ...utf8, PATH: [...new Set([...dirs, ...have])].join(':'), ...extra };
}

module.exports = { SERVE_SIM_VERSION, serveSimInstalled, toolEnv, versionAtLeast, MIN_MACOS_FOR_XCODE, avdConfig, reconcileAvdConfig, ROOT, SDK, AVD_HOME, ANDROID_REPO, COMPONENTS, javaHome, androidEnv, androidProfiles, avdName, imageDir, laneDoctor, doctor, startSetup, readJob, writeJob, run, which, exists, freeBytes };
