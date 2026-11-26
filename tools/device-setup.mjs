#!/usr/bin/env node
// Dragon Browser 1.9 (BA-1.9 M2) — install what a phone lane needs. Run by device.setup in the
// background (or by hand: node tools/device-setup.mjs --lane android [--accept-license]).
// Every step is skipped when its component is already ready, so a re-run resumes where the
// last one stopped; a half-downloaded file is resumed with an HTTP Range request.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const setup = require(path.join(APP, 'device-setup.cjs'));
const args = process.argv.slice(2);
const lane = args[args.indexOf('--lane') + 1];
const acceptLicense = args.includes('--accept-license');

const job = setup.readJob() || { lane };
const step = (name, extra = {}) => { console.log(new Date().toISOString(), name, JSON.stringify(extra)); setup.writeJob({ ...job, lane, state: 'running', pid: process.pid, step: name, ...extra }); };
const finish = (state, extra = {}) => { setup.writeJob({ ...job, lane, state, pid: null, step: null, finishedAt: new Date().toISOString(), doctor: setup.laneDoctor(lane), ...extra }); };

function sh(cmd, argv, { env = {}, input = null, timeoutMs = 3600e3 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, argv, { env: setup.toolEnv(env), stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    child.stdout.on('data', (c) => { out = (out + c).slice(-20000); });
    child.stderr.on('data', (c) => { err = (err + c).slice(-20000); });
    if (input === 'yes') { const t = setInterval(() => { try { child.stdin.write('y\n'); } catch { clearInterval(t); } }, 200); child.on('exit', () => clearInterval(t)); }
    else if (input != null) { child.stdin.end(input); } else child.stdin.end();
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, timeoutMs);
    child.on('error', (e) => { clearTimeout(timer); reject(e); });
    child.on('exit', (code) => { clearTimeout(timer); code === 0 ? resolve({ out, err }) : reject(Object.assign(new Error(cmd + ' ' + argv.join(' ') + ' exited ' + code + ': ' + (err || out).slice(-800)), { out, err })); });
  });
}

async function download(url, dest) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const part = dest + '.part';
  const have = fs.existsSync(part) ? fs.statSync(part).size : 0;
  const res = await fetch(url, { headers: have ? { Range: 'bytes=' + have + '-' } : {} });
  if (!(res.ok || res.status === 206)) throw new Error('download ' + url + ' failed: HTTP ' + res.status);
  const append = res.status === 206;
  const total = Number(res.headers.get('content-length') || 0) + (append ? have : 0);
  const out = fs.createWriteStream(part, { flags: append ? 'a' : 'w' });
  let done = append ? have : 0, last = 0;
  for await (const chunk of res.body) {
    out.write(chunk); done += chunk.length;
    if (Date.now() - last > 2000) { last = Date.now(); step('download', { url, bytesDone: done, bytesTotal: total || null }); }
  }
  await new Promise((r) => out.end(r));
  fs.renameSync(part, dest);
  return dest;
}

async function latestCmdlineToolsUrl() {
  const xml = await (await fetch(setup.ANDROID_REPO + 'repository2-3.xml')).text();
  const host = process.platform === 'darwin' ? 'mac' : process.platform === 'win32' ? 'win' : 'linux';
  const nums = [...xml.matchAll(new RegExp('commandlinetools-' + host + '-(\\d+)_latest\\.zip', 'g'))].map((m) => Number(m[1]));
  if (!nums.length) throw new Error('no command-line tools for ' + host + ' in the Android repository manifest');
  return setup.ANDROID_REPO + 'commandlinetools-' + host + '-' + Math.max(...nums) + '_latest.zip';
}

const ready = (id) => setup.laneDoctor(lane).components.find((c) => c.id === id)?.state === 'ready';

async function android() {
  const sdk = setup.SDK();
  fs.mkdirSync(sdk, { recursive: true }); fs.mkdirSync(setup.AVD_HOME(), { recursive: true });
  if (!ready('java')) {
    step('java');
    if (setup.which('brew')) await sh(setup.which('brew'), ['install', 'openjdk@17'], { timeoutMs: 1800e3 });
    else {
      const arch = process.arch === 'arm64' ? 'aarch64' : 'x64', osName = process.platform === 'darwin' ? 'mac' : 'linux';
      const tgz = await download(`https://api.adoptium.net/v3/binary/latest/17/ga/${osName}/${arch}/jdk/hotspot/normal/eclipse`, path.join(setup.ROOT(), 'downloads', 'jdk17.tar.gz'));
      const dest = path.join(setup.ROOT(), 'jdk'); fs.mkdirSync(dest, { recursive: true });
      await sh('tar', ['-xzf', tgz, '-C', dest, '--strip-components', '1']);
    }
    if (!setup.javaHome()) throw new Error('Java 17+ still not found after installing it');
  }
  if (!ready('cmdline-tools')) {
    step('cmdline-tools');
    const zip = await download(await latestCmdlineToolsUrl(), path.join(setup.ROOT(), 'downloads', 'cmdline-tools.zip'));
    const tmp = path.join(sdk, 'cmdline-tools', '.unzip'); fs.rmSync(tmp, { recursive: true, force: true }); fs.mkdirSync(tmp, { recursive: true });
    await sh('unzip', ['-q', '-o', zip, '-d', tmp]);
    const latest = path.join(sdk, 'cmdline-tools', 'latest'); fs.rmSync(latest, { recursive: true, force: true });
    fs.renameSync(path.join(tmp, 'cmdline-tools'), latest); fs.rmSync(tmp, { recursive: true, force: true });
  }
  const env = setup.androidEnv();
  const sdkmanager = path.join(sdk, 'cmdline-tools', 'latest', 'bin', 'sdkmanager');
  const avdmanager = path.join(sdk, 'cmdline-tools', 'latest', 'bin', 'avdmanager');
  if (!ready('license')) {
    if (!acceptLicense) { finish('needs_user', { error: 'the Android SDK license needs the user\'s yes: run device.setup with consent:{license:true}' }); return false; }
    step('license');
    await sh(sdkmanager, ['--sdk_root=' + sdk, '--licenses'], { env, input: 'yes', timeoutMs: 300e3 });
  }
  const packages = [];
  if (!ready('platform-tools')) packages.push('platform-tools');
  if (!ready('emulator')) packages.push('emulator');
  for (const d of setup.androidProfiles()) if (!fs.existsSync(path.join(setup.imageDir(d.android.systemImage), 'system.img'))) packages.push(d.android.systemImage);
  const uniq = [...new Set(packages)];
  if (uniq.length) {
    step('sdk-packages', { packages: uniq });
    await sh(sdkmanager, ['--sdk_root=' + sdk, ...uniq], { env, input: 'yes', timeoutMs: 7200e3 });
  }
  for (const d of setup.androidProfiles()) {
    const dir = path.join(setup.AVD_HOME(), setup.avdName(d.id) + '.avd');
    if (fs.existsSync(path.join(dir, 'config.ini'))) continue;
    step('avd', { device: d.id });
    await sh(avdmanager, ['create', 'avd', '--force', '-n', setup.avdName(d.id), '-k', d.android.systemImage, '-p', dir], { env, input: 'no\n', timeoutMs: 300e3 });
    // The screen and hardware come from the profile (data), not from an avdmanager hardware id.
    setup.reconcileAvdConfig(d);
  }
  return true;
}

async function ios() {
  if (!ready('apple-silicon')) { finish('unsupported'); return false; }
  if (!ready('xcode')) { finish('needs_user', { error: 'install Xcode from the Mac App Store first' }); return false; }
  if (!ready('xcode-first-launch')) { finish('needs_user', { error: 'Xcode first-launch setup needs the Mac password (xcodebuild -runFirstLaunch)' }); return false; }
  if (!ready('ios-runtime')) { step('ios-runtime'); await sh('xcodebuild', ['-downloadPlatform', 'iOS'], { timeoutMs: 7200e3 }); }
  if (!ready('serve-sim')) {
    step('serve-sim'); fs.mkdirSync(setup.ROOT(), { recursive: true });
    if (!fs.existsSync(path.join(setup.ROOT(), 'package.json'))) fs.writeFileSync(path.join(setup.ROOT(), 'package.json'), JSON.stringify({ name: 'dragon-mobile-tools', private: true }, null, 2));
    await sh(setup.which('npm') || 'npm', ['install', '--prefix', setup.ROOT(), '--no-audit', '--no-fund', 'serve-sim@' + setup.SERVE_SIM_VERSION], { timeoutMs: 900e3 });
  }
  // 1.10: AXe for native iOS apps, through Homebrew when it is there (a failure leaves the browser lane ready).
  if (!ready('axe') && setup.which('brew')) { step('axe'); try { await sh(setup.which('brew'), ['install', 'cameroncooke/axe/axe'], { timeoutMs: 900e3 }); } catch (e) { console.error('axe: ' + e.message); } }
  return true;
}

try {
  step('start', { acceptLicense });
  const done = lane === 'android' ? await android() : lane === 'ios' ? await ios() : (() => { throw new Error('lane is android or ios'); })();
  if (done) finish(setup.laneDoctor(lane).state === 'ready' ? 'done' : 'incomplete');
} catch (error) {
  console.error(error);
  finish('failed', { error: String(error && error.message || error).slice(0, 2000) });
  process.exitCode = 1;
}
