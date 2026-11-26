#!/usr/bin/env node
// D1 (Team QA public v1) — the Dragon runtime as a signed package, published with each Chrome Web Store release, so a
// machine without the DragonOS repository can install the bridge.
//
//   build  --out <dir> [--build <sha>] [--key <pem>]    (owner) pack the runtime files into a deterministic
//          dragon-browser-rc/v1 bundle (kind "runtime"), sign its exact bytes with Ed25519, and write
//          dragon-runtime-<version>.dbrc + .dbrc.sig.json + .dbrc.sha256
//   verify --artifact <file> [--signature <file>] [--public-key <pem>]
//          check the signature against release/rc-public.pem (the committed trust anchor) and every file digest
//
// Installing goes through macos-service.mjs install --from-release <file|https url>, which verifies before it touches
// anything. Only built files are published, never the repository: tests, harness, docs, eval lanes and notes stay out.
// The build refuses a package that names a home folder, a cloud-sync folder, or anyone in ~/.agentpro/hygiene-ids.txt.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const artifact = require('../release-artifact.cjs');
const HERE = path.dirname(fileURLToPath(import.meta.url));
const APP = path.resolve(HERE, '..');
export const TRUST_ANCHOR = path.join(APP, 'release', 'rc-public.pem');
export const DEFAULT_KEY = process.env.DRAGON_RC_PRIVATE_KEY || path.join(os.homedir(), '.dragon/keys/dragon-browser-rc-ed25519.pem');

// What the bridge needs at run time. Directories are taken whole; everything else under the app stays out.
const RUNTIME_DIRS = ['bin', 'extension', 'devices', 'lanes', 'ui'];
const RUNTIME_TOOLS = ['tools/macos-service.mjs', 'tools/macos-service-core.mjs', 'tools/runtime-release.mjs', 'tools/device-setup.mjs'];
const SKIP_NAMES = new Set(['.DS_Store', 'node_modules']);

export function runtimeFiles(app = APP) {
  const out = [];
  for (const name of fs.readdirSync(app).sort()) {
    const full = path.join(app, name);
    const stat = fs.statSync(full);
    if (stat.isFile() && /\.(cjs|js|mjs|json|html)$/.test(name) && name !== 'package-lock.json') out.push(name);
  }
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(app, rel), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      if (SKIP_NAMES.has(entry.name)) continue;
      const child = rel + '/' + entry.name;
      if (entry.isDirectory()) walk(child); else if (entry.isFile()) out.push(child);
    }
  };
  for (const dir of RUNTIME_DIRS) walk(dir);
  for (const file of RUNTIME_TOOLS) if (fs.existsSync(path.join(app, file))) out.push(file);
  out.push('release/rc-public.pem');
  return [...new Set(out)].sort();
}

function ownerIds() {
  const ids = new Set();
  try { ids.add(os.userInfo().username); } catch {}
  ids.add(path.basename(os.homedir()));
  try { ids.add(execFileSync('git', ['config', '--get', 'user.email'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()); } catch {}
  const list = process.env.DRAGON_HYGIENE_IDS || process.env.TEAMQA_HYGIENE_IDS || path.join(os.homedir(), '.agentpro', 'hygiene-ids.txt');
  if (fs.existsSync(list)) for (const line of fs.readFileSync(list, 'utf8').split('\n')) ids.add(line.replace(/#.*/, '').trim());
  return [...ids].filter((id) => id && id.length >= 4 && !['root', 'runner', 'user', 'node'].includes(id));
}

// Findings name the rule and the file, never the matched text.
export function hygiene(dir, files, ids = ownerIds()) {
  const rules = [
    ['PERSONAL_PATH', /\/Users\/(?!(?:fixture|example|user|someone|me|test|runner|shared)\b)[A-Za-z][\w.-]{2,}\//],
    ['PERSONAL_PATH', /\/home\/(?!(?:fixture|example|user|runner|node)\b)[a-z][\w.-]{2,}\//],
    ['PERSONAL_PATH', new RegExp('\\b' + 'Drop' + 'box' + '\\b')], // assembled so this file does not match itself
    ['PRIVATE_KEY', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ];
  const personal = ids.length ? new RegExp(`(?:^|[^A-Za-z0-9])(?:${ids.map((id) => id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(?:$|[^A-Za-z0-9])`, 'i') : null;
  const findings = [];
  for (const file of files) {
    const bytes = fs.readFileSync(path.join(dir, file));
    if (bytes.includes(0)) continue;
    const text = bytes.toString('utf8');
    for (const [rule, re] of rules) if (re.test(text)) findings.push({ rule, file });
    if (personal && personal.test(text)) findings.push({ rule: 'PERSONAL_ID', file });
  }
  return findings;
}

export function buildRuntimePackage({ out, build, keyPath = DEFAULT_KEY, app = APP, ids } = {}) {
  const version = JSON.parse(fs.readFileSync(path.join(app, 'package.json'), 'utf8')).version;
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw Object.assign(new Error('RUNTIME_VERSION_INVALID: ' + version), { code: 'RUNTIME_VERSION_INVALID' });
  const manifestVersion = JSON.parse(fs.readFileSync(path.join(app, 'extension/manifest.json'), 'utf8')).version;
  if (manifestVersion !== version) throw Object.assign(new Error(`RUNTIME_VERSION_SPLIT: package ${version}, extension ${manifestVersion}`), { code: 'RUNTIME_VERSION_SPLIT' });
  const files = runtimeFiles(app);
  for (const required of ['server.js', 'package.json', 'tools/macos-service.mjs', 'extension/manifest.json']) {
    if (!files.includes(required)) throw Object.assign(new Error('RUNTIME_FILE_MISSING: ' + required), { code: 'RUNTIME_FILE_MISSING' });
  }
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'dragon-runtime-stage-'));
  for (const file of files) { fs.mkdirSync(path.dirname(path.join(stage, file)), { recursive: true }); fs.copyFileSync(path.join(app, file), path.join(stage, file)); }
  const findings = hygiene(stage, files, ids);
  if (findings.length) throw Object.assign(new Error('RUNTIME_HYGIENE ' + findings.map((f) => `${f.rule} ${f.file}`).join(', ')), { code: 'RUNTIME_HYGIENE', findings });
  fs.mkdirSync(out, { recursive: true });
  const artifactPath = path.join(out, `dragon-runtime-${version}.dbrc`);
  const packed = artifact.packArtifact({ extensionDir: stage, artifactPath, version, kind: 'runtime', build: build || null });
  const signed = artifact.signArtifact({ artifactPath, privateKeyPath: keyPath, signaturePath: artifactPath + '.sig.json' });
  fs.writeFileSync(artifactPath + '.sha256', packed.packageHash.replace('sha256:', '') + '  ' + path.basename(artifactPath) + '\n');
  return { artifactPath, signaturePath: artifactPath + '.sig.json', version, build: build || null, files: packed.fileCount, packageHash: packed.packageHash, publicKeyFingerprint: signed.publicKeyFingerprint };
}

// Verify, then read the body: a runtime package (kind "runtime") with a semver version. Throws a coded error.
export function verifyRuntimePackage({ artifactPath, signaturePath = artifactPath + '.sig.json', publicKeyPath = TRUST_ANCHOR } = {}) {
  const verified = artifact.verifyArtifact({ artifactPath, signaturePath, publicKeyPath });
  if (verified.kind !== 'runtime') throw Object.assign(new Error('RUNTIME_KIND: this signed bundle is not a runtime package'), { code: 'RUNTIME_KIND' });
  if (!/^\d+\.\d+\.\d+$/.test(String(verified.version))) throw Object.assign(new Error('RUNTIME_VERSION_INVALID'), { code: 'RUNTIME_VERSION_INVALID' });
  return verified;
}

// Fetch an https package and its signature into a fresh folder; a local path is used as it is.
export async function fetchRelease(source, signature) {
  if (!/^https:\/\//.test(source)) return { artifactPath: path.resolve(source), signaturePath: signature ? path.resolve(signature) : path.resolve(source) + '.sig.json' };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dragon-runtime-download-'));
  const get = async (url, file) => {
    const response = await fetch(url, { redirect: 'follow' });
    if (!response.ok) throw Object.assign(new Error(`RUNTIME_DOWNLOAD ${response.status} ${url}`), { code: 'RUNTIME_DOWNLOAD' });
    fs.writeFileSync(file, Buffer.from(await response.arrayBuffer()));
    return file;
  };
  const name = path.basename(new URL(source).pathname) || 'dragon-runtime.dbrc';
  const artifactPath = await get(source, path.join(dir, name));
  const signaturePath = await get(signature || source + '.sig.json', path.join(dir, name + '.sig.json'));
  return { artifactPath, signaturePath };
}

function parse(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) { const t = argv[i]; if (t.startsWith('--')) args[t.slice(2)] = argv[++i]; else args._.push(t); }
  return args;
}

async function main() {
  const args = parse(process.argv.slice(2));
  const command = args._[0];
  if (command === 'build') {
    if (!args.out) throw new Error('build needs --out <dir>');
    let build = args.build;
    if (!build) { try { build = execFileSync('git', ['-C', APP, 'rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }).trim(); } catch { build = null; } }
    const r = buildRuntimePackage({ out: path.resolve(args.out), build, keyPath: args.key || DEFAULT_KEY });
    console.log(JSON.stringify({ ok: true, ...r }));
    return;
  }
  if (command === 'verify') {
    const r = verifyRuntimePackage({ artifactPath: path.resolve(args.artifact), signaturePath: args.signature ? path.resolve(args.signature) : undefined, publicKeyPath: args['public-key'] ? path.resolve(args['public-key']) : TRUST_ANCHOR });
    console.log(JSON.stringify({ ok: true, version: r.version, build: r.build, files: r.fileCount, packageHash: r.packageHash, publicKeyFingerprint: r.publicKeyFingerprint }));
    return;
  }
  throw new Error('usage: runtime-release.mjs build --out <dir> [--build <sha>] [--key <pem>] | verify --artifact <file> [--signature <file>] [--public-key <pem>]');
}

// Compare real paths: macOS reaches /tmp and /var through symlinks, and Node names the main module by its real
// path, so an unresolved argv[1] there would skip main() and exit 0 having done nothing.
function invokedDirectly() {
  try { return !!process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href; } catch { return false; }
}
if (invokedDirectly()) {
  main().catch((error) => { console.error('[runtime-release] ' + (error && error.message || error)); process.exit(1); });
}
