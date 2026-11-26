// Dragon Browser — pure macOS always-on service core (Node built-ins only).
// ─────────────────────────────────────────────────────────────────────────────
// No side effects at import; every export is a plain function over an explicit
// install plan, so the acceptance suite can drive it against isolated filesystem
// roots. The CLI controller (macos-service.mjs) wires these to launchctl.
//
// Layout under <homeDir>/.dragon-browser:
//   runtime/releases/<version>/   immutable copied release bytes
//   runtime/current  -> releases/<version>   (relative symlink, atomic pointer)
//   runtime/previous -> releases/<version>   (relative symlink, atomic pointer)
//   auth/service-token            stable 64-hex token, mode 600, never printed
//   logs/bridge.std{out,err}.log  launchd log destinations
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const LABEL = 'com.agentpro.dragon-browser';
export const LEGACY_LABEL = 'com.agentpro.dragon-browser.codex';
export const PORT = 9233;

function readVersion(sourceDir) {
  const pkg = JSON.parse(fs.readFileSync(path.join(sourceDir, 'package.json'), 'utf8'));
  const version = String(pkg.version || '').trim();
  if (!/^[0-9]+\.[0-9]+\.[0-9]+/.test(version)) throw new Error('INVALID_SOURCE_VERSION: ' + version);
  return version;
}

function listFiles(dir, base = dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full, base));
    else if (entry.isFile()) out.push(path.relative(base, full));
  }
  return out.sort();
}

function hashFile(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

// Independent read-back manifest: relpath -> sha256 of the bytes now on disk.
function manifestOf(dir) {
  const manifest = {};
  for (const rel of listFiles(dir)) manifest[rel] = hashFile(path.join(dir, rel));
  return manifest;
}

// Atomically (re)point a symlink at target via temp-symlink + same-dir rename.
function atomicSymlink(target, linkPath) {
  const tmp = linkPath + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  try { fs.unlinkSync(tmp); } catch {}
  fs.symlinkSync(target, tmp);
  fs.renameSync(tmp, linkPath);
}

export function createInstallPlan({ homeDir, sourceDir, nodePath, uid, destructivePolicy = 'manual' } = {}) {
  if (!['manual', 'advisory'].includes(destructivePolicy)) throw new Error('INVALID_DESTRUCTIVE_POLICY: use manual or advisory');
  homeDir = homeDir || os.homedir();
  if (!sourceDir) throw new Error('sourceDir is required');
  const root = path.join(homeDir, '.dragon-browser');
  const runtimeDir = path.join(root, 'runtime');
  const releasesDir = path.join(runtimeDir, 'releases');
  const metaDir = path.join(runtimeDir, 'meta');
  const authDir = path.join(root, 'auth');
  const logsDir = path.join(root, 'logs');
  const launchAgentsDir = path.join(homeDir, 'Library', 'LaunchAgents');
  const version = readVersion(sourceDir);
  return {
    version,
    destructivePolicy,
    sourceDir,
    nodePath: nodePath || process.execPath,
    uid: uid == null ? (typeof process.getuid === 'function' ? process.getuid() : 501) : uid,
    label: LABEL,
    legacyLabel: LEGACY_LABEL,
    port: PORT,
    paths: {
      homeDir, root, runtimeDir, releasesDir, metaDir,
      currentLink: path.join(runtimeDir, 'current'),
      previousLink: path.join(runtimeDir, 'previous'),
      releaseDir: path.join(releasesDir, version),
      authDir,
      tokenFile: path.join(authDir, 'service-token'),
      legacyTokenFile: path.join(authDir, 'token'),
      logsDir,
      stdoutLog: path.join(logsDir, 'bridge.stdout.log'),
      stderrLog: path.join(logsDir, 'bridge.stderr.log'),
      launchAgentsDir,
      plist: path.join(launchAgentsDir, LABEL + '.plist'),
      legacyPlist: path.join(launchAgentsDir, LEGACY_LABEL + '.plist'),
    },
  };
}

// Copy source -> temp staging, verify by independent read-back, then rename into
// the immutable release dir. Reusing an existing version is allowed only when the
// staged bytes match; different bytes under the same version fail closed.
export function stageRelease(plan, { build } = {}) {
  const { releaseDir, releasesDir } = plan.paths;
  fs.mkdirSync(releasesDir, { recursive: true });
  const staging = path.join(releasesDir, '.staging-' + plan.version + '-' + crypto.randomBytes(6).toString('hex'));
  fs.rmSync(staging, { recursive: true, force: true });
  fs.cpSync(plan.sourceDir, staging, { recursive: true });

  const sourceManifest = manifestOf(plan.sourceDir);
  const stagedManifest = manifestOf(staging);
  if (JSON.stringify(sourceManifest) !== JSON.stringify(stagedManifest)) {
    fs.rmSync(staging, { recursive: true, force: true });
    throw new Error('STAGE_READBACK_MISMATCH: staged bytes differ from source for ' + plan.version);
  }

  if (fs.existsSync(releaseDir)) {
    const existingManifest = manifestOf(releaseDir);
    fs.rmSync(staging, { recursive: true, force: true });
    if (JSON.stringify(existingManifest) !== JSON.stringify(stagedManifest)) {
      throw new Error('IMMUTABLE_RELEASE_MISMATCH: different bytes already exist for version ' + plan.version);
    }
    const identity = writeReleaseIdentity(plan, { version: plan.version, build });
    return { version: plan.version, releaseDir, reused: true, build: identity.build, manifest: existingManifest };
  }

  fs.renameSync(staging, releaseDir);
  const identity = writeReleaseIdentity(plan, { version: plan.version, build });
  return { version: plan.version, releaseDir, reused: false, build: identity.build, manifest: stagedManifest };
}

// Path to a release's non-secret identity sidecar (version + build). Kept outside
// the immutable release dir so it never perturbs the read-back manifest.
export function releaseIdentityPath(plan, version) {
  return path.join(plan.paths.metaDir, version + '.json');
}

// Persist the non-secret identity of a staged release and verify by read-back, so
// a later cross-version rollback can restore the exact build the plist must carry.
// The identity is immutable together with its release bytes: an existing sidecar
// with a different {version,build} fails closed rather than being overwritten.
export function writeReleaseIdentity(plan, { version, build } = {}) {
  const value = { version, build: build == null || build === '' ? null : String(build) };
  const existing = readReleaseIdentity(plan, version);
  if (existing) {
    if (existing.version !== value.version || existing.build !== value.build) {
      throw new Error('IMMUTABLE_RELEASE_IDENTITY_MISMATCH: identity already recorded for version ' + version);
    }
    return existing;
  }
  const body = JSON.stringify(value) + '\n';
  const file = releaseIdentityPath(plan, version);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body);
  if (fs.readFileSync(file, 'utf8') !== body) throw new Error('RELEASE_IDENTITY_READBACK_MISMATCH: ' + file);
  return value;
}

// Read a release's persisted identity, or null when none was recorded.
export function readReleaseIdentity(plan, version) {
  try {
    const parsed = JSON.parse(fs.readFileSync(releaseIdentityPath(plan, version), 'utf8'));
    return { version: String(parsed.version), build: parsed.build == null ? null : String(parsed.build) };
  } catch { return null; }
}

// Version segment of a `releases/<version>` pointer target.
export function versionFromTarget(target) {
  return target ? path.basename(String(target)) : null;
}

// Decide whether the current :port holder may be replaced. Only a process owned by
// our canonical or legacy launchd job is permitted; every other holder — including
// an undeterminable PID — fails closed so migration never evicts a stranger.
export function classifyPortHolder({ portHeld, holderPid, canonicalPid, legacyPid } = {}) {
  if (!portHeld) return { permitted: true, reason: 'PORT_FREE' };
  if (holderPid != null && holderPid === canonicalPid) return { permitted: true, reason: 'OWNED_CANONICAL' };
  if (holderPid != null && holderPid === legacyPid) return { permitted: true, reason: 'OWNED_LEGACY' };
  return { permitted: false, reason: 'UNRELATED_HOLDER' };
}

// Record the outgoing pointer as previous, then atomically promote current.
export function promoteRelease(plan) {
  const { releaseDir, currentLink, previousLink, runtimeDir } = plan.paths;
  if (!fs.existsSync(path.join(releaseDir, 'server.js'))) {
    throw new Error('RELEASE_NOT_STAGED: ' + releaseDir + ' has no staged server.js');
  }
  fs.mkdirSync(runtimeDir, { recursive: true });
  const targetRel = path.relative(runtimeDir, releaseDir);
  let previousTarget = null;
  try { previousTarget = fs.readlinkSync(currentLink); } catch {}
  atomicSymlink(targetRel, currentLink);
  if (previousTarget) atomicSymlink(previousTarget, previousLink);
  return { current: targetRel, previous: previousTarget };
}

// Pointer-only rollback: swap current<->previous. Deletes no release bytes.
export function rollbackRelease(plan) {
  const { currentLink, previousLink } = plan.paths;
  let previousTarget = null;
  try { previousTarget = fs.readlinkSync(previousLink); } catch {}
  if (!previousTarget) throw new Error('NO_PREVIOUS_RELEASE: nothing to roll back to');
  let currentTarget = null;
  try { currentTarget = fs.readlinkSync(currentLink); } catch {}
  atomicSymlink(previousTarget, currentLink);
  if (currentTarget) atomicSymlink(currentTarget, previousLink);
  return { current: previousTarget, previous: currentTarget };
}

// Ensure the stable service token exists. First install migrates a valid legacy
// per-process token; later installs never overwrite an existing stable token.
export function ensureServiceToken(plan) {
  const { tokenFile, legacyTokenFile, authDir } = plan.paths;
  fs.mkdirSync(authDir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(authDir, 0o700); } catch {}
  const existing = readHexToken(tokenFile);
  if (existing) { try { fs.chmodSync(tokenFile, 0o600); } catch {} return { tokenFile, reusedCurrentToken: false, generated: false }; }
  const legacy = readHexToken(legacyTokenFile);
  if (legacy) { writeToken(tokenFile, legacy); return { tokenFile, reusedCurrentToken: true, generated: false }; }
  writeToken(tokenFile, crypto.randomBytes(32).toString('hex'));
  return { tokenFile, reusedCurrentToken: false, generated: true };
}

function readHexToken(file) {
  let value;
  try { value = fs.readFileSync(file, 'utf8').trim(); }
  catch { return null; }
  return /^[0-9a-f]{64}$/.test(value) ? value : null;
}
function writeToken(file, token) {
  const tokenDir = path.dirname(file);
  fs.mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, token + '\n', { mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch {}
}

// Persistent LaunchAgent plist. Carries only the token-file PATH, never a value.
export function renderLaunchAgent(plan, { build } = {}) {
  const { currentLink, tokenFile, authDir, stdoutLog, stderrLog } = plan.paths;
  const serverEntry = path.join(currentLink, 'server.js');
  const env = [
    ['DRAGON_RPC_TOKEN_FILE', tokenFile],
    ['DRAGON_AUTH_DIR', authDir],
    ['DRAGON_BROWSER_PORT', String(plan.port)],
    ['DRAGON_BRIDGE_BUILD', String(build || '')],
    ['DRAGON_DESTRUCTIVE_POLICY', plan.destructivePolicy],
  ];
  const envXml = env.map(([k, v]) => `      <key>${xml(k)}</key>\n      <string>${xml(v)}</string>`).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${xml(plan.label)}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${xml(plan.nodePath)}</string>
    <string>${xml(serverEntry)}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
${envXml}
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>${xml(stdoutLog)}</string>
  <key>StandardErrorPath</key>
  <string>${xml(stderrLog)}</string>
</dict>
</plist>
`;
}

function xml(value) {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
