#!/usr/bin/env node
// Dragon Browser — macOS always-on service controller (Node built-ins only).
// ─────────────────────────────────────────────────────────────────────────────
// Wires the pure service core (macos-service-core.mjs) to launchd. Commands:
//   install [--build <sha>] [--source <dir>] [--destructive-policy manual|advisory] [--dry-run]
//   install --from-release <file|https url> [--signature <file|url>]   (D1: a signed runtime package; verified
//           against release/rc-public.pem before anything on this machine changes)
//   rollback [--dry-run]
//   status
//   disable
//
// Transaction (D4): stage+read-back → ensure stable token → record previous →
// atomically promote current → rewrite plist → bootout legacy/current holders →
// bootstrap+kickstart → bounded health poll (new PID + version/build parity).
// On failure it restores the prior pointer and relaunches, or leaves the job
// disabled when there is no prior release. Never prints a token value.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as core from './macos-service-core.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SOURCE = path.resolve(HERE, '..');
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '--dry-run') args.dryRun = true;
    else if (token === '--build') args.build = argv[++i];
    else if (token === '--source') args.source = argv[++i];
    else if (token === '--from-release') args.fromRelease = argv[++i];
    else if (token === '--signature') args.signature = argv[++i];
    else if (token === '--destructive-policy') {
      args.destructivePolicy = argv[++i];
      if (!['manual', 'advisory'].includes(args.destructivePolicy)) throw new Error('INVALID_DESTRUCTIVE_POLICY: use manual or advisory');
    }
    else args._.push(token);
  }
  return args;
}

function launchctl(cmd, { allowFail = false } = {}) {
  try { return execFileSync('launchctl', cmd, { encoding: 'utf8' }); }
  catch (error) { if (allowFail) return null; throw error; }
}

function domain(plan) { return `gui/${plan.uid}`; }
function serviceTarget(plan) { return `${domain(plan)}/${plan.label}`; }

function launchState(plan) { return launchctl(['print', serviceTarget(plan)], { allowFail: true }); }
function labelState(plan, label) { return launchctl(['print', `${domain(plan)}/${label}`], { allowFail: true }); }
function pidOf(text) { const match = text && text.match(/^\s*pid = (\d+)$/m); return match ? Number(match[1]) : null; }

// PID of the process listening on the loopback port, or null if undeterminable.
function portHolderPid(port) {
  try {
    const out = execFileSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-t'], { encoding: 'utf8' });
    const first = out.split(/\s+/).map((s) => s.trim()).find(Boolean);
    const pid = first ? Number(first) : NaN;
    return Number.isInteger(pid) ? pid : null;
  } catch { return null; }
}

async function fetchStatus(port) {
  const response = await fetch(`http://127.0.0.1:${port}/status`);
  if (!response.ok) throw new Error('status ' + response.status);
  return response.json();
}

function portHolder(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port }, () => { socket.destroy(); resolve(true); });
    socket.on('error', () => resolve(false));
    socket.setTimeout(500, () => { socket.destroy(); resolve(false); });
  });
}

// Atomic write (D4.5): same-directory temp write + read-back, rename into place,
// then a final read-back of the destination bytes. No reader ever sees a partial plist.
export function writeFileAtomic(file, content, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  try {
    fs.writeFileSync(tmp, content, mode ? { mode } : undefined);
    if (mode) { try { fs.chmodSync(tmp, mode); } catch {} }
    if (fs.readFileSync(tmp, 'utf8') !== content) throw new Error('READBACK_MISMATCH (temp): ' + file);
    fs.renameSync(tmp, file);
  } finally {
    try { fs.rmSync(tmp, { force: true }); } catch {}
  }
  if (mode) { try { fs.chmodSync(file, mode); } catch {} }
  if (fs.readFileSync(file, 'utf8') !== content) throw new Error('READBACK_MISMATCH: ' + file);
}

// Synchronous pause for the launchctl retry below (the controller's launchctl calls are synchronous).
export function sleepSync(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }

// Re-enable the persistent-disable state (D3) before loading, so a service that was
// `disable`d stays runnable, then bootstrap and kickstart. Ordering is the invariant.
// `launchctl bootout` returns before launchd has finished removing the job, and a bootstrap
// right after it can fail with "Bootstrap failed: 5: Input/output error" (the 1.6.7 install,
// 2026-10-28, which left the service unloaded). The bootstrap is retried for a bounded few
// seconds; the last failure is thrown and nothing is kickstarted.
export function bootstrapService(ctl, plan, { attempts = 20, delayMs = 250, sleep = sleepSync } = {}) {
  ctl(['enable', serviceTarget(plan)], { allowFail: true });
  for (let attempt = 1; ; attempt++) {
    try { ctl(['bootstrap', domain(plan), plan.paths.plist]); break; }
    catch (error) {
      if (attempt >= attempts) throw error;
      sleep(delayMs);
    }
  }
  ctl(['kickstart', '-k', serviceTarget(plan)], { allowFail: true });
}

// Persistent disable (D3): bootout the running job AND set launchd's persistent
// disabled state so RunAtLoad does not re-launch it next login.
export function disableService(ctl, plan) {
  ctl(['bootout', serviceTarget(plan)], { allowFail: true });
  ctl(['disable', serviceTarget(plan)]);
}

// Managed rollback must fail closed: the previous release must carry recorded
// identity metadata. Never fall back to the running (newer) job's build.
export function resolveRollbackIdentity(plan) {
  const target = readlinkSafe(plan.paths.previousLink);
  const version = core.versionFromTarget(target);
  const identity = version ? core.readReleaseIdentity(plan, version) : null;
  if (!identity) throw new Error('ROLLBACK_IDENTITY_MISSING: no recorded identity for ' + version + '; refusing managed rollback');
  return { target, version, identity };
}

function resolveBuild(plan, requested) {
  let build = requested || process.env.DRAGON_BRIDGE_BUILD || shortGitSha(plan.sourceDir) || 'local-' + plan.version;
  if (String(build).length < 7) build = ('build-' + build).slice(0, 40);
  return build;
}

// Keep the operator choice across upgrades; absent configuration keeps manual.
export function resolveDestructivePolicy({ requested, env, plist, readPlist = (file) =>
  execFileSync('plutil', ['-extract', 'EnvironmentVariables.DRAGON_DESTRUCTIVE_POLICY', 'raw', '-o', '-', file], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim() } = {}) {
  let value = requested ?? env;
  if (value == null && plist && fs.existsSync(plist)) {
    try { value = readPlist(plist); } catch {}
  }
  value = value ?? 'manual';
  if (!['manual', 'advisory'].includes(value)) throw new Error('INVALID_DESTRUCTIVE_POLICY: use manual or advisory');
  return value;
}

function printDryRun(plan, build) {
  console.log(JSON.stringify({
    dryRun: true, version: plan.version, build, destructivePolicy: plan.destructivePolicy,
    plist: plan.paths.plist, currentLink: plan.paths.currentLink,
    releaseDir: plan.paths.releaseDir, tokenFile: plan.paths.tokenFile,
    writes: [],
  }, null, 2));
}

async function assertReplaceablePort(plan) {
  if (!await portHolder(plan.port)) return;
  const decision = core.classifyPortHolder({
    portHeld: true,
    holderPid: portHolderPid(plan.port),
    canonicalPid: pidOf(launchState(plan)),
    legacyPid: pidOf(labelState(plan, plan.legacyLabel)),
  });
  if (!decision.permitted) throw new Error('PORT_IN_USE: an unrelated process holds :' + plan.port + '; free it before installing');
}

function prepareRelease(plan, build) {
  const staged = core.stageRelease(plan, { build });
  if (!fs.existsSync(path.join(staged.releaseDir, 'server.js'))) throw new Error('STAGE_FAILED: server.js missing after stage');
  core.ensureServiceToken(plan);
  if (!fs.existsSync(plan.paths.tokenFile)) throw new Error('TOKEN_MISSING after ensureServiceToken');
  core.promoteRelease(plan);
  if (core.LABEL !== plan.label) throw new Error('LABEL_MISMATCH');
  fs.mkdirSync(plan.paths.logsDir, { recursive: true });
  writeFileAtomic(plan.paths.plist, core.renderLaunchAgent(plan, { build }), 0o644);
}

function activateService(plan) {
  launchctl(['bootout', `${domain(plan)}/${plan.legacyLabel}`], { allowFail: true });
  launchctl(['remove', plan.legacyLabel], { allowFail: true });
  if (fs.existsSync(plan.paths.legacyPlist)) { try { fs.rmSync(plan.paths.legacyPlist); } catch {} }
  const beforePid = pidOf(launchState(plan));
  launchctl(['bootout', serviceTarget(plan)], { allowFail: true });
  bootstrapService(launchctl, plan);
  return beforePid;
}

async function recoverInstall(plan, hasPrevious) {
  if (!hasPrevious) {
    launchctl(['bootout', serviceTarget(plan)], { allowFail: true });
    throw new Error('HEALTH_FAILED: first install left disabled (no previous release to restore)');
  }
  let recovered = false;
  let failure = null;
  try { ({ ok: recovered } = await restorePrevious(plan)); }
  catch (error) { failure = error; }
  if (!recovered) launchctl(['bootout', serviceTarget(plan)], { allowFail: true });
  const outcome = failure ? 'FAILED: ' + (failure.message || failure) : (recovered ? 'verified' : 'UNVERIFIED');
  throw new Error('HEALTH_FAILED: rolled back to previous release (recovery ' + outcome + ')');
}

async function cmdInstall(plan, { build: requestedBuild, dryRun }) {
  const build = resolveBuild(plan, requestedBuild);
  if (dryRun) return printDryRun(plan, build);
  await assertReplaceablePort(plan);
  const hasPrevious = !!readlinkSafe(plan.paths.currentLink);
  prepareRelease(plan, build);
  // An activation that throws (launchctl refused the bootstrap) has already booted the old
  // job out: it takes the same recovery as an unhealthy start instead of leaving no service.
  let beforePid = null;
  let activated = false;
  try { beforePid = activateService(plan); activated = true; }
  catch (error) { console.error('[macos-service] activation failed: ' + (error && error.message || error)); }
  const healthy = activated && await verifyHealth(plan, { version: plan.version, build, beforePid, destructivePolicy: plan.destructivePolicy });
  if (!healthy) return recoverInstall(plan, hasPrevious);
  const state = launchState(plan);
  const status = await fetchStatus(plan.port);
  console.log(JSON.stringify({
    ok: true, version: plan.version, build, destructivePolicy: status.destructivePolicy,
    label: plan.label, plist: plan.paths.plist,
    pid: pidOf(state), bridgeVersion: status.bridgeVersion, bridgeBuild: status.bridgeBuild,
    loadedFromPlist: !!(state && state.includes(plan.paths.plist)),
  }));
}

// Poll bounded health until the responding PID is new and the running bridge
// reports the exact restored/installed version AND build — never the source plan
// version, so a cross-version rollback verifies against the release it landed on.
async function verifyHealth(plan, { version, build, beforePid, destructivePolicy }) {
  for (let i = 0; i < 120; i++) {
    await sleep(250);
    try {
      const pid = pidOf(launchState(plan));
      const status = await fetchStatus(plan.port);
      const pidNew = pid != null && pid !== beforePid;
      if (pidNew && status.bridgeVersion === version && status.bridgeBuild === build &&
          (destructivePolicy == null || status.destructivePolicy === destructivePolicy)) return true;
    } catch {}
  }
  return false;
}

// Point current back at a release, rewrite+read-back the plist for that release's
// persisted build, reload the job so the env takes effect, and verify recovery.
async function restorePrevious(plan) {
  // Fail closed BEFORE mutating anything if the rollback target has no recorded identity.
  const { identity } = resolveRollbackIdentity(plan);
  const beforePid = pidOf(launchState(plan));
  const result = core.rollbackRelease(plan);
  const plist = core.renderLaunchAgent(plan, { build: identity.build });
  writeFileAtomic(plan.paths.plist, plist, 0o644);
  launchctl(['bootout', serviceTarget(plan)], { allowFail: true });
  bootstrapService(launchctl, plan);
  return { ok: await verifyHealth(plan, { version: identity.version, build: identity.build, beforePid }), current: result.current };
}

async function cmdRollback(plan, { dryRun }) {
  const previousTarget = readlinkSafe(plan.paths.previousLink);
  if (!previousTarget) throw new Error('NO_PREVIOUS_RELEASE: nothing to roll back to');
  if (dryRun) { console.log(JSON.stringify({ dryRun: true, rollbackTo: previousTarget }, null, 2)); return; }
  const { ok, current } = await restorePrevious(plan);
  if (!ok) {
    // Do not leave KeepAlive respawning an unhealthy release; stop it and exit non-zero.
    launchctl(['bootout', serviceTarget(plan)], { allowFail: true });
    throw new Error('ROLLBACK_UNHEALTHY: rolled back to ' + current + ' but health verification failed; job booted out to stop respawn');
  }
  console.log(JSON.stringify({ ok: true, rolledBackTo: current, healthy: true }));
}

async function cmdStatus(plan) {
  const state = launchState(plan);
  let status = null;
  try { status = await fetchStatus(plan.port); } catch {}
  console.log(JSON.stringify({
    label: plan.label,
    loaded: !!state,
    loadedFromPlist: !!(state && state.includes(plan.paths.plist)),
    pid: pidOf(state),
    current: readlinkSafe(plan.paths.currentLink),
    previous: readlinkSafe(plan.paths.previousLink),
    tokenFilePresent: fs.existsSync(plan.paths.tokenFile),
    status,
  }, null, 2));
}

function cmdDisable(plan) {
  // Persistent disable: bootout + launchd disabled state so RunAtLoad cannot relaunch
  // next login. Retain tokens and releases; only prevent respawn.
  disableService(launchctl, plan);
  console.log(JSON.stringify({
    ok: true, disabled: true,
    tokenRetained: fs.existsSync(plan.paths.tokenFile),
    releasesRetained: fs.existsSync(plan.paths.releasesDir),
  }));
}

function readlinkSafe(link) { try { return fs.readlinkSync(link); } catch { return null; } }

function shortGitSha(dir) {
  try { return execFileSync('git', ['-C', dir, 'rev-parse', '--short=12', 'HEAD'], { encoding: 'utf8' }).trim() || null; }
  catch { return null; }
}

// D1: verify the signed runtime package, then extract it into a fresh folder that becomes the install source. Nothing
// is staged, promoted or relaunched until the signature, every file digest and the package kind have checked out.
export async function sourceFromRelease({ fromRelease, signature, publicKeyPath } = {}) {
  const release = await import(pathToFileURL(path.join(HERE, 'runtime-release.mjs')).href);
  const { artifactPath, signaturePath } = await release.fetchRelease(fromRelease, signature);
  const verified = release.verifyRuntimePackage({ artifactPath, signaturePath, publicKeyPath: publicKeyPath || release.TRUST_ANCHOR });
  const require = (await import('node:module')).createRequire(import.meta.url);
  const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dragon-runtime-' + verified.version + '-'));
  require('../release-artifact.cjs').extractArtifact({ artifactPath, outputDir });
  return { sourceDir: outputDir, version: verified.version, build: verified.build, packageHash: verified.packageHash };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0] || 'status';
  let sourceDir = args.source ? path.resolve(args.source) : DEFAULT_SOURCE;
  if (args.fromRelease) {
    if (!['install', 'upgrade'].includes(command)) throw new Error('--from-release is for install');
    const release = await sourceFromRelease({ fromRelease: args.fromRelease, signature: args.signature });
    sourceDir = release.sourceDir;
    if (!args.build) args.build = release.build || undefined;
    console.error('[macos-service] verified runtime package ' + release.version + ' (' + release.packageHash + ')');
  }
  const plan = core.createInstallPlan({ sourceDir, nodePath: process.execPath });
  plan.destructivePolicy = resolveDestructivePolicy({ requested: args.destructivePolicy,
    env: process.env.DRAGON_DESTRUCTIVE_POLICY, plist: plan.paths.plist });
  switch (command) {
    case 'install':
    case 'upgrade': return cmdInstall(plan, { build: args.build, dryRun: args.dryRun });
    case 'rollback': return cmdRollback(plan, { dryRun: args.dryRun });
    case 'status': return cmdStatus(plan);
    case 'disable': return cmdDisable(plan);
    default: throw new Error('unknown command: ' + command + ' (install|rollback|status|disable)');
  }
}

// Only run the CLI when invoked directly; importing this module (tests) has no side effects.
// Compare real paths: macOS reaches /tmp and /var through symlinks, and Node names the main module by its real
// path, so an unresolved argv[1] there would skip main() and exit 0 having done nothing.
function invokedDirectly() {
  try { return !!process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href; } catch { return false; }
}
if (invokedDirectly()) {
  main().catch((error) => { console.error('[macos-service] ' + (error && error.message || error)); process.exit(1); });
}
