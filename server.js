#!/usr/bin/env node
// ─────────────────────────────────────────────────────────────────────────────
// Dragon Browser — standalone browser-control service for Dragon.
// ─────────────────────────────────────────────────────────────────────────────
// THE single home for browser control across Dragon. One Chrome extension
// ("Dragon Browser Helper") connects here; every Dragon app (Creative Studio,
// Cabinet, Agent Factory's publish.social-video[browser] node, …) drives the
// real browser by calling this service's HTTP API — no app runs its own bridge.
//
// One port (:9233) serves BOTH:
//   • WS bridge  — the extension (service worker) connects as a client.
//   • HTTP API   — POST /rpc {method,params,timeout?}  ·  GET /status  ·  GET /
//
// RPCs (handled by the extension's dispatchRpc): navigate, openTab, closeTab,
//   getPageText/Html, executeJs, captureTab, listTabs, getTabInfo, clickSelector,
//   waitForElement,  + v3:  trustedClick, humanMove, trustedType,
//   pressKey, detectObstacles, dismissObstacle.
//
// Zero-dependency. Fragmentation-safe WS framing (large captureTab payloads).
const http = require('node:http');
const capabilities = require('./capabilities.cjs');
const devices = require('./devices.cjs');
const deviceSetup = require('./device-setup.cjs');
const deviceLane = require('./device-lane.cjs');
// 1.9 FR-M1.2: session.create {device} — every tab the session opens becomes that phone.
const sessionDevices = new Map(); // sessionId -> resolved device params
const { containedPath } = capabilities;
const laneRouter = require('./lane-router.cjs');
const dangerCore = require('./danger-core.cjs');
const experience = require('./experience.cjs'); try { experience.loadIndex(); } catch (e) {}
const flowReuse = require('./flow-reuse.cjs'); // 1.9.1: findable flows + repeat hints
const repeatTracker = new flowReuse.RepeatTracker();
const focusPolicy = require('./focus-policy.cjs');
const usageHints = require('./usage-hints.cjs').createUsageHints(); // 1.11.1: nudge agents onto perceive and saved flows // 1.9.1: no window raised, no user tab switched
const { TabLock, isExclusive } = require('./tab-lock.cjs'); // 1.9.1: one action at a time per tab
const tabLock = new TabLock(); // Lane B router (restricted/silent)
const downloads = require('./downloads.cjs');
const taxonomy = require('./taxonomy.cjs');
const { createReceipt, validateReceipt, degradedReceipt, sanitiseCorrelation } = require('./receipt.cjs');
const { makeEvidence } = require('./evidence.cjs');
const qaIdentity = require('./qa-identity.cjs');
// R1a page helpers (defined once, called by name from do / frames.trial steps) and brief do answers.
const { createHelperRegistry, annotateHelperResults, annotateLoopResults, briefDoResult, expandLoops } = require('./helpers.cjs');
const helperRegistry = createHelperRegistry();
const { attachRpcEnvelope } = require('./telemetry.cjs');
const laneTelemetry = require('./lane-telemetry.cjs');
const { resolvePolicy, classifyModality, policyRef, policyAuditEvent } = require('./firewall.cjs');
const { createV2Runtime } = require('./v2-runtime.cjs');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const cp = require('node:child_process');

const PORT = Number(process.env.DRAGON_BROWSER_PORT) || 9233;
const FLOWS_DIR = process.env.DRAGON_FLOWS_DIR || path.join(os.homedir(), '.dragon-browser', 'flows');
const JOBS_DIR = process.env.DRAGON_JOBS_DIR || path.join(path.dirname(FLOWS_DIR), 'jobs');
const REC_DIR = process.env.DRAGON_REC_DIR || path.join(os.homedir(), '.dragon-browser', 'recordings');
const OUT_DIR = process.env.DRAGON_OUT_DIR || path.join(os.homedir(), '.dragon', 'out');
const AUTH_DIR = process.env.DRAGON_AUTH_DIR || path.join(os.homedir(), '.dragon-browser', 'auth');
const AUDIT_DIR = process.env.DRAGON_AUDIT_DIR || path.join(os.homedir(), '.dragon-browser', 'audit');
const FFMPEG = process.env.FFMPEG || (fs.existsSync('/opt/homebrew/bin/ffmpeg') ? '/opt/homebrew/bin/ffmpeg' : 'ffmpeg');
const FFMPEG_TIMEOUT_MS = Math.max(1000, Number(process.env.DRAGON_FFMPEG_TIMEOUT_MS) || 120000);

function readHexToken(file) {
  try {
    const value = fs.readFileSync(file, 'utf8').trim();
    return /^[0-9a-f]{64}$/.test(value) ? value : null;
  } catch { return null; }
}
function writeTokenFile(file, token) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, token + '\n', { mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch {}
}
// Auth precedence (never prints a token value, only the file path):
//   1. DRAGON_RPC_TOKEN            — explicit env, highest precedence (legacy).
//   2. DRAGON_RPC_TOKEN_FILE       — stable 64-hex service token; generated once
//                                    with mode 600 if the file is missing/invalid.
//   3. per-process random token    — legacy default under DRAGON_AUTH_DIR.
function provisionRpcToken() {
  fs.mkdirSync(AUTH_DIR, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(AUTH_DIR, 0o700); } catch {}
  const legacyFile = path.join(AUTH_DIR, 'token');
  if (process.env.DRAGON_RPC_TOKEN) {
    const token = String(process.env.DRAGON_RPC_TOKEN);
    writeTokenFile(legacyFile, token);
    console.log('[dragon-browser] auth token at ' + legacyFile);
    return { token, tokenFile: legacyFile };
  }
  const tokenFileEnv = process.env.DRAGON_RPC_TOKEN_FILE;
  if (tokenFileEnv) {
    let token = readHexToken(tokenFileEnv);
    if (!token) { token = crypto.randomBytes(32).toString('hex'); writeTokenFile(tokenFileEnv, token); }
    else { try { fs.chmodSync(tokenFileEnv, 0o600); } catch {} }
    console.log('[dragon-browser] auth token file at ' + tokenFileEnv);
    return { token, tokenFile: tokenFileEnv };
  }
  const token = crypto.randomBytes(32).toString('hex');
  writeTokenFile(legacyFile, token);
  console.log('[dragon-browser] auth token at ' + legacyFile);
  return { token, tokenFile: legacyFile };
}
const RPC_AUTH = provisionRpcToken();
const EXT_VERSION = require('./extension/manifest.json').version;
const BRIDGE_VERSION = require('./package.json').version;
const BRIDGE_BUILD = process.env.DRAGON_BRIDGE_BUILD || null;
const DRAGON_BUILD_GIT_SHA = null;

function pruneReceiptAudit() {
  try {
    fs.mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });
    const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
    for (const name of fs.readdirSync(AUDIT_DIR)) {
      if (!/^(device-)?receipts-\d{8}\.jsonl$/.test(name)) continue;
      const file = path.join(AUDIT_DIR, name);
      if (fs.statSync(file).mtimeMs < cutoff) fs.rmSync(file);
    }
  } catch (error) { console.warn('[dragon-browser] receipt retention cleanup failed:', String(error && error.message || error)); }
}
pruneReceiptAudit();

function rpcTokenMatches(candidate) {
  candidate = typeof candidate === 'string' ? candidate : '';
  const a = Buffer.from(candidate); const b = Buffer.from(RPC_AUTH.token);
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}
function bearerAuthorized(req) {
  const raw = String(req.headers.authorization || '');
  return rpcTokenMatches(raw.startsWith('Bearer ') ? raw.slice(7) : '');
}

function appendReceipt(receipt) {
  fs.mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });
  const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const file = path.join(AUDIT_DIR, 'receipts-' + day + '.jsonl');
  const ref = 'receipt:' + path.basename(file) + '#' + receipt.actionId;
  if (!receipt.error) receipt.evidenceRef = ref;
  fs.appendFileSync(file, JSON.stringify(receipt) + '\n', { mode: 0o600 });
  return ref;
}

function auditDeviceReceipts(result) {
  try {
    const list = [];
    if (result && typeof result === 'object') {
      if (result.receipt) list.push(result.receipt);
      if (Array.isArray(result.results)) for (const r of result.results) if (r && r.receipt) list.push(r.receipt);
    }
    if (!list.length) return;
    fs.mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });
    const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    fs.appendFileSync(path.join(AUDIT_DIR, 'device-receipts-' + day + '.jsonl'), list.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });
  } catch (error) { console.warn('[dragon-browser] device receipt audit failed:', String(error && error.message || error)); }
}

function auditReceipt(receipt) {
  try {
    const safe = validateReceipt(receipt).valid ? receipt : degradedReceipt(receipt && receipt.actionId, receipt && receipt.ts);
    appendReceipt(safe);
    return safe;
  } catch {
    return degradedReceipt(receipt && receipt.actionId, receipt && receipt.ts);
  }
}

function appendPolicyAudit(event) {
  fs.mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });
  const safe = policyAuditEvent(event);
  const day = new Date(safe.ts || Date.now()).toISOString().slice(0, 10).replace(/-/g, '');
  fs.appendFileSync(path.join(AUDIT_DIR, 'policy-' + day + '.jsonl'), JSON.stringify(safe) + '\n', { mode: 0o600 });
  return safe;
}

function auditReturnedPolicyEvents(result) {
  if (!result || typeof result !== 'object') return result;
  const events = [];
  if (Array.isArray(result.policyAudit)) events.push(...result.policyAudit);
  else if (Array.isArray(result.results)) for (const step of result.results) if (step && Array.isArray(step.policyAudit)) events.push(...step.policyAudit);
  const seen = new Set();
  result.policyAudit = events.map((event) => {
    const key = JSON.stringify([event && event.kind, event && event.actionId, event && event.code]);
    if (seen.has(key)) return null;
    seen.add(key);
    try { return appendPolicyAudit(event); } catch { return policyAuditEvent(event); }
  }).filter(Boolean);
  if (!result.policyAudit.length) delete result.policyAudit;
  return result;
}

function bridgeReceipt(method, p, startedAt, lane, pass) {
  p = p || {}; const supplied = p.session && typeof p.session === 'object' ? p.session : p;
  const binding = bridgeSessionBindings.get(supplied.sessionId || 'default') || supplied;
  const resolved = resolvePolicy(binding, Date.now());
  const correlation = sanitiseCorrelation({ ...(p.correlation && typeof p.correlation === 'object' ? p.correlation : {}), ...p });
  return auditReceipt(createReceipt({ method, lane: lane || 'B', ts: startedAt, durMs: Date.now() - startedAt, pass,
    policyRef: policyRef(resolved.policy), inputKind: classifyModality(method, null),
    sessionId: supplied.sessionId || 'default', nonce: supplied.nonce, tabId: p.tabId,
    browserInstanceId: supplied.browserInstanceId || (extensionInfo && extensionInfo.browserInstanceId) || 'bi-bridge',
    selector: p.selector, text: p.text, x: p.x, y: p.y, inputValue: p.text, correlation,
    env: { viewport: null, build: { extVersion: EXT_VERSION, gitSha: DRAGON_BUILD_GIT_SHA } } }));
}
function attachBridgeReceipt(result, method, p, startedAt, lane) {
  const target = result && typeof result === 'object' ? result : { value: result };
  target.receipt = bridgeReceipt(method, p, startedAt, lane, !(target && target.ok === false));
  return target;
}
function auditReturnedReceipts(result) {
  if (!result || typeof result !== 'object') return result;
  auditReturnedPolicyEvents(result);
  const seen = new Map();
  const once = (receipt) => {
    const key = receipt && receipt.actionId;
    if (key && seen.has(key)) return seen.get(key);
    const audited = auditReceipt(receipt); if (key) seen.set(key, audited); return audited;
  };
  if (result.receipt) result.receipt = once(result.receipt);
  if (Array.isArray(result.receipts)) result.receipts = result.receipts.map(once);
  if (Array.isArray(result.results)) for (const step of result.results) if (step && step.receipt) step.receipt = once(step.receipt);
  return enrichErrorObjects(result);
}

function attachEvidence(method, params, result) {
  const kind = method === 'captureTab' ? 'screenshot'
    : (method === 'getPageText' || method === 'getPageHtml' || method === 'getPageIdentity') ? 'dom'
      : method === 'getConsole' ? 'console'
        : method === 'getNetwork' ? 'network'
          : (method === 'scanPage' || method === 'scanSite') ? 'scan'
            : method === 'visualDiff' ? 'visual-diff'
              : method === 'sensors.read' ? 'sensor'
                : method === 'paintSnapshot' ? 'paint'
                  : method === 'frames.stop' || method === 'frames.trial' ? 'frames'
                    : null;
  if (!kind) return result;
  params ||= {};
  const correlation = params.correlation && typeof params.correlation === 'object' ? params.correlation : {};
  const correlationId = Object.prototype.hasOwnProperty.call(params, 'correlationId') ? params.correlationId : correlation.correlationId;
  const payload = kind === 'screenshot' ? result && result.dataUrl
    : kind === 'console' ? result && result.entries
      : kind === 'network' ? result && (result.summary === true ? result.origins : result.requests)
        : kind === 'scan' ? result && (result.chunks || result.pages)
          : kind === 'sensor' ? result && result.events
            : kind === 'paint' ? result && result.elements
              : kind === 'frames' ? result && (method === 'frames.trial'
                ? { markT: result.markT, window: result.window, index: result.frames && result.frames.index, frames: result.frames && result.frames.frames, events: result.sensors && result.sensors.events }
                : { index: result.index, frames: result.frames, counts: result.counts })
                : result;
  const diagnostic = kind === 'console' || kind === 'network';
  const meta = diagnostic && result && typeof result === 'object'
    ? { cursor: result.cursor, truncated: result.truncated, omitted: result.omitted }
    : kind === 'scan' && result && typeof result === 'object' && typeof result.truncated === 'boolean'
      ? { truncated: result.truncated, ...(Number.isInteger(result.total - result.returned) ? { omitted: Math.max(0, result.total - result.returned) } : {}) }
      : undefined;
  const evidence = makeEvidence({ kind, correlationId, payload, meta });
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    result.evidence = evidence;
    return result;
  }
  return { value: result, evidence };
}
function enrichErrorObjects(value, seen) {
  if (!value || typeof value !== 'object') return value;
  seen ||= new Set(); if (seen.has(value)) return value; seen.add(value);
  if (value.ok === false || /^[A-Z][A-Z0-9_]+$/.test(String(value.code || ''))) {
    if (!/^[A-Z][A-Z0-9_]+$/.test(String(value.code || ''))) value.code = 'INTERNAL';
    const evidenceRef = value.evidenceRef || value.receipt && value.receipt.evidenceRef || null;
    const description = taxonomy.describe(value.code, { evidenceRef });
    for (const key of ['retryable', 'safeToRetry', 'suggestedAction', 'evidenceRef']) if (value[key] === undefined) value[key] = description[key];
  }
  for (const child of Object.values(value)) enrichErrorObjects(child, seen);
  return value;
}

// ── screen recording: bridge owns id + disk; extension streams frames/events up.
// recordings[id] = { dir, startedAt, frames:[{t,file}], events:[], viewport, tabId, done }
const recordings = {};
// 1.12: agents' tabs in the person's Chrome do not pile up (session tabs only; see tab-janitor.cjs).
const TAB_JANITOR_LOG = path.join(os.homedir(), '.dragon-browser', 'logs', 'tab-janitor.log');
const tabJanitor = require('./tab-janitor.cjs').createTabJanitor({
  call: (method, params, timeout) => call(method, params, timeout),
  isProtectedSession: (sid) => sessionDevices.has(sid) || /^phone-/.test(String(sid)),
  isProtectedTab: (tabId) => Object.values(recordings).some((r) => r && !r.done && r.tabId === tabId),
  log: (line) => { try { fs.mkdirSync(path.dirname(TAB_JANITOR_LOG), { recursive: true }); fs.appendFileSync(TAB_JANITOR_LOG, new Date().toISOString() + ' ' + line + '\n'); } catch {} },
});
function newRecId() {
  return 'rec-' + new Date().toISOString().replace(/[-:]/g, '').replace(/\..*/, '').replace('T', '-') + '-' + crypto.randomBytes(3).toString('hex');
}
// Assemble captured JPEG frames into an MP4 using REAL per-frame timing (concat
// demuxer with per-frame `duration`), then normalise to a constant fps for clean
// downstream editing. Runs ffmpeg locally (bridge runs on the user's Mac).
async function assembleRecording(p) {
  const id = p.id;
  const recordingDir = containedPath(REC_DIR, id);
  const outFile = containedPath(OUT_DIR, p.out || path.join('recordings', id, 'capture.mp4'));
  const dir = recordingDir;
  let meta;
  try { meta = JSON.parse(fs.readFileSync(containedPath(dir, 'events.json'), 'utf8')); }
  catch (cause) {
    const error = new Error('REC_NOT_ASSEMBLABLE: recording is not finalized successfully: ' + id);
    error.code = 'REC_NOT_ASSEMBLABLE'; throw error;
  }
  const privacyOk = meta && meta.privacy && (meta.privacy.masked === true || meta.privacy.maskMode === 'off') && meta.privacy.maskFailures === 0 &&
    meta.privacy.cleanup && meta.privacy.cleanup.ok === true;
  const deliveryOk = meta && meta.delivery && meta.delivery.persistedFrames > 0 &&
    meta.delivery.extensionFrames === meta.delivery.persistedFrames && meta.delivery.ingestErrors === 0 &&
    meta.delivery.captureErrors === 0 && meta.delivery.pushErrors === 0;
  if (meta.result !== 'ok' || !privacyOk || !deliveryOk) {
    const error = new Error('REC_NOT_ASSEMBLABLE: recording did not pass final privacy and delivery gates: ' + id);
    error.code = 'REC_NOT_ASSEMBLABLE'; throw error;
  }
  const frames = meta.frames;
  const events = meta.events || [];
  if (!frames || !frames.length) throw new Error('no frames to assemble for ' + id);
  // Hold the FINAL frame until the action track ends so the video length always covers
  // every click — CDP screencast emits no frames during static periods, so without this
  // the video stops at the last visual change and the later clicks fall off the end.
  const lastFrameT = frames[frames.length - 1].t;
  const lastEventT = events.length ? events[events.length - 1].t : 0;
  const targetMs = Math.max(lastFrameT, lastEventT, Number(p.durationMs) || 0) + 400;
  const lines = [];
  for (let i = 0; i < frames.length; i++) {
    lines.push("file '" + frames[i].file + "'");
    const dur = (i < frames.length - 1 ? frames[i + 1].t - frames[i].t : (targetMs - frames[i].t)) / 1000;
    lines.push('duration ' + Math.max(0.016, dur).toFixed(3));
  }
  lines.push("file '" + frames[frames.length - 1].file + "'"); // concat demuxer needs last file repeated
  fs.writeFileSync(containedPath(dir, 'frames.txt'), lines.join('\n'));
  const fps = p.fps || 30;
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  const args = ['-y', '-f', 'concat', '-safe', '0', '-i', 'frames.txt', ...assembleVideoArgs(p, fps), outFile];
  await new Promise((resolve, reject) => {
    const child = cp.spawn(FFMPEG, args, { cwd: dir, stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '', settled = false;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      error ? reject(error) : resolve();
    };
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch {}
      const error = new Error('ffmpeg timed out after ' + FFMPEG_TIMEOUT_MS + 'ms'); error.code = 'ASSEMBLE_TIMEOUT'; finish(error);
    }, FFMPEG_TIMEOUT_MS);
    if (child.stderr) child.stderr.on('data', (chunk) => { stderr = (stderr + chunk.toString('utf8')).slice(-8192); });
    child.on('error', (cause) => { const error = new Error('ffmpeg failed: ' + String(cause && cause.message || cause).slice(-600)); error.code = 'ASSEMBLE_FAILED'; finish(error); });
    child.on('close', (code, signal) => {
      if (settled) return;
      if (code === 0) return finish();
      const error = new Error('ffmpeg failed (' + (signal || code) + '): ' + stderr.slice(-600)); error.code = 'ASSEMBLE_FAILED'; finish(error);
    });
  });
  return { id, video: outFile, bytes: fs.statSync(outFile).size, frames: frames.length, fps };
}
// R1f: evidence video is about 960 px wide and compressed hard (evidence:true = maxWidth 960, crf 30);
// an explicit maxWidth (64-3840) / crf (0-51) wins. The default stays the full-size crf 20 video.
function assembleVideoArgs(p, fps) {
  p = p || {};
  const int = (v, lo, hi) => { const n = Math.round(Number(v)); return v != null && Number.isFinite(n) && n >= lo && n <= hi ? n : null; };
  const maxWidth = int(p.maxWidth, 64, 3840) || (p.evidence === true ? 960 : null);
  const crf = int(p.crf, 0, 51) != null ? int(p.crf, 0, 51) : (p.evidence === true ? 30 : 20);
  const scale = maxWidth ? ",scale='min(" + maxWidth + ",iw)':-2" : '';
  return ['-vf', 'fps=' + fps + scale + ',pad=ceil(iw/2)*2:ceil(ih/2)*2,format=yuv420p',
    '-c:v', 'libx264', '-preset', 'veryfast', '-crf', String(crf), '-movflags', '+faststart'];
}
function listRecordings() {
  const ids = fs.existsSync(REC_DIR) ? fs.readdirSync(REC_DIR).filter((d) => d.startsWith('rec-')) : [];
  return { ok: true, dir: REC_DIR, recordings: ids.map((id) => {
    const live = recordings[id];
    let frameCount = live ? live.frames.length : 0;
    try { if (!live) frameCount = JSON.parse(fs.readFileSync(path.join(REC_DIR, id, 'events.json'), 'utf8')).frames.length; } catch {}
    return { id, frames: frameCount, active: !!(live && !live.done) };
  }) };
}

// ── R1f frame-window store ──
// frames.stop hands over only the frames it kept (the rest never left the extension's memory). They
// are written here, one directory per window, and the store is bounded: windows older than
// DRAGON_FRAMES_TTL_MS (default 24 h) go, then the oldest until the store fits
// DRAGON_FRAMES_BUDGET_BYTES (default 256 MiB). Recordings stay where they are (REC_DIR).
const FRAMES_DIR = process.env.DRAGON_FRAMES_DIR || path.join(path.dirname(REC_DIR), 'frames');
const envPositive = (name, fallback) => { const v = Number(process.env[name]); return Number.isFinite(v) && v > 0 ? v : fallback; };
const FRAMES_BUDGET_BYTES = envPositive('DRAGON_FRAMES_BUDGET_BYTES', 256 * 1024 * 1024);
const FRAMES_TTL_MS = envPositive('DRAGON_FRAMES_TTL_MS', 24 * 60 * 60 * 1000);
const FRAME_WINDOW_RE = /^fw-[a-z0-9]+-[0-9a-f]+$/;
function frameWindows() {
  let names = [];
  try { names = fs.readdirSync(FRAMES_DIR).filter((name) => FRAME_WINDOW_RE.test(name)); } catch { return []; }
  return names.map((id) => {
    const dir = containedPath(FRAMES_DIR, id);
    let bytes = 0, mtimeMs = 0;
    try { for (const file of fs.readdirSync(dir)) { const st = fs.statSync(path.join(dir, file)); bytes += st.size; mtimeMs = Math.max(mtimeMs, st.mtimeMs); } } catch {}
    return { id, dir, bytes, mtimeMs };
  });
}
function sweepFrameStore(now = Date.now(), keepId = null) {
  const windows = frameWindows().sort((a, b) => a.mtimeMs - b.mtimeMs);
  const removed = [];
  const drop = (w) => { try { fs.rmSync(w.dir, { recursive: true, force: true }); removed.push(w.id); } catch {} };
  let live = [];
  for (const w of windows) { if (w.id !== keepId && now - w.mtimeMs > FRAMES_TTL_MS) drop(w); else live.push(w); }
  let total = live.reduce((sum, w) => sum + w.bytes, 0);
  for (const w of live.slice()) {
    if (total <= FRAMES_BUDGET_BYTES) break;
    if (w.id === keepId) continue;
    drop(w); total -= w.bytes; live = live.filter((x) => x !== w);
  }
  return { windows: live.length, bytes: total, removed: removed.length };
}
function persistFrameWindow(result) {
  if (!result || typeof result !== 'object' || !Array.isArray(result.frames) || !FRAME_WINDOW_RE.test(String(result.windowId || ''))) return result;
  let dir = null, bytes = 0;
  if (result.frames.length) {
    dir = containedPath(FRAMES_DIR, result.windowId);
    fs.mkdirSync(dir, { recursive: true });
    result.frames = result.frames.map((frame) => {
      const buf = Buffer.from(String((frame && frame.data) || ''), 'base64');
      if (!buf.length) return null;
      const file = 'f-' + String(Number(frame.seq) || 0).padStart(5, '0') + '.jpg';
      fs.writeFileSync(path.join(dir, file), buf);
      bytes += buf.length;
      const { data, ...meta } = frame;
      return { ...meta, file, bytes: buf.length, sha256: crypto.createHash('sha256').update(buf).digest('hex') };
    }).filter(Boolean);
    const { receipt, ...index } = result;
    fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index, null, 2));
  }
  result.dir = dir;
  result.store = { root: FRAMES_DIR, keptBytes: bytes, budgetBytes: FRAMES_BUDGET_BYTES, ttlMs: FRAMES_TTL_MS, ...sweepFrameStore(Date.now(), result.windowId) };
  return result;
}
setInterval(() => { try { sweepFrameStore(); } catch {} }, 10 * 60 * 1000).unref();
// R1a frames.trial: the trial's own do answers are audited into the ledger and answered in brief (with the helper
// that ran each call step), its kept frames go to the frame store like a frames.stop's.
function finishTrial(result, use) {
  if (!result || typeof result !== 'object') return result;
  for (const key of ['setup', 'do']) {
    if (!result[key] || typeof result[key] !== 'object') continue;
    const part = key === 'do' ? 'steps' : 'setup';
    result[key] = briefDoResult(annotateLoopResults(annotateHelperResults(auditReturnedReceipts(result[key]), use && use[part]), use && use.loops && use.loops[part], { brief: true }));
  }
  if (result.frames && typeof result.frames === 'object') result.frames = persistFrameWindow(result.frames);
  return result;
}

// ── recording duration cap ──
// A recording nobody stops (its caller died: a QA executor cut off at its turn or time
// limit) streams frames into REC_DIR until the bridge restarts: 10.7 hours and about 94 GB
// on 27-28/10. Once a live recording is older than REC_MAX_MS the bridge finalizes it
// itself, through the same extension-acknowledged stop as stopRecording, and records why
// (endedBy 'duration-cap', capMs). A later stopRecording of the id answers with that
// verdict (alreadyStopped). DRAGON_REC_MAX_MS=0 turns the cap off; default 60 minutes.
const REC_MAX_MS = (() => {
  const raw = process.env.DRAGON_REC_MAX_MS;
  const value = raw == null || raw === '' ? NaN : Number(raw);
  return Number.isFinite(value) && value >= 0 ? value : 60 * 60 * 1000;
})();
const REC_CAP_SWEEP_MS = Math.max(250, Number(process.env.DRAGON_REC_CAP_SWEEP_MS) || 30000);
function sweepRecordingCaps(now = Date.now()) {
  if (!(REC_MAX_MS > 0)) return [];
  const due = [];
  for (const [id, r] of Object.entries(recordings)) {
    if (r.done || r.final || r.stopping || r.capPending || now - r.startedAt < REC_MAX_MS) continue;
    due.push(id);
    r.capPending = true;
    finalizeRecording(id, 20000, { endedBy: 'duration-cap' })
      .then((out) => {
        const result = out && out.body && out.body.result;
        if (result && !result.alreadyStopped) console.log('[dragon-browser] recording ' + id + ' reached the ' + REC_MAX_MS + 'ms cap without a stop; finalized ' + (result.ok ? 'ok' : result.code));
      })
      .catch(() => { /* not acknowledged (extension away): the next sweep retries */ })
      .finally(() => { r.capPending = false; });
  }
  return due;
}
setInterval(sweepRecordingCaps, REC_CAP_SWEEP_MS).unref();

// Finalize a recording through the extension-acknowledged stop (spec C2.2): the stop
// RPC (`stopRecording`) and the bridge's duration cap both end a recording here.
// Returns { status, body } for the RPC answer; throws RECORDING_STOP_UNACKNOWLEDGED when
// the extension did not acknowledge the stop, so nothing is finalized and a retry may follow.
async function finalizeRecording(id, timeout, { endedBy = null } = {}) {
  const r = recordings[id];
  if (!r) return { status: 404, body: rpcErrorBody('NOT_FOUND', 'unknown recording: ' + id) };
  // Delivery is finalized exactly once (spec C2.2), and only from the extension's own
  // answer. A repeated stop returns that first verdict and never rewrites events.json.
  // A stop the extension never acknowledged (reconnecting bridge, restarted worker,
  // a stop still draining) finalizes nothing: the recorder may still be running, so
  // the caller retries, and the extension answers a repeated stop of the same
  // recording with its first verdict.
  if (r.final) return { status: 200, body: { ok: true, result: { ...r.final, alreadyStopped: true } } };
  if (r.stopping) {
    const final = await r.stopping;
    if (final) return { status: 200, body: { ok: true, result: { ...final, alreadyStopped: true } } };
    return { status: 409, body: rpcErrorBody('RECORDING_STOP_UNACKNOWLEDGED', 'the concurrent stop of ' + id + ' was not acknowledged by the extension; retry stopRecording with the same id') };
  }
  let settleStop;
  r.stopping = new Promise((resolve) => { settleStop = resolve; });
  try {
    let stopped_;
    try { stopped_ = await call('_recStop', { tabId: r.tabId, recId: id }, timeout); }
    catch (e) {
      const error = new Error('RECORDING_STOP_UNACKNOWLEDGED: the extension did not acknowledge the stop of ' + id + ' (' +
        String((e && e.message) || e).slice(0, 160) + '); nothing was finalized, retry stopRecording with the same id');
      error.code = 'RECORDING_STOP_UNACKNOWLEDGED'; throw error;
    }
    // C2 — the extension reports what stop actually managed to do. The bridge
    // records that verbatim: a failed mask removal is never written as a clean
    // stop. `masked` still describes the persisted frames (every one of them
    // passed the attestation gate); `cleanup` describes the teardown.
    let maskFailures = 0; const maskFailureReasons = {};
    let navigationSkips = null, navigationSkipReasons = null;
    const extensionFrames = Number.isFinite(stopped_ && stopped_.frames) ? Math.max(0, Math.floor(stopped_.frames)) : null;
    maskFailures = Number.isFinite(stopped_ && stopped_.maskFailures) ? Math.max(0, Math.floor(stopped_.maskFailures)) : 0;
    const reasonKeys = ['mask-missing', 'mask-detached', 'mask-hidden', 'uncovered-secret', 'uncovered-pii', 'uncovered-frame', 'mask-not-rendered', 'mask attestation unavailable', 'injection-timeout', 'injection-error'];
    for (const key of reasonKeys) {
      const count = stopped_ && stopped_.maskFailureReasons && stopped_.maskFailureReasons[key];
      if (Number.isSafeInteger(count) && count > 0) maskFailureReasons[key] = count;
    }
    const captureAttempts = Number.isFinite(stopped_ && stopped_.captureAttempts) ? Math.max(0, Math.floor(stopped_.captureAttempts)) : 0;
    const captureErrors = Number.isFinite(stopped_ && stopped_.captureErrors) ? Math.max(0, Math.floor(stopped_.captureErrors)) : 0;
    const pushAttempts = Number.isFinite(stopped_ && stopped_.pushAttempts) ? Math.max(0, Math.floor(stopped_.pushAttempts)) : 0;
    const pushErrors = Number.isFinite(stopped_ && stopped_.pushErrors) ? Math.max(0, Math.floor(stopped_.pushErrors)) : 0;
    const navigationTelemetryPresent = stopped_ && ('navigationSkips' in stopped_ || 'navigationSkipReasons' in stopped_);
    let navigationTelemetryValid = !navigationTelemetryPresent;
    if (navigationTelemetryPresent) {
      navigationSkipReasons = {};
      const navigationReasons = ['before-shutter', 'attestation-loading', 'stale-detach-loading', 'stale-detach-navigation', 'shutter-timeout-loading', 'during-shutter', 'after-shutter', 'document-changed', 'stop-during-navigation', 'mask-moved', 'top-layer-overlap', 'render-unverified'];
      for (const key of navigationReasons) {
        const count = stopped_.navigationSkipReasons && stopped_.navigationSkipReasons[key];
        if (Number.isSafeInteger(count) && count > 0) navigationSkipReasons[key] = count;
      }
      navigationTelemetryValid = Number.isSafeInteger(stopped_.navigationSkips) && stopped_.navigationSkips >= 0 &&
        stopped_.navigationSkipReasons && typeof stopped_.navigationSkipReasons === 'object' &&
        Object.values(navigationSkipReasons).reduce((sum, count) => sum + count, 0) === stopped_.navigationSkips;
      if (navigationTelemetryValid) navigationSkips = stopped_.navigationSkips;
    }
    // The extension had no recorder and no stop record for this recording (its worker
    // restarted, or another recording owns the tab): the zeros it sent describe nothing.
    const recorderLost = !!(stopped_ && stopped_.unknownRecording === true);
    let lastCaptureError = stopped_ && stopped_.lastCaptureError || null; const lastPushError = stopped_ && stopped_.lastPushError || null;
    if (recorderLost) lastCaptureError = 'REC_RECORDER_NOT_FOUND: the extension had no recorder or stop record for ' + id;
    const c = stopped_ && typeof stopped_.cleanup === 'object' && stopped_.cleanup ? stopped_.cleanup : null;
    const stopTelemetryComplete = !recorderLost && Number.isSafeInteger(stopped_ && stopped_.frames) &&
      Number.isSafeInteger(stopped_ && stopped_.maskFailures) &&
      stopped_ && typeof stopped_.maskFailureReasons === 'object' && stopped_.maskFailureReasons !== null &&
      Number.isSafeInteger(stopped_.captureAttempts) && Number.isSafeInteger(stopped_.captureErrors) &&
      Number.isSafeInteger(stopped_.pushAttempts) && Number.isSafeInteger(stopped_.pushErrors) && navigationTelemetryValid;
    const cleanup = c
      ? { ok: c.ok === true, capturesStopped: c.capturesStopped === true, masksRemoved: c.masksRemoved === true, error: c.error || null }
      : { ok: false, capturesStopped: false, masksRemoved: false, error: 'extension returned no cleanup attestation' };
    await new Promise((res) => setTimeout(res, 250)); // let in-flight frames land
    r.done = true;
    const durationMs = r.frames.length ? r.frames[r.frames.length - 1].t : 0;
    const delivery = { extensionFrames, persistedFrames: r.frames.length, ingestErrors: r.ingestErrors || 0, lastIngestError: r.lastIngestError || null,
      captureAttempts, captureErrors, pushAttempts, pushErrors, navigationSkips, navigationSkipReasons, lastCaptureError, lastPushError,
      ...(stopped_ && stopped_.repeated === true ? { repeatedStop: true } : {}) };
    const deliveryOk = stopTelemetryComplete && r.frames.length > 0 && extensionFrames === r.frames.length &&
      (r.ingestErrors || 0) === 0 && captureErrors === 0 && pushErrors === 0;
    const recordingOk = deliveryOk && maskFailures === 0 && cleanup.ok === true;
    const stalled = typeof lastCaptureError === 'string' && lastCaptureError.startsWith('REC_NAVIGATION_STALLED');
    let failureCode = maskFailures > 0 ? 'REC_MASK_ATTESTATION_FAILED'
      : !deliveryOk ? (recorderLost ? 'REC_RECORDER_NOT_FOUND' : stalled ? 'REC_NAVIGATION_STALLED' : 'REC_FRAME_MISMATCH')
        : !recordingOk ? 'REC_CLEANUP_FAILED' : null;
    const recMaskMode = r.maskMode || (r.privacyRequired === false ? 'off' : 'strict');
    const privacy = { masked: r.privacyRequired !== false, maskMode: recMaskMode, rects: r.maskedRects || [], rejectedFrames: r.rejectedFrames, maskFailures, maskFailureReasons, cleanup };
    const ended = endedBy ? { endedBy, capMs: REC_MAX_MS } : {};
    const meta = { id, startedAt: r.startedAt, durationMs, viewport: r.viewport, frameCount: r.frames.length, frames: r.frames, events: r.events, privacy, delivery,
      revealTestData: r.revealTestData === true,
      result: recordingOk ? 'ok' : failureCode, ...ended };
    const failureText = {
      REC_FRAME_MISMATCH: 'recording frame delivery was incomplete',
      REC_RECORDER_NOT_FOUND: 'the extension had no recorder for this recording (its worker restarted, or another recording owns the tab)',
      REC_NAVIGATION_STALLED: 'recording frames were suspended by a navigation that never completed',
      REC_MASK_ATTESTATION_FAILED: 'recording privacy attestation failed during capture',
      REC_CLEANUP_FAILED: 'recording cleanup was incomplete',
    };
    const verdict = (code, extra) => ({ ok: !code, ...(code ? { code, error: failureText[code] || 'recording sidecar could not be written', ...taxonomy.describe(code) } : {}),
      id, dir: r.dir, frameCount: r.frames.length, events: r.events.length, durationMs, viewport: r.viewport, privacy, delivery, ...ended, ...(extra || {}) });
    // The verdict is decided by the extension's answer and is final before any disk
    // write: a failed sidecar write cannot send a retry back to an extension whose
    // recorder is gone. Without events.json the recording is unusable, so it fails.
    let final = verdict(failureCode);
    r.final = final;
    try { fs.writeFileSync(path.join(r.dir, 'events.json'), JSON.stringify(meta, null, 2)); }
    catch (writeError) {
      failureCode = failureCode || 'REC_SIDECAR_WRITE_FAILED';
      final = verdict(failureCode, { sidecarError: String((writeError && writeError.message) || writeError).slice(0, 200) });
      r.final = final;
    }
    settleStop(final);
    return { status: 200, body: { ok: true, result: final } };
  } finally {
    if (!r.final) { settleStop(null); delete r.stopping; }
  }
}

// ── ④ named flows: save/replay a parameterised `do` sequence ─────────────────
// A flow = { name, steps:[...], defaults?:{}, doOpts?:{} }. Stored as JSON on disk.
// runFlow substitutes {{param}} placeholders inside step strings, then calls `do`.
// C2 — a logical flow name is caller text ("acme-corp-payroll-login") and can be
// sensitive on its own, so it is never the filename and never the persisted display
// name. The digest is deterministic, so save/load/delete still resolve without an
// index; the caller's logical name lives only in memory, for this process.
const FLOW_NAME_DIGEST_RE = /^f-([0-9a-f]{32})\.json$/;
const flowNamesByDigest = new Map(); // digest → the caller's logical name (memory only)
function flowDigest(name) {
  return crypto.createHash('sha256').update('dragon-flow:' + String(name == null ? '' : name)).digest('hex').slice(0, 32);
}
function flowPath(name) {
  if (!String(name == null ? '' : name)) throw new Error('flow name required');
  return containedPath(FLOWS_DIR, 'f-' + flowDigest(name) + '.json');
}
// Read-only compatibility with flows written before C2. Nothing is migrated or
// deleted behind the user's back: a legacy file stays exactly where it is.
function legacyFlowPath(name) {
  const safe = String(name || '').replace(/[^a-zA-Z0-9_.-]/g, '_');
  if (!safe) throw new Error('flow name required');
  return containedPath(FLOWS_DIR, safe + '.json');
}
function resolveFlowPath(name) {
  const current = flowPath(name);
  if (fs.existsSync(current)) return current;
  const legacy = legacyFlowPath(name);
  return fs.existsSync(legacy) ? legacy : current;
}
// A flow whose envelope does not route to Lane B still executes on the extension's
// own do-engine. Named, so the runFlow route reads as one decision — the shared
// Lane-B gate door or the extension — rather than two inline transports.
function dispatchFlowOnExtension(doParams, timeout) {
  return call('do', doParams, timeout);
}
function saveFlow(p) {
  if (!Array.isArray(p.steps)) throw new Error('steps[] required');
  const target = flowPath(p.name); // also enforces "name required"
  fs.mkdirSync(FLOWS_DIR, { recursive: true });
  const rec = { name: '[REDACTED]', nameDigest: flowDigest(p.name), steps: p.steps,
    defaults: p.defaults || {}, doOpts: p.doOpts || {}, savedAt: new Date().toISOString() };
  const safe = experience.redactBeforePersist(rec, 'flow');
  // 1.9.1 — added after redaction, which would otherwise take these high-entropy
  // strings for secrets (it did to nameDigest). Neither is readable without this
  // machine's key: the name is sealed, the site is a one-way digest.
  const site = p.site || flowReuse.siteFromSteps(p.steps);
  safe.nameDigest = rec.nameDigest;
  safe.nameSealed = flowReuse.seal(String(p.name), rec.nameDigest);
  safe.siteDigest = site ? flowReuse.siteDigest(site) : null;
  fs.writeFileSync(target, JSON.stringify(safe, null, 2));
  flowNamesByDigest.set(rec.nameDigest, String(p.name));
  repeatTracker.markSaved(p.steps);
  flowIndex = null;
  return { ok: true, name: p.name, steps: safe.steps.length, site: flowReuse.hostOf(site) };
}
function listFlows() {
  if (!fs.existsSync(FLOWS_DIR)) return { ok: true, flows: [] };
  const flows = fs.readdirSync(FLOWS_DIR).filter((f) => f.endsWith('.json') && !f.endsWith('.job.json')).map((f) => {
    // The name is resolved from memory or from a legacy filename — never from the
    // record, which no longer carries it.
    const digest = FLOW_NAME_DIGEST_RE.exec(f);
    let r = null;
    try { r = JSON.parse(fs.readFileSync(path.join(FLOWS_DIR, f), 'utf8')); } catch {}
    const ident = digest
      ? { name: flowNamesByDigest.get(digest[1]) || (r && flowReuse.unseal(r.nameSealed, digest[1])) || null, nameDigest: digest[1] }
      : { name: f.replace(/\.json$/, '') };
    if (!r) return { ...ident, error: 'parse' };
    // A flow saved before 1.9.1 kept its name in memory only; after a restart
    // nothing can recover it. Saying so beats a bare null.
    if (digest && !ident.name) ident.nameLost = 'saved before 1.9.1; its name was kept in memory only and is gone since the bridge restarted';
    return { ...ident, steps: (r.steps || []).length, defaults: Object.keys(r.defaults || {}), params: flowParamNames(r), hasSite: !!(r.siteDigest || flowReuse.siteFromSteps(r.steps)), savedAt: r.savedAt };
  });
  return { ok: true, flows };
}
// {{name}} placeholders a caller fills at runFlow time (defaults included).
function flowParamNames(r) {
  const names = new Set(Object.keys((r && r.defaults) || {}));
  JSON.stringify((r && r.steps) || []).replace(/\{\{\s*([\w.:-]+)\s*\}\}/g, (m, k) => { names.add(k.replace(/^secret:/, '')); return m; });
  return [...names];
}

// 1.9.1 — the saved flows for the site of `url`, by digest. A flow from before
// 1.9.1 matches through its first goto step; one whose name is lost is skipped.
// The flow folder read once into memory; rebuilt after a save or delete here, or
// when the folder's file list changes under us (another process, a manual edit).
let flowIndex = null;
function flowIndexEntries() {
  if (!fs.existsSync(FLOWS_DIR)) return [];
  const files = fs.readdirSync(FLOWS_DIR).filter((f) => f.endsWith('.json') && !f.endsWith('.job.json')).sort();
  const key = files.join('|');
  if (flowIndex && flowIndex.key === key) return flowIndex.entries;
  const entries = [];
  for (const f of files) {
    let r; try { r = JSON.parse(fs.readFileSync(path.join(FLOWS_DIR, f), 'utf8')); } catch { continue; }
    const digest = FLOW_NAME_DIGEST_RE.exec(f);
    entries.push({ file: f, nameDigest: digest ? digest[1] : null, legacyName: digest ? null : f.replace(/\.json$/, ''),
      nameSealed: r.nameSealed, site: r.siteDigest || flowReuse.siteDigest(flowReuse.siteFromSteps(r.steps)),
      steps: (r.steps || []).length, params: flowParamNames(r), savedAt: r.savedAt });
  }
  flowIndex = { key, entries };
  return entries;
}
function findFlows(p) {
  const want = flowReuse.siteDigest(p && p.url);
  if (!want) return { ok: true, flows: [] };
  const flows = [];
  for (const e of flowIndexEntries()) {
    if (e.site !== want) continue;
    const name = e.legacyName || flowNamesByDigest.get(e.nameDigest) || flowReuse.unseal(e.nameSealed, e.nameDigest);
    if (!name) continue;
    flows.push({ name, steps: e.steps, params: e.params, savedAt: e.savedAt });
  }
  flows.sort((a, b) => String(b.savedAt || '').localeCompare(String(a.savedAt || '')));
  return { ok: true, flows };
}

// What already exists for the page just opened, so the caller replays instead of
// rebuilding. Lane B navigate already sets skillsAvailable; only fill the gap.
function attachReuse(result, url) {
  if (!result || typeof result !== 'object' || !url) return result;
  try { const f = findFlows({ url }).flows; if (f.length) result.flowsAvailable = f.map(({ name, params }) => ({ name, params, run: 'runFlow' })); } catch {}
  if (!result.skillsAvailable) {
    try { const sk = experience.findSkills({ url }); if (sk && sk.length) result.skillsAvailable = sk.map((s) => ({ id: s.id, oneLine: s.oneLine, confidence: s.confidence, risk: s.risk, reasonMatched: s.reasonMatched })); } catch {}
  }
  return result;
}

// A `do` sequence that has now run twice gets a hint to save it as a flow.
async function attachReuseHint(result, p) {
  if (!result || typeof result !== 'object' || !Array.isArray(p.steps)) return result;
  // A run counts only when every step succeeded: `do` answers {completed:false} (no ok:false) when a
  // handoff stopped it, and may complete with a failed step marked ok:false in results.
  const failedStep = Array.isArray(result.results) && result.results.some((r) => r && r.ok === false);
  const seen = repeatTracker.observe(p.steps, result.ok !== false && result.completed !== false && !failedStep);
  if (!seen) return result;
  let host = flowReuse.hostOf(flowReuse.siteFromSteps(p.steps));
  if (!host && p.tabId != null) {
    try { const info = await call('getTabInfo', { tabId: p.tabId, session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId }, 5000); host = flowReuse.hostOf(info && info.url); } catch {}
  }
  result.reuseHint = flowReuse.reuseHint(seen.count, host, p.steps.length);
  return result;
}

// Sequences already saved never trigger a hint, across restarts too.
try {
  if (fs.existsSync(FLOWS_DIR)) for (const f of fs.readdirSync(FLOWS_DIR)) {
    if (!f.endsWith('.json') || f.endsWith('.job.json')) continue;
    try { repeatTracker.markSaved(JSON.parse(fs.readFileSync(path.join(FLOWS_DIR, f), 'utf8')).steps); } catch {}
  }
} catch {}

function deleteFlow(p) {
  // A deleted flow's sequence may earn a save hint again.
  for (const fp of [flowPath(p.name), legacyFlowPath(p.name)]) {
    if (!fs.existsSync(fp)) continue;
    try { repeatTracker.unmarkSaved(JSON.parse(fs.readFileSync(fp, 'utf8')).steps); } catch {}
  }
  for (const fp of [flowPath(p.name), legacyFlowPath(p.name)]) if (fs.existsSync(fp)) fs.unlinkSync(fp);
  flowNamesByDigest.delete(flowDigest(p.name));
  flowIndex = null;
  return { ok: true, name: p.name };
}
function loadFlow(name) { const fp = resolveFlowPath(name); if (!fs.existsSync(fp)) throw new Error('flow not found: ' + name); return JSON.parse(fs.readFileSync(fp, 'utf8')); }
// Deep-substitute {{key}} in any string within the steps tree. Redacted flows
// carry {{secret:name}} placeholders, which a caller supplies as either
// `secret:name` or the bare `name`.
function substitute(node, vars) {
  if (typeof node === 'string') return node.replace(/\{\{\s*([\w.:-]+)\s*\}\}/g, (m, k) => {
    const key = k in vars ? k : k.replace(/^secret:/, '');
    return key in vars ? String(vars[key]) : m;
  });
  if (Array.isArray(node)) return node.map((n) => substitute(n, vars));
  if (node && typeof node === 'object') { const o = {}; for (const k of Object.keys(node)) o[k] = substitute(node[k], vars); return o; }
  return node;
}
// ── C2: caller-controlled privacy masking (default: 'off' — agent decides when to be strict) ──
// Modes:
//   'off'     — no DOM privacy mask injected; raw pixels returned with privacyMasked:false (default).
//   'secrets' — mask only real secret controls (password/OTP/token); never blacks out whole iframes.
//   'strict'  — full C2 fail-closed mask (secrets + PII + unreadable iframes + pixel render check).
// Operator override: DRAGON_MASK_MODE=off|secrets|strict sets the default when a call omits mask/maskMode;
// an explicit caller mask/maskMode always wins (Dragon never overrides the agent's decision).
const MASK_MODES = new Set(['off', 'secrets', 'strict']);
function normalizeMaskMode(value, fallback = 'off') {
  if (value === false) return 'off';
  if (value === true) return 'strict';
  if (typeof value === 'string') {
    const v = value.trim().toLowerCase();
    if (MASK_MODES.has(v)) return v;
  }
  return fallback;
}
const DEFAULT_MASK_MODE = normalizeMaskMode(process.env.DRAGON_MASK_MODE, 'off');
function resolveMaskMode(params, fallback = DEFAULT_MASK_MODE) {
  params = params && typeof params === 'object' ? params : {};
  if (params.maskMode !== undefined) return normalizeMaskMode(params.maskMode, fallback);
  if (params.mask !== undefined) return normalizeMaskMode(params.mask, fallback);
  return fallback;
}
// 'frame': a visible frame Dragon cannot read or place exactly, covered whole (strict mode only).
const MASK_RECT_KINDS = new Set(['secret', 'pii', 'frame']);
const MASK_RECT_MAX = 64;
function c2MaskError(why) {
  const error = new Error('C2_MASK_FAILED: ' + why);
  error.code = 'C2_MASK_FAILED';
  return error;
}
function assertScreenshotAttested(result, maskMode = 'strict') {
  if (!result || typeof result !== 'object') throw c2MaskError('capture returned no result');
  if (result.ok === false) {
    // Fail-closed: a failure response must NEVER carry raw screenshot bytes.
    if (result.dataUrl != null || result.data != null) {
      throw c2MaskError('failure response may not carry screenshot bytes');
    }
    const safeFailure = { ok: false };
    for (const k of ['error', 'code', 'reason', 'maskError', 'maskDiagnostic', 'maskMode']) {
      if (result[k] !== undefined) safeFailure[k] = result[k];
    }
    return safeFailure;
  }
  if (!result.dataUrl) return result;            // nothing captured, nothing to refuse
  if (maskMode === 'off') {
    result.privacyMasked = result.privacyMasked === true;
    result.maskMode = 'off';
    if (!Array.isArray(result.maskedRects)) result.maskedRects = [];
    return result;
  }
  if (result.privacyMasked !== true) throw c2MaskError('capture is not attested as privacy-masked');
  const rects = result.maskedRects;
  if (!Array.isArray(rects) || rects.length > MASK_RECT_MAX) throw c2MaskError('mask metadata is missing or unbounded');
  for (const rect of rects) {
    if (!rect || typeof rect !== 'object' || Array.isArray(rect)) throw c2MaskError('mask metadata has an unexpected shape');
    if (!MASK_RECT_KINDS.has(rect.kind)) throw c2MaskError('mask metadata has an unexpected shape');
    for (const axis of ['x', 'y', 'w', 'h']) if (!Number.isFinite(rect[axis])) throw c2MaskError('mask metadata has an unexpected shape');
  }
  if (!result.maskMode) result.maskMode = maskMode;
  return result;
}
// ① write a captureTab dataUrl to a file on disk (so the caller can read the image).
function writeDataUrlToFile(dataUrl, toFile) {
  const m = /^data:([^;]+);base64,(.*)$/s.exec(String(dataUrl || ''));
  if (!m) throw new Error('not a base64 data URL');
  const target = containedPath(OUT_DIR, toFile);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const buf = Buffer.from(m[2], 'base64');
  fs.writeFileSync(target, buf);
  // QA evidence binds a screenshot by the SHA-256 of the exact bytes on disk.
  return { path: target, bytes: buf.length, mime: m[1], sha256: crypto.createHash('sha256').update(buf).digest('hex') };
}
// Read the OS clipboard LOCALLY (the bridge runs on the user's machine). Used by pasteClipboard so
// a secret — e.g. a generated password — can be entered into a field WITHOUT the value ever passing
// through the agent / chat / RPC params: it goes clipboard → bridge → extension insertText only.
function readClipboard() {
  if (process.env.DRAGON_TEST_CLIPBOARD != null) return String(process.env.DRAGON_TEST_CLIPBOARD);
  try {
    if (process.platform === 'darwin') return cp.execSync('pbpaste', { encoding: 'utf8', maxBuffer: 1 << 20 });
    if (process.platform === 'linux') { try { return cp.execSync('xclip -selection clipboard -o', { encoding: 'utf8' }); } catch { return cp.execSync('xsel -b', { encoding: 'utf8' }); } }
    if (process.platform === 'win32') return cp.execSync('powershell -NoProfile -Command Get-Clipboard', { encoding: 'utf8' }).replace(/\r?\n$/, '');
  } catch (e) { return null; }
  return null;
}
async function applyPastePolicy(params, timeout) {
  const text = readClipboard();
  if (text == null) throw new Error('could not read OS clipboard (pbpaste/xclip/Get-Clipboard unavailable)');
  if (!text) return { ok: true, pasted: 0, note: 'clipboard empty' };
  const result = await call('trustedType', { ...params, text }, timeout);
  const safe = result && typeof result === 'object' ? { ...result } : { ok: true };
  for (const key of ['beforeValue', 'afterClearValue', 'finalValue', 'requested', 'text', 'value']) delete safe[key];
  safe.pasted = text.length;
  safe.clipboard = { redacted: true, present: true, length: text.length };
  return safe;
}
// 1.6.11: a click that opens a file chooser can carry files:[...]. They are resolved here through
// the same allowlist as uploadFile and handed on as filesResolved; a caller-supplied
// filesResolved is dropped, so nothing unresolved reaches DOM.setFileInputFiles.
function hasDoFiles(steps) {
  return Array.isArray(steps) && steps.some((step) => step && typeof step === 'object' &&
    (step.files != null || step.filesResolved != null || hasDoFiles(step.then) || hasDoFiles(step.else) || hasDoFiles(step.steps)));
}
function resolveDoFiles(steps) {
  return steps.map((step) => {
    if (!step || typeof step !== 'object') return step;
    const out = { ...step };
    delete out.filesResolved;
    if (step.files != null) {
      const items = Array.isArray(step.files) ? step.files : [step.files];
      if (!items.length || items.some((item) => typeof item !== 'string' || item === ''))
        throw Object.assign(new Error('files is a non-empty path or list of paths'), { code: 'UPLOAD_TARGET_INVALID' });
      out.filesResolved = items.map((item) => {
        try { return downloads.resolveUploadTarget({ path: item }); }
        catch (cause) { throw Object.assign(new Error('upload target is not allowed: not a readable file, outside the allowlist, or it holds keys or logins'), { code: 'UPLOAD_PATH_FORBIDDEN' }); }
      });
      delete out.files;
    }
    for (const key of ['then', 'else', 'steps']) if (Array.isArray(step[key])) out[key] = resolveDoFiles(step[key]);
    return out;
  });
}
function hasDoClipboardPaste(steps) {
  return Array.isArray(steps) && steps.some((step) => {
    if (!step || typeof step !== 'object') return false;
    const paste = step.fidelity && step.fidelity.pastePolicy;
    return (step.type != null && paste && paste.enabled === true && paste.viaClipboard === true) ||
      hasDoClipboardPaste(step.then) || hasDoClipboardPaste(step.else) || hasDoClipboardPaste(step.steps);
  });
}
function materializeDoPastePolicies(steps, clipboardText) {
  return steps.map((step) => {
    if (!step || typeof step !== 'object') return step;
    let out = step;
    const paste = step.fidelity && step.fidelity.pastePolicy;
    if (step.type != null && paste && paste.enabled === true && paste.viaClipboard === true)
      out = { ...out, type: clipboardText };
    for (const key of ['then', 'else', 'steps']) {
      if (Array.isArray(step[key]) && hasDoClipboardPaste(step[key]))
        out = { ...out, [key]: materializeDoPastePolicies(step[key], clipboardText) };
    }
    return out;
  });
}
const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'; // RFC-6455 handshake GUID

// ── bridge state (single connected extension) ───────────────────────────────
let ws = null;
let extensionInfo = null;
const bridgeSessionBindings = new Map();
const bridgeSessionCircuits = new Map();
const bridgeSessionOfTab = new Map();
function bridgeBindingWithPolicy(sid) {
  let binding = bridgeSessionBindings.get(sid);
  if (!binding || !binding.policy) {
    const resolved = resolvePolicy(binding || {}, Date.now()).policy;
    binding = { ...(binding || {}), policy: { ...resolved, allowedInput: resolved.allowedInput.slice(), setAt: Date.now(), locked: false }, policyState: binding && binding.policyState || {}, forbidSyntheticDOM: resolved.forbidSyntheticDOM === true };
    bridgeSessionBindings.set(sid, binding);
  }
  return binding;
}
function withLiveSecurity(params) {
  params = params || {}; const supplied = params.session && typeof params.session === 'object' ? params.session : params;
  const sid = supplied.sessionId || bridgeSessionOfTab.get(params.tabId) || 'default'; const binding = bridgeBindingWithPolicy(sid);
  const forbidSyntheticDOM = binding.forbidSyntheticDOM;
  if (!binding.policyState) binding.policyState = {};
  return { ...params, session: { ...supplied, sessionId: sid,
    forbidSyntheticDOM,
    policy: binding.policy,
    policyState: binding.policyState,
    liveNonce: binding.nonce, liveBrowserInstanceId: extensionInfo && extensionInfo.browserInstanceId,
    circuitOpen: bridgeSessionCircuits.has(sid) } };
}
function observeSessionSecurity(method, params, result, source) {
  params = params || {};
  if (method === 'session.create' && result && result.sessionId) bridgeSessionBindings.set(result.sessionId, { ...bridgeSessionBindings.get(result.sessionId), nonce: result.nonce, browserInstanceId: result.browserInstanceId, policy: result.policy, policyState: {}, forbidSyntheticDOM: result.forbidSyntheticDOM === true });
  // session.list deliberately never returns nonces (it must not be a targeting oracle), so
  // it refreshes everything except the cached owner nonce from session.create; writing its
  // absent nonce here used to blank liveNonce and break every Lane B call of that session.
  if (method === 'session.list' && result && Array.isArray(result.sessions)) for (const session of result.sessions) bridgeSessionBindings.set(session.sessionId, { ...bridgeSessionBindings.get(session.sessionId), ...(typeof session.nonce === 'string' && session.nonce ? { nonce: session.nonce } : {}), browserInstanceId: session.browserInstanceId, policy: session.policy, policyState: bridgeSessionBindings.get(session.sessionId)?.policyState || {}, forbidSyntheticDOM: session.forbidSyntheticDOM === true });
  if (method === 'session.setPolicy' && result && result.ok && result.sessionId) bridgeSessionBindings.set(result.sessionId, { ...bridgeSessionBindings.get(result.sessionId), policy: result.policy, policyState: {}, forbidSyntheticDOM: result.forbidSyntheticDOM === true });
  const suppliedParams = params.session && typeof params.session === 'object' ? params.session : params;
  const observedSid = suppliedParams.sessionId || bridgeSessionOfTab.get(params.tabId) || result && result.sessionId || 'default';
  if (result && typeof result.tabId === 'number') bridgeSessionOfTab.set(result.tabId, observedSid);
  if (method === 'session.getPolicy' && result && result.policy) { const sid = observedSid; bridgeSessionBindings.set(sid, { ...bridgeSessionBindings.get(sid), policy: result.policy, policyState: bridgeSessionBindings.get(sid)?.policyState || {}, forbidSyntheticDOM: result.policy.forbidSyntheticDOM === true }); }
  if (result && Array.isArray(result.policyAudit)) for (const event of result.policyAudit) if (event && event.kind === 'lock') {
    const sid = event.sessionId || (params.session && params.session.sessionId) || params.sessionId || 'default'; const binding = bridgeSessionBindings.get(sid);
    if (binding && binding.policy) binding.policy.locked = true;
  }
  if (method === 'session.acknowledge' && result && result.ok) bridgeSessionCircuits.delete(params.sessionId || 'default');
  const denied = [];
  if (result && result.code) denied.push(result);
  if (result && Array.isArray(result.results)) denied.push(...result.results);
  // 1.7.1: a refused action (SESSION_MISMATCH, SYNTHETIC_FORBIDDEN) is answered on its own; the session is not locked.
  void denied;
}
const pending = new Map(); // id → {resolve, reject, timer}
let rpcId = 1;
// ── ④ async flow jobs: disk is authoritative so a bridge restart cannot erase
// whether destructive submit work may already have fired.
const flowJobs = new Map(); // jobId → persisted job record
const flowJobsByIdempotencyScope = new Map(); // [flow,key] → original jobId
let flowJobSeq = 1;

function attachSocket(socket, authenticated, initialData) {
  let authorized = authenticated === true;
  let registered = false;
  let buf = Buffer.alloc(0);
  let fragOpcode = 0, fragChunks = [];
  const authTimer = setTimeout(() => {
    if (!registered) { try { socket.end(); } catch {} }
  }, 5000);
  if (authTimer.unref) authTimer.unref();
  const consume = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const fin = (buf[0] & 0x80) !== 0;
      let opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let payloadLen = buf[1] & 0x7f, offset = 2;
      if (payloadLen === 126) { if (buf.length < 4) break; payloadLen = buf.readUInt16BE(2); offset = 4; }
      else if (payloadLen === 127) { if (buf.length < 10) break; payloadLen = Number(buf.readBigUInt64BE(2)); offset = 10; }
      let maskKey = null;
      if (masked) { if (buf.length < offset + 4) break; maskKey = buf.subarray(offset, offset + 4); offset += 4; }
      if (buf.length < offset + payloadLen) break;
      let payload = buf.subarray(offset, offset + payloadLen);
      if (maskKey) { const u = Buffer.alloc(payload.length); for (let i = 0; i < payload.length; i++) u[i] = payload[i] ^ maskKey[i % 4]; payload = u; }
      buf = buf.subarray(offset + payloadLen);
      if (opcode === 0x8) {
        try { socket.end(); } catch {}
        if (ws === socket) { ws = null; extensionInfo = null; }
        return;
      }
      if (opcode === 0x9) { try { socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload])); } catch {} continue; }
      if (opcode === 0xa) continue;
      if (opcode === 0x1 || opcode === 0x2) { if (!fin) { fragOpcode = opcode; fragChunks = [payload]; continue; } }
      else if (opcode === 0x0) { if (!fragOpcode) continue; fragChunks.push(payload); if (!fin) continue; payload = Buffer.concat(fragChunks); opcode = fragOpcode; fragOpcode = 0; fragChunks = []; }
      if (opcode === 0x1 || opcode === 0x2) {
        try {
          const message = JSON.parse(payload.toString('utf8'));
          if (!registered) {
            if (!message || message.type !== 'hello' || (!authorized && !rpcTokenMatches(message.authToken))) { try { socket.end(); } catch {} return; }
            // A freshly reloaded MV3 worker can authenticate before the old
            // worker's TCP close reaches us. Install the valid new hello first,
            // then retire the stale socket; its close handler is identity-guarded
            // and therefore cannot clear the replacement registration.
            const previousSocket = ws;
            authorized = true;
            registered = true;
            ws = socket;
            clearTimeout(authTimer);
            console.log('[dragon-browser] extension connected');
            handleMessage(message);
            if (previousSocket && previousSocket !== socket) { try { previousSocket.end(); } catch {} }
            continue;
          }
          handleMessage(message);
        } catch {}
      }
    }
  };
  socket.on('data', consume);
  socket.on('close', () => { clearTimeout(authTimer); if (ws === socket) { ws = null; extensionInfo = null; console.log('[dragon-browser] extension disconnected'); } });
  socket.on('error', () => {});
  if (initialData && initialData.length) consume(initialData);
}

function handleMessage(msg) {
  if (msg && msg.type === 'hello') {
    const { authToken, ...safeInfo } = msg;
    // D3: an extension id is 32 letters a-p; installType is one of Chrome's values. Anything else is reported as null
    // rather than passed on, so /status never claims a Store install it cannot show.
    if ('id' in safeInfo) safeInfo.id = typeof safeInfo.id === 'string' && /^[a-p]{32}$/.test(safeInfo.id) ? safeInfo.id : null;
    if ('installType' in safeInfo) safeInfo.installType = ['admin', 'development', 'normal', 'sideload', 'other'].includes(safeInfo.installType) ? safeInfo.installType : null;
    extensionInfo = safeInfo;
    // 1.9.1: the extension learns the operator's focus policy on every (re)connect.
    setTimeout(() => { call('setFocusMode', { focusPolicy: focusPolicy.POLICY }, 5000).catch(() => {}); }, 50);
    console.log('[dragon-browser] extension v' + msg.version + ' features=' + (msg.features || []).join(',')); return;
  }
  // ── screen recording: unsolicited pushes from the extension ────────────────
  if (msg && msg.type === 'recFrame') {
    const r = recordings[msg.recId]; if (!r) return;
    // Once stop/start failure has finalized the sidecar, late extension bytes may
    // not mutate the recording or turn failed evidence into an assemblable video.
    if (r.done) return;
    const seq = Number(msg.seq), frameT = Number(msg.t);
    if (!Number.isSafeInteger(seq) || seq !== r.nextFrameSeq || !Number.isFinite(frameT) || frameT < 0 || frameT < r.lastFrameT) {
      r.ingestErrors = (r.ingestErrors || 0) + 1;
      r.lastIngestError = 'recording frame sequence or timestamp is invalid';
      return;
    }
    r.nextFrameSeq++; r.lastFrameT = frameT;
    // C2 — deny by default: a frame that cannot attest it passed the extension's
    // privacy mask never becomes a file. Raw pixels are dropped, not cleaned later.
    if (r.privacyRequired && msg.privacyMasked !== true) { r.rejectedFrames++; return; }
    try {
      if (typeof msg.data !== 'string' || msg.data.length === 0) throw new Error('recording frame has no bytes');
      const bytes = Buffer.from(msg.data, 'base64');
      if (bytes.length === 0) throw new Error('recording frame decoded to no bytes');
      const file = 'f-' + String(r.frames.length).padStart(6, '0') + '.jpg';
      fs.writeFileSync(path.join(r.dir, file), bytes);
      r.frames.push({ t: msg.t, file });
      if (msg.meta && !r.viewport) r.viewport = msg.meta;
      if (Array.isArray(msg.maskedRects) && (r.maskedRects == null || (r.maskedRects.length === 0 && msg.maskedRects.length > 0))) {
        r.maskedRects = msg.maskedRects.slice(0, 64);
      }
    } catch (error) {
      r.ingestErrors = (r.ingestErrors || 0) + 1;
      r.lastIngestError = String((error && error.message) || error).slice(0, 160);
    }
    return;
  }
  if (msg && msg.type === 'recEvent') {
    const r = recordings[msg.recId];
    // C2 — the shared boundary runs at ingest, so no raw event is ever held or written.
    if (r && msg.ev && typeof msg.ev === 'object') r.events.push(experience.redactBeforePersist(msg.ev, 'recording-event'));
    return;
  }
  if (msg && typeof msg.id === 'number' && pending.has(msg.id)) {
    const { resolve, reject, timer } = pending.get(msg.id); pending.delete(msg.id); clearTimeout(timer);
    if (msg.error) {
      const error = new Error(String(msg.error));
      if (msg.code) error.code = String(msg.code);
      reject(error);
    } else resolve(msg.result);
  }
}

function send(obj) {
  if (!ws) throw new Error('extension not connected');
  const data = Buffer.from(JSON.stringify(obj), 'utf8');
  const len = data.length; let header;
  if (len < 126) header = Buffer.from([0x81, len]);
  else if (len < 65536) { header = Buffer.alloc(4); header[0] = 0x81; header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[0] = 0x81; header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
  ws.write(Buffer.concat([header, data]));
}

// 1.9.1: calls that drive a tab wait for the previous one on that tab (two agents on one tab used to
// interleave clicks and keys). The wait is not counted in the extension timeout.
function call(method, params = {}, timeout = 40000) {
  if (isExclusive(method, params)) return tabLock.run(params.tabId, () => callNow(method, params, timeout));
  return callNow(method, params, timeout);
}
function callNow(method, params = {}, timeout = 40000) {
  return new Promise((resolve, reject) => {
    if (!ws) return reject(new Error('extension not connected'));
    const id = rpcId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      const error = new Error('RPC timeout: ' + method); error.code = 'RPC_TIMEOUT'; reject(error);
    }, timeout);
    pending.set(id, { resolve, reject, timer });
    try { send({ id, method, params }); } catch (e) { pending.delete(id); clearTimeout(timer); reject(e); }
  });
}

const armedDownloads = new Map(); // tabId -> bridge-owned directory snapshot + pending full awaitDownload RPC
const DOWNLOAD_ARM_DELAY_MS = 250;

function downloadDirectorySnapshot(dir) {
  try { return new Set(fs.readdirSync(dir)); }
  catch { return new Set(); }
}

function locateDownloadedFile(state, observed) {
  const reportedFilename = String(observed && observed.filename || "");
  const suggested = path.basename(String(observed && (observed.storedFilename || reportedFilename || observed.guid) || "download"));
  let actualFile = path.isAbsolute(reportedFilename) ? path.resolve(reportedFilename) : null;

  // chrome.downloads writes to Chrome's configured download directory and
  // reports the completed absolute filename. Treat that path as extension-owned
  // evidence, require a regular non-symlink file, then copy it into the existing
  // bridge-owned sandbox. Older/injected callers still use the directory scan.
  if (actualFile) {
    let stat;
    try { stat = fs.lstatSync(actualFile); } catch { stat = null; }
    if (!stat || !stat.isFile() || stat.isSymbolicLink() || /\.crdownload$/i.test(actualFile)) actualFile = null;
  }
  if (!actualFile) {
    const names = fs.readdirSync(state.downloadDir).filter((name) => !/\.crdownload$/i.test(name));
    const newNames = names.filter((name) => !state.beforeFiles.has(name));
    let actualName = newNames.includes(suggested) ? suggested : null;
    if (!actualName && newNames.length) {
      actualName = newNames.map((name) => {
        const file = downloads.resolveDownloadedFile(state.downloadDir, name);
        let mtimeMs = 0; try { mtimeMs = fs.statSync(file).mtimeMs; } catch {}
        return { name, mtimeMs };
      }).sort((a, b) => b.mtimeMs - a.mtimeMs)[0].name;
    }
    actualFile = downloads.resolveDownloadedFile(state.downloadDir, actualName || suggested);
  }
  if (!fs.existsSync(actualFile)) {
    const error = new Error("completed download file is missing: " + suggested);
    error.code = "DOWNLOAD_NOT_FOUND";
    throw error;
  }

  const storedFilename = downloads.dedupName(suggested, (candidate) => {
    const candidateFile = downloads.resolveDownloadedFile(state.downloadDir, candidate);
    return candidateFile !== actualFile && fs.existsSync(candidateFile);
  });
  const sandboxPath = downloads.resolveDownloadedFile(state.downloadDir, storedFilename);
  if (path.resolve(sandboxPath) !== path.resolve(actualFile)) fs.copyFileSync(actualFile, sandboxPath, fs.constants.COPYFILE_EXCL);
  return { sandboxPath, sourceFilename: suggested, storedFilename };
}

function downloadSession(p, tabId) {
  const supplied = p.session && typeof p.session === 'object' ? p.session : p;
  return { sessionId: supplied.sessionId || bridgeSessionOfTab.get(tabId) || 'default', tabId };
}

function finishDownload(observed, state, p, method, startedAt) {
  if (observed && observed.ok === false) return auditReturnedReceipts(observed);
  observed = auditReturnedReceipts(observed || {});
  const located = locateDownloadedFile(state, observed);
  const receipt = bridgeReceipt(method, p, startedAt, 'A', true);
  const artifact = downloads.buildArtifactHandle({
    guid: observed.guid || crypto.randomUUID(),
    sandboxPath: located.sandboxPath,
    sourceFilename: located.sourceFilename,
    storedFilename: located.storedFilename,
    sourceURL: observed.sourceURL,
    session: downloadSession(p, state.tabId),
    receiptRef: receipt.actionId,
    ts: Date.now(),
  });
  downloads.appendArtifact(artifact);
  return { ok: true, artifact, receipt };
}

function beginBridgeDownload(p, timeout) {
  const tabId = p.tabId;
  if (armedDownloads.has(tabId)) {
    const error = new Error('a download is already armed for this tab');
    error.code = 'DOWNLOAD_IN_PROGRESS';
    throw error;
  }
  const downloadDir = downloads.resolveDownloadDir(p.dir);
  const waitMs = Math.max(1, Math.min(Number(p.timeoutMs || p.timeout) || 30000, 600000));
  const state = { tabId, downloadDir, waitMs, beforeFiles: downloadDirectorySnapshot(downloadDir), armedAt: Date.now(), settled: false };
  armedDownloads.set(tabId, state);
  state.pending = call('awaitDownload', {
    tabId, timeoutMs: waitMs,
    session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId,
  }, Math.max(Number(timeout) || 0, waitMs + 2000)).catch((error) => {
    if (error && error.code === 'RPC_TIMEOUT') error.code = 'DOWNLOAD_TIMEOUT';
    throw error;
  });
  // armDownload returns before this promise normally settles. Record early setup
  // failures and attach a rejection handler so the bridge can safely hold it until
  // waitDownload arrives.
  state.pending.then((observed) => {
    state.settled = true;
    state.observed = observed;
  }, (error) => {
    state.settled = true;
    state.error = error;
  });
  return state;
}

async function waitForBridgeDownloadArm(state) {
  await new Promise((resolve) => setTimeout(resolve, DOWNLOAD_ARM_DELAY_MS));
  if (!state.settled) return null;
  if (state.error) {
    if (armedDownloads.get(state.tabId) === state) armedDownloads.delete(state.tabId);
    throw state.error;
  }
  if (state.observed && state.observed.ok === false) {
    if (armedDownloads.get(state.tabId) === state) armedDownloads.delete(state.tabId);
    return auditReturnedReceipts(state.observed);
  }
  return null;
}

async function armBridgeDownload(p, timeout) {
  const state = beginBridgeDownload(p, timeout);
  const earlyFailure = await waitForBridgeDownloadArm(state);
  return earlyFailure || { armed: true };
}

async function waitBridgeDownload(p, timeout, method, startedAt) {
  const state = armedDownloads.get(p.tabId);
  if (!state) {
    const error = new Error('no download is armed for this tab');
    error.code = 'DOWNLOAD_NOT_ARMED';
    throw error;
  }
  let observed;
  try {
    observed = await state.pending;
  } finally {
    if (armedDownloads.get(p.tabId) === state) armedDownloads.delete(p.tabId);
  }
  return finishDownload(observed, state, p, method, startedAt);
}

async function cancelBridgeDownload(state, p) {
  try {
    await call('awaitDownload', {
      tabId: p.tabId, cancelOnly: true,
      session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId,
    }, 5000);
  } catch {}
  if (armedDownloads.get(p.tabId) === state) armedDownloads.delete(p.tabId);
}

async function triggerDownload(p, timeout) {
  const trigger = p.trigger;
  if (!trigger) return { ok: true };
  const shared = { tabId: p.tabId, session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId };
  if (trigger.selector) return call('trustedClick', { ...shared, selector: trigger.selector, nth: trigger.nth }, timeout);
  if (trigger.text) return call('clickText', { ...shared, text: trigger.text }, timeout);
  const xy = Array.isArray(trigger.xy) ? trigger.xy : [trigger.x, trigger.y];
  if (typeof xy[0] === 'number' && typeof xy[1] === 'number') return call('trustedClick', { ...shared, x: xy[0], y: xy[1] }, timeout);
  const error = new Error('download trigger requires selector, text, or x/y');
  error.code = 'BAD_REQUEST';
  throw error;
}

function flowJobPath(jobId) {
  const id = String(jobId || '');
  if (!/^job-[a-zA-Z0-9_.-]+$/.test(id)) throw new Error('invalid flow job id');
  return path.join(JOBS_DIR, id + '.job.json');
}
function flowIdempotencyScope(flow, key) {
  return crypto.createHash('sha256').update(JSON.stringify([String(flow || ''), String(key || '')])).digest('hex');
}
function persistFlowJob(job) {
  fs.mkdirSync(JOBS_DIR, { recursive: true });
  const file = flowJobPath(job.jobId);
  const tmp = file + '.tmp-' + process.pid + '-' + Math.random().toString(36).slice(2);
  if (job.idempotencyKey && !job.idempotencyHash) job.idempotencyHash = flowIdempotencyScope(job.flow, job.idempotencyKey);
  // C2 — the job's logical flow name is caller text; the record correlates by digest.
  // flowJobs below keeps the real name in memory, so lookup and idempotency are unaffected.
  if (!job.flowDigest) job.flowDigest = flowDigest(job.flow);
  const diskJob = experience.redactBeforePersist(job, 'flow-job');
  fs.writeFileSync(tmp, JSON.stringify(diskJob, null, 2));
  fs.renameSync(tmp, file);
  flowJobs.set(job.jobId, job);
  if (job.idempotencyKey) {
    const scope = job.idempotencyHash || flowIdempotencyScope(job.flow, job.idempotencyKey);
    if (!flowJobsByIdempotencyScope.has(scope)) flowJobsByIdempotencyScope.set(scope, job.jobId);
  }
  return job;
}
function checkpointFlowJob(job, out, completedStep, phase, extra = {}) {
  const previous = job.checkpoint || {};
  const completedSteps = Array.isArray(previous.completedSteps) ? previous.completedSteps.slice() : [];
  if (completedStep && !completedSteps.includes(completedStep)) completedSteps.push(completedStep);
  job.checkpoint = Object.assign({}, previous, extra, {
    phase,
    completedStep: completedStep || previous.completedStep || null,
    completedSteps,
    updatedAt: new Date().toISOString(),
  });
  if (out) job.result = out;
  return persistFlowJob(job);
}
function finishFlowJob(job, status, out, error, reason) {
  job.status = status;
  job.finishedAt = Date.now();
  if (out) job.result = out;
  if (error) job.error = String(error);
  if (reason) job.reason = reason;
  checkpointFlowJob(job, out, 'finish', status, { terminal: true });
}
function restoreFlowJobs() {
  if (!fs.existsSync(JOBS_DIR)) return;
  const records = [];
  for (const name of fs.readdirSync(JOBS_DIR)) {
    if (!name.endsWith('.job.json')) continue;
    try {
      const record = JSON.parse(fs.readFileSync(path.join(JOBS_DIR, name), 'utf8'));
      if (record && record.jobId) records.push(record);
    } catch {}
  }
  records.sort((a, b) => (Number(a.startedAt) || 0) - (Number(b.startedAt) || 0));
  for (const job of records) {
    if (job.status === 'running') {
      const checkpoint = job.checkpoint || {};
      const mayHaveSubmitted = checkpoint.submitMayHaveFired === true;
      job.status = mayHaveSubmitted ? 'unknown-safe' : 'error';
      job.reason = mayHaveSubmitted ? 'restart-during-submit' : 'restart-before-submit';
      job.recoveredAt = new Date().toISOString();
      job.finishedAt = Date.now();
      checkpointFlowJob(job, job.result, 'recovery', job.status, { terminal: true, recoveredFrom: checkpoint.phase || 'unknown' });
    } else persistFlowJob(job);
  }
}
function flowStartResult(job, deduplicated = false) {
  return {
    jobId: job.jobId,
    status: job.status,
    flow: job.flow,
    budgetMs: job.budgetMs,
    polling: !!job.polling,
    idempotencyKey: job.idempotencyKey || null,
    deduplicated,
  };
}
async function executeFlowJob(job, context) {
  const { p, doParams, budget, awaitSelector, clickSelector, generatingSelector, pollMs } = context;
  const out = { activated: null, submitted: false, generating: null, awaited: null, clicked: null, awaitSelector, clickSelector };
  try {
    try { const act = await call('setActiveTab', { tabId: p.tabId }); out.activated = !!(act && act.ok !== false); }
    catch (e) { out.activated = false; out.activateError = String(e && e.message || e); }
    checkpointFlowJob(job, out, 'activate', 'activated', { activated: out.activated });
    await new Promise((resolve) => setTimeout(resolve, 900));

    // Persist the point-of-no-return BEFORE sending submit. A hard restart from
    // here is intentionally unknown-safe; the bridge never retries it silently.
    checkpointFlowJob(job, out, null, 'submitting', { submitMayHaveFired: true, submitStartedAt: new Date().toISOString() });
    const sub = await call('do', doParams, 45000);
    out.submitted = true;
    out.submitSteps = (sub && sub.results || []).map((result) => result.step);
    checkpointFlowJob(job, out, 'submit', 'submitted', { submitCompleted: true, submitCompletedAt: new Date().toISOString() });

    if (awaitSelector) {
      if (generatingSelector) {
        try {
          const generating = await call('do', { tabId: p.tabId, steps: [{ waitFor: { selector: generatingSelector, timeoutMs: 15000 } }] }, 20000);
          out.generating = !!(generating && generating.results && generating.results[0] && generating.results[0].ok);
        } catch (e) { out.generating = false; }
        checkpointFlowJob(job, out, 'generating-check', 'generating-checked', { generating: out.generating });
        if (out.generating === false) {
          out.awaited = false;
          out.note = 'submit not confirmed (no generating state within 15s) — review before starting a new idempotency key';
          finishFlowJob(job, 'done', out);
          return;
        }
      }

      const deadline = Date.now() + budget;
      let pollAttempts = 0;
      while (Date.now() < deadline) {
        pollAttempts += 1;
        try {
          const check = await call('do', { tabId: p.tabId, steps: [{ assert: { selector: awaitSelector } }] }, 10000);
          if (check && check.asserts && check.asserts[0] && check.asserts[0].ok) { out.awaited = true; break; }
        } catch (e) { /* keep polling through transient errors */ }
        checkpointFlowJob(job, out, null, 'awaiting', { pollAttempts });
        await new Promise((resolve) => setTimeout(resolve, pollMs));
      }
      if (out.awaited !== true) out.awaited = false;
      checkpointFlowJob(job, out, 'await', 'awaited', { pollAttempts, awaited: out.awaited });
      if (out.awaited && clickSelector) {
        const click = await call('do', { tabId: p.tabId, steps: [{ clickSelector }] }, 20000);
        out.clicked = !!(click && click.results && click.results[0] && click.results[0].ok);
        checkpointFlowJob(job, out, 'click', 'clicked', { clicked: out.clicked });
      }
    }
    finishFlowJob(job, 'done', out);
  } catch (e) {
    const checkpoint = job.checkpoint || {};
    const uncertain = checkpoint.submitMayHaveFired === true && checkpoint.submitCompleted !== true;
    finishFlowJob(job, uncertain ? 'unknown-safe' : 'error', out, e && e.message || e,
      uncertain ? 'submit-outcome-unknown' : 'flow-error');
  }
}
function startFlowJob(p) {
  const idempotencyKey = p.idempotencyKey == null ? null : String(p.idempotencyKey).trim();
  const idempotencyScope = idempotencyKey ? flowIdempotencyScope(p.name, idempotencyKey) : null;
  if (idempotencyScope && flowJobsByIdempotencyScope.has(idempotencyScope)) {
    const original = flowJobs.get(flowJobsByIdempotencyScope.get(idempotencyScope));
    if (original) return flowStartResult(original, true);
  }

  const flow = loadFlow(p.name);
  const vars = Object.assign({}, flow.defaults || {}, p.params || {});
  const steps = substitute(flow.steps, vars);
  const doParams = Object.assign({}, flow.doOpts || {}, { tabId: p.tabId, steps, session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId });
  if (p.snapshot != null) doParams.snapshot = p.snapshot;
  const budget = Math.max(1000, Math.min(Number(p.timeoutMs || (flow.doOpts && flow.doOpts.timeout) || 180000), 600000));
  const awaitSelector = p.awaitSelector || (flow.doOpts && flow.doOpts.awaitSelector) || null;
  const clickSelector = p.clickSelector || (flow.doOpts && flow.doOpts.clickSelector) || null;
  const generatingSelector = p.generatingSelector || (flow.doOpts && flow.doOpts.generatingSelector) || null;
  const pollMs = Math.max(1500, Number(p.pollMs || (flow.doOpts && flow.doOpts.pollMs) || 4000));
  const jobId = 'job-' + (flowJobSeq++) + '-' + Date.now() + '-' + crypto.randomBytes(3).toString('hex');
  const job = {
    jobId, id: jobId, status: 'running', flow: p.name, startedAt: Date.now(),
    idempotencyKey: idempotencyKey || null, idempotencyHash: idempotencyScope, budgetMs: budget, polling: !!awaitSelector,
    checkpoint: { phase: 'prepared', completedStep: null, completedSteps: [], submitMayHaveFired: false, updatedAt: new Date().toISOString() },
  };
  persistFlowJob(job); // durable intent exists before the background worker can submit
  void executeFlowJob(job, { p, doParams, budget, awaitSelector, clickSelector, generatingSelector, pollMs });
  return flowStartResult(job);
}

restoreFlowJobs();

function rpcRequestRejection(req) {
  const contentType = String(req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') return 'POST /rpc requires Content-Type: application/json';

  const rawOrigin = req.headers.origin;
  if (rawOrigin != null) {
    const origin = String(rawOrigin).trim();
    let local = origin === 'null';
    if (!local) {
      try {
        const parsed = new URL(origin);
        const host = parsed.hostname.toLowerCase();
        local = parsed.origin === origin && (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
          (host === 'localhost' || host === '127.0.0.1' || host === '[::1]');
      } catch {}
    }
    if (!local) return 'POST /rpc refuses non-localhost Origin requests';
  }

  if (String(req.headers['sec-fetch-site'] || '').trim().toLowerCase() === 'cross-site') {
    return 'POST /rpc refuses Sec-Fetch-Site: cross-site';
  }
  return null;
}

// D2 (Team QA public v1) — pairing without pasting a token. The extension's options page asks POST /pair; the bridge
// answers only a request whose Origin is a known Dragon extension (chrome-extension://<id>: a web page cannot send that
// Origin, and another extension cannot claim this id), and only after the person allows it once in a macOS dialog.
// The reply carries the token and no CORS header, so nothing but that extension page can read it. One pairing request
// is open at a time. DRAGON_PAIR_CONFIRM=allow|deny answers the dialog for tests and headless runs.
const PAIR_EXTENSION_IDS = new Set(['dmgoldioklileddehbjpbfacojckfkjo', ...String(process.env.DRAGON_PAIR_EXTENSION_IDS || '').split(',').map((x) => x.trim()).filter((x) => /^[a-p]{32}$/.test(x))]);
let pairingOpen = false;
function pairOrigin(req) {
  const m = /^chrome-extension:\/\/([a-p]{32})$/.exec(String(req.headers.origin || '').trim());
  return m && PAIR_EXTENSION_IDS.has(m[1]) ? m[1] : null;
}
function confirmPairing(id) {
  const preset = String(process.env.DRAGON_PAIR_CONFIRM || '').trim().toLowerCase();
  if (preset === 'allow' || preset === 'deny') return Promise.resolve(preset === 'allow');
  if (process.platform !== 'darwin') return Promise.resolve(false);
  const script = 'display dialog "The Dragon Browser extension (' + id + ') asks to connect to the Dragon runtime on this Mac. Allow it?" '
    + 'buttons {"Deny", "Allow"} default button "Allow" cancel button "Deny" with title "Dragon Browser" giving up after 60';
  return new Promise((resolve) => {
    cp.execFile('/usr/bin/osascript', ['-e', script], { timeout: 65000 }, (error, stdout) => {
      resolve(!error && /button returned:Allow/.test(String(stdout)) && !/gave up:true/.test(String(stdout)));
    });
  });
}

function rpcError(json, error, extra = {}) {
  const code = error && /^[A-Z][A-Z0-9_]+$/.test(String(error.code || '')) ? String(error.code) : 'INTERNAL';
  const status = code === 'PATH_OUTSIDE_ROOT' || code === 'DOWNLOAD_PATH_INVALID' ? 400
    : code === 'CONFIRMATION_REQUIRED' || code === 'DOWNLOAD_CANCELED' ? 409
    : code === 'DOWNLOAD_TIMEOUT' || code === 'RPC_TIMEOUT' ? 504
    : code === 'RECORDING_STOP_UNACKNOWLEDGED' ? 503 : 500;
  return json(status, {
    ok: false, error: String(error && error.message || error), ...extra,
    code, ...taxonomy.describe(code, extra),
  });
}

function rpcErrorBody(code, error, extra) {
  return { ok: false, error: String(error), ...(extra || {}), code, ...taxonomy.describe(code, extra) };
}

// The passive reads a build-identity check makes (getPageIdentity, getNetwork {summary:true}, getTabInfo), as the
// /rpc path makes them: the same extension call, receipt audit, session observation and evidence envelope.
async function passiveIdentityRead(m, p, timeout) {
  if (m === 'getPageIdentity') {
    const { maxLength, ...rest } = p;
    const raw = auditReturnedReceipts(await call('getPageHtml', { ...rest, maxLength: qaIdentity.MAX_HTML_CHARS }, timeout));
    observeSessionSecurity('getPageHtml', rest, raw);
    if (raw && typeof raw === 'object' && (raw.ok === false || raw.code)) return enrichErrorObjects(raw);
    return attachEvidence(m, p, qaIdentity.pageIdentity(raw));
  }
  if (m === 'getNetwork' && p.summary === true) {
    const { summary, maxBytes, ...rest } = p;
    const raw = auditReturnedReceipts(await call('getNetwork', { ...rest, maxBytes: qaIdentity.NETWORK_SUMMARY_BYTES }, timeout));
    observeSessionSecurity('getNetwork', rest, raw);
    if (raw && typeof raw === 'object' && (raw.ok === false || raw.code)) return enrichErrorObjects(raw);
    return attachEvidence(m, p, qaIdentity.networkSummary(raw));
  }
  const raw = auditReturnedReceipts(await call(m, p, timeout));
  observeSessionSecurity(m, p, raw);
  return attachEvidence(m, p, raw);
}

const PROVE_IDENTITY_READS = [['page', 'getPageIdentity', {}], ['network', 'getNetwork', { summary: true }], ['tab', 'getTabInfo', {}]];
const failedRead = (r) => !r || typeof r !== 'object' || r.ok === false || !!r.code;

// G3: openTab, then the three identity reads on the new tab, each with its own call and answer time. A read that
// fails ends the sequence (identity.ok false, the failed read kept); the opened tab is answered either way.
async function openTabProvingIdentity(p, timeout) {
  const { proveIdentity, ...openParams } = p;
  const opened = auditReturnedReceipts(await call('openTab', openParams, timeout));
  observeSessionSecurity('openTab', openParams, opened);
  const result = attachEvidence('openTab', openParams, opened);
  if (failedRead(opened) || !Number.isInteger(opened.tabId)) return enrichErrorObjects(result);
  const tabParams = {};
  for (const key of ['sessionId', 'nonce', 'browserInstanceId']) if (typeof p[key] === 'string' && p[key]) tabParams[key] = p[key];
  tabParams.tabId = opened.tabId;
  const identity = { ok: false };
  try {
    const settled = await call('settle', { ...tabParams }, timeout);
    identity.settle = settled && typeof settled === 'object'
      ? { settled: settled.settled === true, waitedMs: settled.waitedMs, ...(settled.timedOut ? { timedOut: true } : {}) }
      : { settled: false };
  } catch (e) { identity.settle = { settled: false, error: String(e && e.message || e) }; }
  for (const [key, method, extra] of PROVE_IDENTITY_READS) {
    const params = { ...tabParams, ...extra };
    const startedAt = Date.now();
    let read;
    try { read = await passiveIdentityRead(method, params, timeout); }
    catch (e) { read = rpcErrorBody((e && e.code) || 'IDENTITY_READ_FAILED', (e && e.message) || e); }
    const answeredAt = Date.now();
    const envelope = attachRpcEnvelope({ ok: true, result: read }, startedAt, answeredAt);
    identity[key] = { method, params, result: envelope.result, called_at: new Date(startedAt).toISOString(), answered_at: new Date(answeredAt).toISOString() };
    if (failedRead(read)) return Object.assign(result, { identity });
  }
  identity.ok = true;
  return Object.assign(result, { identity });
}

// ── one HTTP server: GET / · GET /status · POST /rpc · WS upgrade ────────────
const v2Runtime = createV2Runtime({
  port: PORT,
  experience,
  flowReuse,
  invokeInternalRpc: async (method, params) => {
    const p = params || {};
    const handled = await v2Runtime.handleRpc(method, p, {});
    if (handled !== undefined) return handled;
    // Route Lane B (or headless fallback when extension WS isn't attached) directly to Lane B Chrome CDP
    if (p.lane === 'B' || !ws) {
      const normalized = method === 'executeJs' && p.script && !p.code ? { ...p, code: p.script } : p;
      return await laneRouter.handle(method, { ...normalized, lane: 'B' }, 30000);
    }
    return call(method, p, 30000);
  },
});

const server = http.createServer((req, res) => {
  const url = (req.url || '').split('?')[0];
  // durMs starts when the HTTP RPC is accepted; the single serialization funnel
  // below attaches B1b telemetry to every RPC result (local, Lane B, extension)
  // before it is written, without touching the closed receipt/evidence schemas.
  const rpcAcceptedAt = Date.now();
  let rpcMethod = null;
  let rpcParams = null;
  const json = (code, obj) => {
    // 1.11.1: advice only, next to `result` (executeJs keeps its raw value); see usage-hints.cjs.
    if (code === 200 && rpcMethod && obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, 'result')) {
      const hints = usageHints.observe(rpcMethod, rpcParams, obj);
      if (hints.length) obj.hints = hints;
    }
    const payload = (obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, 'result'))
      ? attachRpcEnvelope(obj, rpcAcceptedAt, Date.now(), { rawResult: rpcMethod === 'executeJs' })
      : obj;
    // 1.9 FR-M5.3: per-lane latency, local only (method, lane, ms, ok; never page content).
    if (rpcMethod) laneTelemetry.record(rpcMethod, obj && obj.result !== undefined ? obj.result : obj, Date.now() - rpcAcceptedAt);
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(payload));
  };
  if (req.method === 'GET' && url === '/') { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('Dragon Browser — WS bridge + HTTP /rpc. extension=' + (ws ? 'connected' : 'none') + '\n'); return; }
  if (req.method === 'GET' && url === '/status') {
    // versionMatch stays null until an extension registers; then it is the exact
    // equality of the running release version and the connected extension version.
    const extVer = extensionInfo && typeof extensionInfo.version === 'string' ? extensionInfo.version : null;
    const versionMatch = extVer == null ? null : extVer === BRIDGE_VERSION;
    return json(200, { ok: true, ready: !!ws, extension: extensionInfo, bridgeVersion: BRIDGE_VERSION, bridgeBuild: BRIDGE_BUILD, versionMatch, destructivePolicy: dangerCore.destructivePolicy, maskMode: DEFAULT_MASK_MODE });
  }
  if (req.method === 'GET' && url === '/skills') { try { const html = fs.readFileSync(path.join(__dirname, 'skills.html'), 'utf8'); res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); res.end(html); } catch (e) { res.writeHead(500); res.end('skills.html missing'); } return; }
  if (url.startsWith('/.well-known/oauth-') || url.startsWith('/oauth/') || url === '/mcp' || url === '/console' || url.startsWith('/handoff/')) {
    v2Runtime.handleHttp(req, res).then((handled) => {
      if (!handled && !res.writableEnded) { res.writeHead(404); res.end('not found'); }
    }, (e) => {
      if (!res.writableEnded) json(500, rpcErrorBody('V2_HTTP_ERROR', String((e && e.message) || e)));
    });
    return;
  }
  if (req.method === 'POST' && url === '/pair') {
    req.resume();
    const id = pairOrigin(req);
    if (!id) return json(403, rpcErrorBody('FORBIDDEN_ORIGIN', 'POST /pair answers only the Dragon Browser extension'));
    if (pairingOpen) return json(409, rpcErrorBody('PAIRING_PENDING', 'a pairing request is already waiting for the person to answer'));
    pairingOpen = true;
    confirmPairing(id).then((allowed) => {
      pairingOpen = false;
      if (!allowed) return json(403, rpcErrorBody('PAIRING_DENIED', 'the pairing was not allowed on this Mac'));
      console.log('[dragon-browser] paired extension ' + id);
      return json(200, { ok: true, token: RPC_AUTH.token });
    }, () => { pairingOpen = false; return json(403, rpcErrorBody('PAIRING_DENIED', 'the pairing could not be confirmed')); });
    return;
  }
  if (req.method === 'POST' && url === '/rpc') {
    // 1.9 M2: the extension's own options page (a paired Dragon extension id) may call the phone-setup
    // methods only — still with the bearer token. Every other /rpc keeps the localhost-origin rule.
    const extensionPage = pairOrigin(req);
    const rejection = extensionPage ? null : rpcRequestRejection(req);
    if (rejection) { req.resume(); return json(403, rpcErrorBody('FORBIDDEN_ORIGIN', rejection)); }
    if (!bearerAuthorized(req)) { req.resume(); return json(401, rpcErrorBody('UNAUTHORIZED', 'missing or invalid bearer token')); }
    let b = ''; req.on('data', (c) => { b += c; if (b.length > 5e7) req.destroy(); });
    req.on('end', async () => {
      let body = {}; try { body = JSON.parse(b || '{}'); } catch {}
      const m = body.method; let p = body.params || {}; const timeout = body.timeout || 40000;
      // 1.12: the MCP client's agent key (X-Dragon-Agent header) picks the caller's own Lane B tab; it never reaches the extension.
      const agentHeader = req.headers['x-dragon-agent'];
      const rpcAgent = typeof agentHeader === 'string' && agentHeader ? agentHeader.replace(/[^\w.-]/g, '').slice(0, 120) || null : null;
      if (!m) return json(400, rpcErrorBody('BAD_REQUEST', 'missing method'));
      if (extensionPage && !/^device\.(doctor|setup|setupStatus|list|get)$/.test(String(m))) return json(403, rpcErrorBody('FORBIDDEN_ORIGIN', 'the extension page may call only device.doctor, device.setup, device.setupStatus, device.list and device.get'));
      rpcMethod = m;
      rpcParams = p;
      if (p && Number.isInteger(p.tabId)) tabJanitor.touch(p.tabId);
      // 1.9.1: the operator's focus policy, before anything reaches the extension or a lane.
      if (m === 'setFocusMode' || m === 'positionWindow' || m === 'showTab' || m === 'setActiveTab') {
        let tabInSession = false;
        if (focusPolicy.needsTabLookup(m, p)) {
          try { const tabs = await call('listTabs', {}, 5000); const t = (Array.isArray(tabs) ? tabs : []).find((x) => x && x.tabId === p.tabId); tabInSession = !!(t && t.sessionId); } catch {}
        }
        const refused = focusPolicy.check(m, p, { tabInSession });
        if (refused) return json(200, { ok: true, result: refused });
      }
      // 1.9 M1: {device} is data, resolved here, so every lane-emu entry point applies the same profile.
      let pendingSessionDevice = null;
      if (m === 'session.create' && p.device != null) {
        const r = devices.resolve(p.device, { orientation: p.orientation, lane: p.lane });
        if (!r.ok) { const { ok: _ignored, ...why } = r; return json(200, { ok: true, result: { ok: false, ...why } }); }
        pendingSessionDevice = r.params; p = { ...p }; delete p.device; delete p.orientation; delete p.lane;
        // A real-phone lane is a session of its own in the bridge: boot the emulator/simulator now.
        if (pendingSessionDevice.lane !== 'emu') {
          const sid = p.sessionId || ('phone-' + crypto.randomBytes(4).toString('hex'));
          return json(200, { ok: true, result: await deviceLane.create(sid, pendingSessionDevice, { policy: p.policy, visible: p.visible === true, keep: p.keep === true, forbidSyntheticDOM: p.forbidSyntheticDOM === true, waitMs: Number(p.waitMs) || 0 }) });
        }
      }
      if (m === 'session.close') {
        const closingSid = p.sessionId || (p.session && p.session.sessionId);
        sessionDevices.delete(closingSid);
        // 1.12: the session's Lane B tabs close with it.
        try { await laneRouter.closeSession(closingSid); } catch {}
      }
      if (m === 'emulateViewport' || m === 'setViewport' || m === 'do') {
        const expanded = devices.expandParams(m, p);
        if (!expanded.ok) { const { ok: _ignored, ...why } = expanded; return json(200, { ok: true, result: { ok: false, ...why } }); }
        p = expanded.params;
      }
      let captureToFile = null;
      try {
        if ((m === 'captureTab' || m === 'screenshot') && p.toFile) captureToFile = containedPath(OUT_DIR, p.toFile);
      } catch (e) { return rpcError(json, e); }

      // 1.9 M3/M4: every call of a real-phone session is answered by its lane in the bridge.
      if (deviceLane.owns(p)) {
        try {
          let result = await deviceLane.handle(m === 'screenshot' ? 'captureTab' : m, p);
          // 1.11: phone receipts are kept in the audit folder too (consult 19/11), in their own file:
          // their shape is the phone lane's, not the web receipt schema.
          auditDeviceReceipts(result);
          // A phone screenshot is QA evidence like a Chrome one: same evidence envelope (contentHash, ref).
          if ((m === 'captureTab' || m === 'screenshot') && result && result.dataUrl) result = attachEvidence('captureTab', p, result);
          if ((m === 'captureTab' || m === 'screenshot') && captureToFile && result && result.dataUrl) {
            const w = writeDataUrlToFile(result.dataUrl, captureToFile); result = { ...result, savedTo: w.path, bytes: w.bytes, sha256: w.sha256 }; delete result.dataUrl;
          }
          return json(200, { ok: true, result });
        } catch (e) { return rpcError(json, e); }
      }
      // ── ④ flow management — handled locally, no extension needed ───────────
      try {
        // P1 (2026-06-27 CASE): self-describing capabilities. Any caller can learn Dragon's
        // FULL surface at runtime — `dragon_rpc {method:"help"}` (or POST /rpc {"method":"help"}).
        if ((m === 'help' || m === 'capabilities') && capabilities) return json(200, { ok: true, result: Object.assign({ r1a: capabilities.r1aSummary(), text: capabilities.text(), destructivePolicy: dangerCore.destructivePolicy }, capabilities.manifest()) });
        if (m === 'saveFlow') {
          let site = p.site;
          if (!site && !flowReuse.siteFromSteps(p.steps) && p.tabId != null) {
            try { const info = await call('getTabInfo', { tabId: p.tabId, session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId }, 5000); site = info && info.url; } catch {}
          }
          return json(200, { ok: true, result: saveFlow({ ...p, site }) });
        }
        if (m === 'findFlows') return json(200, { ok: true, result: findFlows(p) });
        if (m === 'telemetry.summary') return json(200, { ok: true, result: laneTelemetry.summary(p) });
        // 1.12: run the tab cleanup now (it also runs by itself every 2 minutes / 30 seconds on Lane B).
        if (m === 'tabs.sweep') {
          const closed = await tabJanitor.sweep();
          try { laneRouter._janitor(); } catch {}
          return json(200, { ok: true, result: { closed, laneB: [...laneRouter._tabs().values()].map((t) => ({ tabId: t.tabId, session: t.key, idleMs: Date.now() - t.lastUsed })) } });
        }
        if (m === 'device.list') return json(200, { ok: true, result: devices.list(p) });
        if (m === 'device.get') return json(200, { ok: true, result: devices.get(p.id || p.device) });
        if (m === 'device.doctor') return json(200, { ok: true, result: p.lane ? { ok: true, root: deviceSetup.ROOT(), lane: deviceSetup.laneDoctor(p.lane) } : deviceSetup.doctor() });
        if (m === 'device.setup') return json(200, { ok: true, result: deviceSetup.startSetup(p) });
        if (m === 'device.setupStatus') return json(200, { ok: true, result: { ok: true, job: deviceSetup.readJob() } });
        if (m === 'helpers.define') {
          try { return json(200, { ok: true, result: helperRegistry.define(p) }); }
          catch (e) { return json(200, { ok: true, result: rpcErrorBody(e.code || 'HELPER_INVALID', e.message) }); }
        }
        if (m === 'saveSkill') return json(200, { ok: true, result: experience.saveSkill(p) });
        if (m === 'listSkills') return json(200, { ok: true, result: experience.listDetailed() });
        if (m === 'listVersions') return json(200, { ok: true, result: experience.listVersions(p.id) });
        if (m === 'rollbackSkill') return json(200, { ok: true, result: experience.rollbackSkill(p.id, p.toVersion) });
        if (m === 'promoteSkill') return json(200, { ok: true, result: experience.promoteSkill(p.id) });
        if (m === 'promoteScope') return json(200, { ok: true, result: experience.promoteScope(p.id, { approvedBy: p.approvedBy }) });
        if (m === 'retireSkill') return json(200, { ok: true, result: experience.retireSkill(p.id, p.reason) });
        if (m === 'exportSkill') return json(200, { ok: true, result: experience.exportSkill(p.id) });
        if (m === 'importSkill') return json(200, { ok: true, result: experience.importSkill(p.bundle, { scope: p.scope }) });
        if (m === 'deleteSkill') return json(200, { ok: true, result: experience.deleteSkill(p.id) });
        if (m === 'clearLearned') return json(200, { ok: true, result: experience.clearLearned() });
        if (m === 'findSkills') return json(200, { ok: true, result: experience.findSkills(p) });
        // C1 + C3: experience.cjs derives BOTH the replay guard and the danger gate from the
        // stored skill, and C3.1 adds the dispatch identity itself, so all three are written
        // last — a caller-supplied replayGuard, dangerGate or dispatchKind
        // in p can never reach a saved-skill replay. `resume` is the caller's continuation
        // request; Lane B validates and consumes it, it does not authorize anything.
        if (m === 'runSkill') { const startedAt = Date.now(); const result = await experience.runSkill(p.id, p.params || {}, (steps, ctx) => laneRouter.handle('do', { _agent: rpcAgent, ...withLiveSecurity(p), steps, lane: 'B', replayGuard: (ctx && ctx.replayGuard) || { enabled: true, anchors: [] }, dangerGate: (ctx && ctx.dangerGate) || null, resume: p.resume, dispatchKind: 'runSkill' }), { confirmedBy: p.confirmedBy, resume: p.resume }); observeSessionSecurity(m, p, result, 'B'); return json(200, { ok: true, result: enrichErrorObjects(attachBridgeReceipt(result, m, p, startedAt, 'B')), lane: 'B' }); }
        if (m === 'runMatch') { const startedAt = Date.now(); const result = await experience.runMatch(p.url, p.params || {}, (steps, ctx) => laneRouter.handle('do', { _agent: rpcAgent, ...withLiveSecurity(p), steps, lane: 'B', replayGuard: (ctx && ctx.replayGuard) || { enabled: true, anchors: [] }, dangerGate: (ctx && ctx.dangerGate) || null, resume: p.resume, dispatchKind: 'runMatch' }), { confirmedBy: p.confirmedBy, resume: p.resume }); observeSessionSecurity(m, p, result, 'B'); return json(200, { ok: true, result: enrichErrorObjects(attachBridgeReceipt(result, m, p, startedAt, 'B')), lane: 'B' }); }
        if (m === 'consolidateSkills') return json(200, { ok: true, result: experience.consolidateSkills(p || {}) });
        // C4 archive plane. listArchived only reads the archive; restoreSkill is the
        // only way back out of it, and experience.cjs owns every rule — attribution,
        // conflict and not-found all fail closed there, so the bridge adds no policy
        // of its own and returns the module's verdict verbatim.
        if (m === 'listArchived') return json(200, { ok: true, result: experience.listArchived(p || {}) });
        if (m === 'restoreSkill') return json(200, { ok: true, result: experience.restoreSkill(p.id, { reason: p.reason, restoredBy: p.restoredBy }) });
        if (m === 'storageInfo') return json(200, { ok: true, result: experience.storageInfo({
          skills: experience.ROOT, flows: FLOWS_DIR, jobs: JOBS_DIR, recordings: REC_DIR,
          laneB: path.join(os.homedir(), '.dragon', 'lane-b'), skillArchive: experience.ARCHIVE_ROOT,
        }) });
        if (m === 'listFlows') return json(200, { ok: true, result: listFlows() });
        if (m === 'deleteFlow') return json(200, { ok: true, result: deleteFlow(p) });
        if (m === 'flowStart') { const startedAt = Date.now(); return json(200, { ok: true, result: attachBridgeReceipt(startFlowJob(p), m, p, startedAt, 'B') }); }
        if (m === 'flowPoll') { const j = flowJobs.get(p.jobId); if (!j) return json(404, rpcErrorBody('NOT_FOUND', 'unknown jobId: ' + p.jobId)); return json(200, { ok: true, result: j }); }
        if (m === 'assembleRecording') return json(200, { ok: true, result: await assembleRecording(p) });
        if (m === 'listRecordings') return json(200, { ok: true, result: listRecordings() });
        if (m === 'getArtifact') return json(200, { ok: true, result: downloads.getArtifact(p.guid) });
        // 2.0 Autonomous Web OS RPCs (v2.*, reflex.*, shield.*, teach.*, xray.*, webmcp.*, router.*, auth.*, vault.*, dragon.task.*, handoff.*, workspace.*, watcher.*)
        const v2Result = await v2Runtime.handleRpc(m, p, { rpcAgent, call, laneRouter, sessionDevices });
        if (v2Result !== undefined) return json(200, { ok: true, result: v2Result });
      } catch (e) { return rpcError(json, e); }

      if (m === 'session.setPolicy' || m === 'session.create') {
        const supplied = p.session && typeof p.session === 'object' ? p.session : p;
        const sid = supplied.sessionId || bridgeSessionOfTab.get(p.tabId) || 'default'; const binding = bridgeSessionBindings.get(sid);
        if (binding && binding.policy && binding.policy.locked === true) {
          return json(200, { ok: true, result: { ok: false, code: 'POLICY_LOCKED', suggestedAction: 'close and recreate the session to change policy' } });
        }
      }

      if (m === 'session.acknowledge') {
        const sid = p.sessionId || 'default'; const circuit = bridgeSessionCircuits.get(sid);
        if (circuit && circuit.source === 'B' && p.actionId === circuit.actionId) {
          bridgeSessionCircuits.delete(sid);
          const startedAt = Date.now();
          return json(200, { ok: true, result: attachBridgeReceipt({ ok: true, sessionId: sid, actionId: p.actionId, audited: true, acknowledgedAt: Date.now() }, m, p, startedAt, 'B') });
        }
      }

      // P4 security boundary: neither Lane A nor Lane B ever receives a caller-
      // controlled path. Resolve every handle/path through the bridge allowlist
      // first, and fail the entire multi-file request if any element is unsafe.
      // The target is exactly one of `path`, `files` (an alias of `path`, the name
      // Playwright's setInputFiles uses) or `artifact`. A missing or malformed
      // target is UPLOAD_TARGET_INVALID and an unknown or expired handle keeps its
      // ARTIFACT_* code; only a well-formed path outside the allowlist is
      // UPLOAD_PATH_FORBIDDEN. Before, `files` was ignored and every such request
      // was refused as outside the allowlist: on 2026-10-28 a QA executor sent
      // `files` for a file inside an upload root and gave up on an import flow.
      if (m === 'uploadFile') {
        const startedAt = Date.now();
        const refuse = (code, error, extra) => json(200, { ok: true, result: enrichErrorObjects(
          attachBridgeReceipt({ ok: false, code, error, ...extra }, m, p, startedAt, p.lane === 'B' ? 'B' : 'A')) });
        const keys = ['path', 'files', 'artifact'].filter((key) => p[key] != null);
        if (keys.length !== 1) {
          return refuse('UPLOAD_TARGET_INVALID', keys.length === 0
            ? 'uploadFile needs a target: path (string or string[]; files is an alias) or artifact (guid or guid[])'
            : 'uploadFile takes exactly one target, got ' + keys.join(' and '));
        }
        const key = keys[0];
        const requested = p[key];
        const many = Array.isArray(requested);
        const items = many ? requested : [requested];
        const bad = items.findIndex((item) => typeof item !== 'string' || item === '');
        if (items.length === 0) return refuse('UPLOAD_TARGET_INVALID', key + ' is an empty list');
        if (bad >= 0) return refuse('UPLOAD_TARGET_INVALID', key + (many ? '[' + bad + ']' : '') + ' must be a non-empty string', many ? { index: bad } : {});
        const resolved = [];
        for (let index = 0; index < items.length; index++) {
          try {
            resolved.push(downloads.resolveUploadTarget(key === 'artifact' ? { artifact: items[index] } : { path: items[index] }));
          } catch (cause) {
            const code = cause && (cause.code === 'ARTIFACT_NOT_FOUND' || cause.code === 'ARTIFACT_STALE') ? cause.code : 'UPLOAD_PATH_FORBIDDEN';
            const error = code === 'ARTIFACT_NOT_FOUND' ? 'upload artifact handle is unknown'
              : code === 'ARTIFACT_STALE' ? 'upload artifact handle has expired or its file changed'
                : (process.env.DRAGON_UPLOAD_STRICT === '1' ? 'upload target is outside the configured allowlist' : 'upload target is not a readable file, or it holds keys or logins');
            return refuse(code, error, many ? { index } : {});
          }
        }
        p = { ...p, path: many ? resolved : resolved[0] };
        delete p.files;
        delete p.artifact;
      }

      // R1a: the forEach loops of a do or a frames.trial are expanded first (fix round 2), so the helper calls, the
      // destructive gate and the tab see the steps that really run; then the {call} steps become reads of the helper
      // this session defined (helpers.cjs).
      let helperUse = null, loopOrigin = null;
      if (m === 'do' || m === 'frames.trial') {
        try {
          if (m === 'do') {
            const loops = expandLoops(p.steps);
            if (loops.origin) { p = { ...p, steps: loops.steps }; loopOrigin = loops.origin; }
            const x = helperRegistry.expandSteps(p.steps, p); if (x.used.length) { p = { ...p, steps: x.steps }; helperUse = x.used; }
          } else {
            const setupLoops = expandLoops(p.setup), stepLoops = expandLoops(p.steps);
            const x = helperRegistry.expandTrial(p); p = x.params; helperUse = { ...x.used, loops: { setup: setupLoops.origin, steps: stepLoops.origin } };
          }
        } catch (e) { return json(200, { ok: true, result: rpcErrorBody(e.code || 'HELPER_INVALID', e.message) }); }
        if (m === 'do' && p.brief === true && p.snapshot === undefined) p = { ...p, snapshot: false };
      }
      const finishDo = (result) => { annotateHelperResults(result, helperUse); annotateLoopResults(result, loopOrigin, { brief: p.brief === true }); return p.brief === true ? briefDoResult(result) : result; };

      // Fix round 2 (E4): a frames.trial runs its setup and action through the extension's do engine, which has no
      // destructive gate of its own. Its steps are classified as a do's are; under the manual policy a destructive
      // trial is refused before anything reaches the tab (an atomic trial cannot pause for a human: run that step
      // through do, whose Lane-B gate hands it off).
      if (m === 'frames.trial') {
        const all = [...(Array.isArray(p.setup) ? p.setup : []), ...(Array.isArray(p.steps) ? p.steps : [])];
        const decision = dangerCore.decisionForSteps(all);
        if (decision.enforced) {
          let step = 0;
          while (step < all.length - 1 && dangerCore.classifySteps(all.slice(0, step + 1)) !== 'destructive') step += 1;
          return json(200, { ok: true, result: { ...rpcErrorBody('DESTRUCTIVE_HANDOFF_REQUIRED', 'a frames.trial cannot hand a destructive step to a human: it was refused before any input (run the step through do, whose gate hands it off)'),
            step, completed: false, destructivePolicy: decision } });
        }
      }

      if (m === 'do' && hasDoFiles(p.steps)) {
        const startedAt = Date.now();
        try { p = { ...p, steps: resolveDoFiles(p.steps) }; }
        catch (cause) {
          return json(200, { ok: true, result: enrichErrorObjects(attachBridgeReceipt({ ok: false, code: cause.code || 'UPLOAD_TARGET_INVALID', error: cause.message }, m, p, startedAt, p.lane === 'B' ? 'B' : 'A')) });
        }
      }
      // R1a on 1.6.11: a frames.trial runs its setup and action through the extension's do engine, which fills a file
      // chooser from filesResolved. Its steps get the do's treatment: files:[...] through the upload allowlist, and a
      // caller's own filesResolved dropped. A refusal reaches no tab.
      if (m === 'frames.trial' && (hasDoFiles(p.setup) || hasDoFiles(p.steps))) {
        try {
          p = { ...p, ...(Array.isArray(p.setup) ? { setup: resolveDoFiles(p.setup) } : {}), ...(Array.isArray(p.steps) ? { steps: resolveDoFiles(p.steps) } : {}) };
        } catch (cause) {
          return json(200, { ok: true, result: { ...rpcErrorBody(cause.code || 'UPLOAD_TARGET_INVALID', cause.message), completed: false } });
        }
      }
      if (m === 'do' && hasDoClipboardPaste(p.steps)) {
        const clipboardText = readClipboard();
        if (clipboardText == null) return rpcError(json, new Error('could not read OS clipboard (pbpaste/xclip/Get-Clipboard unavailable)'));
        p = { ...p, steps: materializeDoPastePolicies(p.steps, clipboardText) };
      }

      // ── Lane B router: restricted surfaces / silent flows bypass the extension ──
      try {
        const selectedLane = laneRouter.decideLane(m, { _agent: rpcAgent, ...p });
        let laneBClipboardText = null;
        if (selectedLane === 'B' && m === 'trustedType' && p.fidelity && p.fidelity.pastePolicy &&
            p.fidelity.pastePolicy.enabled === true && p.fidelity.pastePolicy.viaClipboard === true) {
          laneBClipboardText = readClipboard();
          if (laneBClipboardText == null) throw new Error('could not read OS clipboard (pbpaste/xclip/Get-Clipboard unavailable)');
          p = { ...p, text: laneBClipboardText };
        }
        // C3.1 one door: a raw `do` is the barest dispatch path to a destructive
        // step, so it gets an explicit route into the same Lane-B step gate that
        // runSkill/runMatch/runFlow use. `dispatchKind` is written last and any
        // caller-supplied `dangerGate` is dropped at the door, so substituting
        // `do` for `runSkill` is not a way around the gate.
        if (m === 'do') {
          // Preserve safe Lane-A compatibility, but a destructive sequence (or a
          // continuation that already owns a checkpoint) is forced through the
          // one Lane-B gate in manual mode. Advisory keeps the selected lane.
          // The classifier selects the executor; runSteps enforces manual policy.
          // A B3 challenge checkpoint resumes in the extension-owned tab. Only a
          // destructive continuation carries the manual-step claim that belongs to
          // the Lane-B danger gate; routing every checkpoint to Lane B loses the
          // challenged tab's live DOM and makes a safe resume impossible.
          const resumesDangerousStep = p.resume != null && p.resume.manualStepCompleted != null;
          const mustUseDangerGate = resumesDangerousStep || (dangerCore.enforcesHandoff() && dangerCore.classifySteps(p.steps) === 'destructive');
          if (selectedLane === 'B' || mustUseDangerGate) {
            const result = enrichErrorObjects(auditReturnedReceipts(
              await laneRouter.handle('do', { _agent: rpcAgent, ...withLiveSecurity(p), lane: 'B', dispatchKind: 'do', dangerGate: null }, timeout)));
            result.destructivePolicy = dangerCore.decisionForSteps(p.steps);
            observeSessionSecurity(m, p, result, 'B');
            return json(200, { ok: true, result: await attachReuseHint(finishDo(result), p), lane: 'B' });
          }
        }
        if (selectedLane === 'B') {
          const laneStartedAt = Date.now();
          let result = await laneRouter.handle(m, { _agent: rpcAgent, ...withLiveSecurity(p) }, timeout);
          if (m === 'navigate') attachReuse(result, (result && result.url) || p.url);
          if (laneBClipboardText != null) {
            result = result && typeof result === 'object' ? { ...result } : { ok: true };
            for (const key of ['beforeValue', 'afterClearValue', 'finalValue', 'requested', 'text', 'value']) delete result[key];
            result.pasted = laneBClipboardText.length;
            result.clipboard = { redacted: true, present: true, length: laneBClipboardText.length };
          }
          observeSessionSecurity(m, p, result, 'B');
          if (['executeJs', 'uploadFile', 'do'].includes(m) || classifyModality(m, null) !== null) {
            if (!result.receipt && m !== 'do') result = attachBridgeReceipt(result, m, p, laneStartedAt, 'B');
            else result = auditReturnedReceipts(result);
            result = enrichErrorObjects(result);
          }
          if (m === 'do') result = await attachReuseHint(finishDo(result), p);
          return json(200, { ok: true, result, lane: 'B' });
        }
      } catch (e) { return rpcError(json, e, { lane: 'B' }); }

      if (!ws) return json(503, rpcErrorBody('NO_EXTENSION', 'extension not connected — load/reload "Dragon Browser Helper" in Chrome'));

      try {
        if (m === 'trustedType' && p.fidelity && p.fidelity.pastePolicy &&
            p.fidelity.pastePolicy.enabled === true && p.fidelity.pastePolicy.viaClipboard === true) {
          const startedAt = Date.now();
          const result = await applyPastePolicy(p, timeout);
          return json(200, { ok: true, result: attachBridgeReceipt(result, m, p, startedAt, 'A') });
        }
        // ── screen recording: start/stop need the extension (debugger screencast) ──
        if (m === 'startRecording') {
          const id = newRecId();
          const dir = path.join(REC_DIR, id);
          fs.mkdirSync(dir, { recursive: true });
          const recMaskMode = resolveMaskMode(p, DEFAULT_MASK_MODE);
          const recording = recordings[id] = { dir, startedAt: Date.now(), frames: [], events: [], viewport: null, tabId: p.tabId, done: false,
            privacyRequired: recMaskMode !== 'off', maskMode: recMaskMode, revealTestData: p.revealTestData === true, rejectedFrames: 0, maskedRects: null, ingestErrors: 0, lastIngestError: null, nextFrameSeq: 0, lastFrameT: -1 };
          let startCleanup = null, startAttestation = null;
          try {
            startAttestation = await call('_recStart', {
              recId: id, tabId: p.tabId,
              // R1f: evidence:true is an evidence-sized recording (frames about 960 px wide, JPEG 60).
              quality: p.quality != null ? p.quality : (p.evidence === true ? 60 : undefined), everyNthFrame: p.everyNthFrame,
              maxWidth: p.maxWidth != null ? p.maxWidth : (p.evidence === true ? 960 : undefined), maxHeight: p.maxHeight,
              aspect: p.aspect, width: p.width, height: p.height, minFps: p.minFps, deviceScaleFactor: p.deviceScaleFactor, mobile: p.mobile,
              revealTestData: p.revealTestData === true,
              maskMode: recMaskMode,
            }, timeout);
            const firstFrameDeadline = Date.now() + 750;
            while (recording.frames.length === 0 && recording.ingestErrors === 0 && Date.now() < firstFrameDeadline) {
              await new Promise((resolve) => setTimeout(resolve, 25));
            }
            if (recording.frames.length === 0) {
              try { startCleanup = await call('_recStop', { tabId: p.tabId, recId: id }, Math.min(timeout, 5000)); } catch (error) { startCleanup = { ok: false, error: String((error && error.message) || error).slice(0, 160) }; }
              recording.done = true;
              const failure = { id, startedAt: recording.startedAt, durationMs: 0, viewport: recording.viewport, frameCount: 0, frames: [], events: recording.events,
                failure: { code: 'REC_INITIAL_FRAME_MISSING', ingestErrors: recording.ingestErrors, lastIngestError: recording.lastIngestError, cleanup: startCleanup } };
              fs.writeFileSync(path.join(dir, 'events.json'), JSON.stringify(failure, null, 2));
              const error = new Error('REC_INITIAL_FRAME_MISSING: no first frame persisted for ' + id + '; evidence kept at ' + dir);
              error.code = 'REC_INITIAL_FRAME_MISSING'; throw error;
            }
          } catch (error) {
            recording.done = true;
            if (!startCleanup) {
              try { startCleanup = await call('_recStop', { tabId: p.tabId, recId: id }, Math.min(timeout, 5000)); }
              catch (cleanupError) { startCleanup = { ok: false, error: String((cleanupError && cleanupError.message) || cleanupError).slice(0, 160) }; }
            }
            const startCode = String(error && error.code || 'REC_START_FAILED');
            if (!fs.existsSync(path.join(dir, 'events.json'))) {
              const failure = { id, startedAt: recording.startedAt, durationMs: 0, viewport: recording.viewport, frameCount: recording.frames.length, frames: recording.frames, events: recording.events,
                failure: { code: startCode, error: String((error && error.message) || error).slice(0, 240), ingestErrors: recording.ingestErrors, lastIngestError: recording.lastIngestError, cleanup: startCleanup } };
              try { fs.writeFileSync(path.join(dir, 'events.json'), JSON.stringify(failure, null, 2)); } catch {}
            }
            // A failed start is final: a later stopRecording of this id answers with this
            // verdict and never rewrites the start-failure sidecar.
            recording.final = { ok: false, code: startCode, error: String((error && error.message) || error).slice(0, 240), ...taxonomy.describe(startCode),
              id, dir, frameCount: recording.frames.length, events: recording.events.length, durationMs: 0, viewport: recording.viewport,
              privacy: null, delivery: null, startFailed: true };
            throw error;
          }
          return json(200, { ok: true, result: { id, dir, tabId: p.tabId,
            start: startAttestation && typeof startAttestation === 'object' ? {
              mode: startAttestation.mode || null, privacyMasked: startAttestation.privacyMasked === true,
              maskMode: recMaskMode,
              viewport: startAttestation.viewport || null, aspect: startAttestation.aspect || null,
            } : null } });
        }
        if (m === 'stopRecording') {
          const out = await finalizeRecording(p.id, timeout);
          return json(out.status, out.body);
        }

        // ── ④ runFlow — substitute params into a saved flow, then run `do` ───
        // C3.1 one door: a saved flow is a substituted step sequence exactly like a
        // saved Skill, so it enters the shared Lane-B dispatcher and meets the same
        // per-step C3 gate as runSkill/runMatch. Its dispatch identity is written
        // last, where a caller can neither omit nor forge it.
        if (m === 'runFlow') {
          const startedAt = Date.now();
          const flow = loadFlow(p.name);
          const vars = Object.assign({}, flow.defaults || {}, p.params || {});
          const steps = substitute(flow.steps, vars);
          const doParams = Object.assign({}, flow.doOpts || {}, { tabId: p.tabId, steps, session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId, resume: p.resume });
          if (p.snapshot != null) doParams.snapshot = p.snapshot;
          const gatedFlow = { ...withLiveSecurity(doParams), lane: 'B', dispatchKind: 'runFlow', flowName: p.name, dangerGate: null };
          const resumesDangerousStep = p.resume != null && p.resume.manualStepCompleted != null;
          const mustUseDangerGate = resumesDangerousStep || (dangerCore.enforcesHandoff() && dangerCore.classifySteps(steps) === 'destructive');
          const usesLaneB = mustUseDangerGate || laneRouter.decideLane('do', { _agent: rpcAgent, ...doParams }) === 'B';
          const result = auditReturnedReceipts(usesLaneB
            ? await laneRouter.handle('do', { _agent: rpcAgent, ...gatedFlow }, timeout)
            : await dispatchFlowOnExtension(doParams, timeout));
          result.destructivePolicy = dangerCore.decisionForSteps(steps);
          result.receipt = bridgeReceipt(m, p, startedAt, usesLaneB ? 'B' : 'A', !(result && result.ok === false));
          return json(200, { ok: true, result, flow: p.name, lane: usesLaneB ? 'B' : 'A' });
        }

        // ── pasteClipboard — enter the OS clipboard into a field WITHOUT the value passing
        // through the agent/chat. The bridge reads the clipboard locally and forwards the text to
        // the extension's trustedType (Input.insertText). The RPC result returns only the LENGTH,
        // never the value. For non-secret text, prefer {type}/{fill} directly. (CASE 2026-06-29)
        if (m === 'pasteClipboard') {
          const startedAt = Date.now();
          const text = readClipboard();
          if (text == null) throw new Error('could not read OS clipboard (pbpaste/xclip/Get-Clipboard unavailable)');
          if (!text) return json(200, { ok: true, result: attachBridgeReceipt({ ok: true, pasted: 0, note: 'clipboard empty' }, m, p, startedAt, 'A') });
          await call('trustedType', { tabId: p.tabId, text, selector: p.selector, nth: p.nth, clear: p.clear, session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId }, timeout);
          return json(200, { ok: true, result: attachBridgeReceipt({ ok: true, pasted: text.length, selector: p.selector || null }, m, p, startedAt, 'A') });
        }

        // Browser lifecycle is extension-owned; naming, containment, bytes,
        // provenance and the append-only registry stay in the Node bridge.
        if (m === 'armDownload') {
          const armed = await armBridgeDownload(p, timeout);
          return json(200, { ok: true, result: armed });
        }
        if (m === 'waitDownload') {
          const result = await waitBridgeDownload(p, timeout, m, Date.now());
          return json(200, { ok: true, result });
        }
        if (m === 'downloadTo') {
          const startedAt = Date.now();
          // Leave the chrome.downloads waiter pending before clicking so even a
          // very small download cannot outrun lifecycle observation.
          const state = beginBridgeDownload(p, timeout);
          const setupFailure = await waitForBridgeDownloadArm(state);
          if (setupFailure) return json(200, { ok: true, result: setupFailure });
          let triggered;
          try {
            triggered = auditReturnedReceipts(await triggerDownload(p, timeout));
          } catch (error) {
            await cancelBridgeDownload(state, p);
            throw error;
          }
          if (triggered && triggered.ok === false) {
            await cancelBridgeDownload(state, p);
            return json(200, { ok: true, result: attachBridgeReceipt({ ok: false, code: 'DOWNLOAD_CANCELED', error: 'download trigger failed' }, m, p, startedAt, 'A') });
          }
          const result = await waitBridgeDownload(p, timeout, m, startedAt);
          return json(200, { ok: true, result });
        }
        if (m === 'awaitDownload') {
          const startedAt = Date.now();
          const downloadDir = downloads.resolveDownloadDir(p.dir);
          const waitMs = Math.max(1, Math.min(Number(p.timeoutMs || p.timeout) || 30000, 600000));
          const state = { tabId: p.tabId, downloadDir, waitMs, beforeFiles: downloadDirectorySnapshot(downloadDir) };
          let observed;
          try {
            observed = await call('awaitDownload', {
              tabId: p.tabId, timeoutMs: waitMs,
              session: p.session, sessionId: p.sessionId, nonce: p.nonce, browserInstanceId: p.browserInstanceId,
            }, Math.max(Number(timeout) || 0, waitMs + 2000));
          } catch (error) {
            if (error && error.code === 'RPC_TIMEOUT') error.code = 'DOWNLOAD_TIMEOUT';
            throw error;
          }
          // awaitDownload is a critical action: setup/timeout/cancel failures are
          // normal typed results from the extension so its valid failure receipt is
          // preserved instead of building an empty handle from a missing file.
          if (observed && observed.ok === false) {
            return json(200, { ok: true, result: auditReturnedReceipts(observed) });
          }
          return json(200, { ok: true, result: finishDownload(observed, state, p, m, startedAt) });
        }

        // QA identity reads (qa-identity.cjs): the facts a deployed-build identity check needs, not the page.
        // getPageIdentity reads the HTML through the extension's getPageHtml (same session gate, same read) and
        // returns its digest and the script/link parts; getNetwork {summary:true} reads the whole window the
        // extension allows and returns counts per origin. Both keep the evidence envelope of their kind.
        if (m === 'getPageIdentity' || (m === 'getNetwork' && p.summary === true)) {
          return json(200, { ok: true, result: await passiveIdentityRead(m, p, timeout) });
        }
        // Round G (G3): openTab {proveIdentity:true} proves the tab's build in the call that opens it. After the tab
        // settles, the bridge makes on that tab, in this order, the reads a GUI executor makes itself:
        // getPageIdentity → getNetwork {summary:true} → getTabInfo (same calls, same audit, same evidence and
        // telemetry as separate RPCs), and answers with its usual result plus identity:{page,network,tab}, each
        // {method,params,result,called_at,answered_at}. Without the flag openTab is unchanged.
        if (m === 'openTab' && p.proveIdentity === true) {
          return json(200, { ok: true, result: await openTabProvingIdentity(p, timeout) });
        }
        // ① screenshot = captureTab that always writes to a file.
        const method = m === 'screenshot' ? 'captureTab' : m;
        const MASK_CAPABLE_METHODS = new Set(['captureTab', 'screenshotMarks', 'visualDiff', 'frames.start', 'frames.trial']);
        const effectiveMaskMode = MASK_CAPABLE_METHODS.has(method) ? resolveMaskMode(p, DEFAULT_MASK_MODE) : null;
        let callParams = captureToFile ? { ...p, toFile: captureToFile } : p;
        if (effectiveMaskMode != null) {
          if (method === 'frames.trial') {
            const fObj = p.frames && typeof p.frames === 'object' && !Array.isArray(p.frames) ? p.frames : {};
            const trialMaskMode = resolveMaskMode(fObj, effectiveMaskMode);
            callParams = { ...callParams, maskMode: trialMaskMode, frames: { ...fObj, maskMode: trialMaskMode } };
          } else {
            callParams = { ...callParams, maskMode: effectiveMaskMode };
          }
        }
        const callStartedAt = Date.now();
        let result = auditReturnedReceipts(await call(method, callParams, timeout));
        if (m === 'do' && result && typeof result === 'object') result.destructivePolicy = dangerCore.decisionForSteps(p.steps);
        if (m === 'session.create' && pendingSessionDevice && result && result.sessionId) { sessionDevices.set(result.sessionId, pendingSessionDevice); result.device = pendingSessionDevice.device; }
        if (m === 'openTab' && result && result.tabId != null) {
          const sid = p.sessionId || (p.session && p.session.sessionId);
          const dev = sid && sessionDevices.get(sid);
          if (dev) {
            try { const applied = await call('setViewport', { ...p, url: undefined, active: undefined, ...dev, tabId: result.tabId }, timeout); result.device = applied && applied.applied ? applied.applied : applied; }
            catch (e) { result.deviceError = String((e && e.message) || e); }
          }
        }
        // C2 — enforce mask attestation when caller/operator requested masking; allow raw when maskMode === 'off'.
        if (method === 'captureTab') result = assertScreenshotAttested(result, effectiveMaskMode);
        if (method === 'session.acknowledge' && result && result.ok) result.receipt = bridgeReceipt(method, p, callStartedAt, 'A', true);
        observeSessionSecurity(method, p, result);
        if (m === 'do' && result && experience.maybeCapture) { try { result.capture = experience.maybeCapture(p.steps, result, { remember: p.remember }); } catch (e) {} }
        if (m === 'do' && result) { const compiled = v2Runtime.observeAfterDo(p, result); if (compiled && compiled.compiledSkillId) result.autoCompiled = compiled; }
        if (m === 'do') result = await attachReuseHint(finishDo(result), p);
        if ((m === 'navigate' || m === 'openTab') && p.url) attachReuse(result, p.url);
        // R1f: kept frames go to the bounded frame store; their bytes never travel further than this.
        if (m === 'frames.stop') result = persistFrameWindow(result);
        if (m === 'frames.trial') result = finishTrial(result, helperUse);
        result = attachEvidence(method, p, result);

        // ① if captureTab/screenshot asked for a file, decode + write it; drop the heavy dataUrl.
        if (method === 'captureTab' && captureToFile && result && result.ok !== false && result.dataUrl) {
          try { const w = writeDataUrlToFile(result.dataUrl, captureToFile); result.savedTo = w.path; result.bytes = w.bytes; result.sha256 = w.sha256; delete result.dataUrl; }
          catch (e) { if (e && e.code === 'PATH_OUTSIDE_ROOT') throw e; result.fileError = String(e && e.message || e); }
        }
        json(200, { ok: true, result });
      } catch (e) { rpcError(json, e); }
    });
    return;
  }
  res.writeHead(404); res.end('not found');
});

server.on('upgrade', (req, socket, head) => {
  if (v2Runtime.handleUpgrade(req, socket, head)) return;
  const key = req.headers['sec-websocket-key'];
  if (String(req.headers['upgrade'] || '').toLowerCase() !== 'websocket' || !key) { socket.destroy(); return; }
  let queryToken = null;
  try { queryToken = new URL(req.url || '/', 'http://localhost').searchParams.get('t'); } catch {}
  const queryAuthorized = queryToken != null && rpcTokenMatches(queryToken);
  if (queryToken != null && !queryAuthorized) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n'); socket.destroy(); return;
  }
  const accept = crypto.createHash('sha1').update(key + WS_MAGIC).digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  attachSocket(socket, queryAuthorized, head);
});

// P0 (2026-06-27, CASE): bind-error handler. Without this, a restart-race (old
// instance still holding :9233) made server.listen throw an UNHANDLED EADDRINUSE
// → noisy crash + the *old* stale bridge kept serving, so callers silently talked
// to the wrong process. Now we exit cleanly with a distinct code + a fix hint;
// restart.sh frees the port first so this should never fire in normal operation.
server.on('error', (e) => {
  if (e && e.code === 'EADDRINUSE') {
    console.error('[dragon-browser] FATAL EADDRINUSE: port ' + PORT + ' already in use — another bridge instance is alive.');
    console.error('[dragon-browser]   free it:  lsof -nP -tiTCP:' + PORT + ' -sTCP:LISTEN | xargs kill -9   (or run ./restart.sh)');
    process.exit(12); // distinct code so a supervisor/restart script can detect a port clash
  }
  console.error('[dragon-browser] FATAL server error:', (e && e.message) || e);
  process.exit(1);
});

const BIND_HOST = process.env.DRAGON_BIND_HOST || '127.0.0.1';
server.listen(PORT, BIND_HOST, () => {
  tabJanitor.start();
  console.log('[dragon-browser] up — http+ws on http://' + BIND_HOST + ':' + PORT + '  (POST /rpc, GET /status)');
});

const shutdownV2 = () => {
  try { v2Runtime.shutdown(); } catch {}
  try { server.close(() => process.exit(0)); } catch { process.exit(0); }
  setTimeout(() => process.exit(0), 1500).unref();
};
process.once('SIGTERM', shutdownV2);
process.once('SIGINT', shutdownV2);
