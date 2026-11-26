'use strict';
// Dragon Browser 1.9 (BA-1.9 M1) — device profiles are data.
//
// One profile per JSON file. Built-in profiles ship in ./devices; a user adds or overrides
// a device by dropping a file in DRAGON_DEVICES_DIR (default ~/.dragon-browser/devices).
// Adding a device is adding a file: no code names a device. The bridge resolves
// {device:"iphone-16"} into the expanded viewport params the extension's single viewport
// engine already applies, so every lane-emu entry point (emulateViewport, setViewport, the
// do{viewport} step) gains devices through one function.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const BUILTIN_DIR = path.join(__dirname, 'devices');
const LANES = ['emu', 'android', 'ios'];
const PLATFORMS = ['ios', 'android', 'generic'];
const IDENTITY_KINDS = ['chrome-android', 'safari-ios'];
const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const READY_LANES = new Set(['emu']); // always ready; android and ios are ready when device.doctor says so

function userDir() { return process.env.DRAGON_DEVICES_DIR || path.join(os.homedir(), '.dragon-browser', 'devices'); }
const positive = (n) => typeof n === 'number' && Number.isFinite(n) && n > 0;

function validateProfile(doc) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return ['profile must be a JSON object'];
  if (!ID_RE.test(String(doc.id || ''))) errors.push('id must be lowercase letters, digits and dashes');
  if (!PLATFORMS.includes(doc.platform)) errors.push('platform must be one of ' + PLATFORMS.join(', '));
  const v = doc.viewport || {};
  if (!positive(v.w) || !positive(v.h) || !positive(v.dpr)) errors.push('viewport needs positive w, h, dpr (portrait: w <= h)');
  else if (v.w > v.h) errors.push('viewport is written in portrait (w <= h); landscape comes from orientation');
  if (!Array.isArray(doc.lanes) || !doc.lanes.length || doc.lanes.some((l) => !LANES.includes(l))) errors.push('lanes is a non-empty subset of ' + LANES.join(', '));
  if (doc.defaultLane != null && !(Array.isArray(doc.lanes) && doc.lanes.includes(doc.defaultLane))) errors.push('defaultLane must be one of lanes');
  if (doc.defaultOrientation != null && !['portrait', 'landscape'].includes(doc.defaultOrientation)) errors.push('defaultOrientation is portrait or landscape');
  const idn = doc.identity || {};
  if (!IDENTITY_KINDS.includes(idn.kind)) errors.push('identity.kind must be one of ' + IDENTITY_KINDS.join(', '));
  if (idn.kind === 'safari-ios' && !(typeof idn.userAgent === 'string' && /AppleWebKit/.test(idn.userAgent))) errors.push('a safari-ios identity carries the Safari userAgent string');
  if (doc.safeArea != null) {
    const s = doc.safeArea;
    if (typeof s !== 'object' || ['top', 'right', 'bottom', 'left'].some((k) => !(typeof s[k] === 'number' && s[k] >= 0))) errors.push('safeArea is {top,right,bottom,left} in CSS px, each >= 0');
  }
  if (doc.aliases != null && (!Array.isArray(doc.aliases) || doc.aliases.some((a) => !ID_RE.test(String(a))))) errors.push('aliases are ids');
  return errors;
}

function readDir(dir, source, into, errors) {
  let names = [];
  try { names = fs.readdirSync(dir).filter((n) => n.endsWith('.json')).sort(); } catch { return; }
  for (const name of names) {
    const file = path.join(dir, name);
    let doc;
    try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (e) { errors.push({ file, source, errors: ['not valid JSON: ' + e.message] }); continue; }
    const problems = validateProfile(doc);
    if (problems.length) { errors.push({ file, source, id: doc && doc.id, errors: problems }); continue; }
    into.set(doc.id, { ...doc, source, file });
  }
}

// Read on every call: the files are small, and a device a user just added must show at once.
function load() {
  const byId = new Map(); const errors = [];
  readDir(BUILTIN_DIR, 'builtin', byId, errors);
  readDir(userDir(), 'user', byId, errors); // a user file with a built-in id overrides it
  const aliases = new Map();
  for (const p of byId.values()) for (const a of p.aliases || []) if (!byId.has(a) && !aliases.has(a)) aliases.set(a, p.id);
  return { byId, aliases, errors };
}

function summary(p) {
  return { id: p.id, name: p.name || p.id, platform: p.platform, lanes: p.lanes, defaultLane: p.defaultLane || 'emu',
    viewport: p.viewport, aliases: p.aliases || [], calibrated: p.calibrated === true, source: p.source };
}

function list(filter = {}) {
  const { byId, errors } = load();
  let devices = [...byId.values()];
  if (filter.platform) devices = devices.filter((p) => p.platform === filter.platform);
  if (filter.lane) devices = devices.filter((p) => p.lanes.includes(filter.lane));
  return { ok: true, devices: devices.map(summary), userDir: userDir(), errors };
}

function editDistance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[a.length][b.length];
}

function suggestions(want, byId, aliases) {
  const w = String(want || '').toLowerCase();
  const all = [...byId.keys(), ...aliases.keys()];
  return all.map((id) => [id, id.includes(w) || (w && w.includes(id)) ? 0 : editDistance(w, id)])
    .filter(([, s]) => s <= Math.max(3, Math.floor(w.length / 2))).sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0])).slice(0, 5).map(([id]) => id);
}

function find(id) {
  const { byId, aliases } = load();
  const key = String(id || '').toLowerCase();
  const p = byId.get(key) || byId.get(aliases.get(key));
  return p ? { ok: true, profile: p } : { ok: false, code: 'DEVICE_UNKNOWN', error: 'no device profile named "' + id + '"', suggestions: suggestions(key, byId, aliases), userDir: userDir() };
}

function get(id) {
  const f = find(id);
  if (!f.ok) return f;
  const { file, ...profile } = f.profile;
  return { ok: true, device: { ...profile, source: f.profile.source } };
}

// Expand one device reference into the params of the shared viewport engine.
function resolve(ref, opts = {}) {
  const f = find(ref);
  if (!f.ok) return f;
  const p = f.profile;
  const lane = opts.lane || p.defaultLane || 'emu';
  if (!p.lanes.includes(lane)) return { ok: false, code: 'DEVICE_LANE_UNSUPPORTED', error: 'device ' + p.id + ' has no lane ' + lane, lanes: p.lanes };
  if (!READY_LANES.has(lane)) {
    // A phone lane is ready when the tools it needs are installed and work (device.doctor), not by build.
    let doc; try { doc = require('./device-setup.cjs').laneDoctor(lane); } catch (e) { doc = { lane, state: 'missing', error: String(e && e.message || e) }; }
    if (doc.state !== 'ready') return { ok: false, code: 'DEVICE_LANE_NOT_READY', error: 'lane ' + lane + ' is not ready on this computer (device.doctor / device.setup)', lane, fallback: 'emu', doctor: doc };
  }
  const orientation = opts.orientation || p.defaultOrientation || 'portrait';
  if (!['portrait', 'landscape'].includes(orientation)) return { ok: false, code: 'DEVICE_ORIENTATION_INVALID', error: 'orientation is portrait or landscape' };
  const { w, h, dpr } = p.viewport;
  const [vw, vh] = orientation === 'landscape' ? [h, w] : [w, h];
  // Profiles write the portrait insets. Landscape moves the top inset (notch / island) to both
  // sides and keeps a home-indicator strip at the bottom, as iOS does.
  const safeAreaByOrientation = p.safeArea ? {
    portrait: { ...p.safeArea },
    landscape: { top: 0, bottom: p.safeArea.bottom ? Math.min(p.safeArea.bottom, 21) : 0, left: p.safeArea.top, right: p.safeArea.top },
  } : null;
  const safeArea = safeAreaByOrientation ? safeAreaByOrientation[orientation] : null;
  return { ok: true, params: {
    w: vw, h: vh, dpr, mobile: true, orientation,
    identity: { ...p.identity },
    safeArea, safeAreaByOrientation,
    frame: p.frame && typeof p.frame === 'object' ? { ...p.frame } : null,
    native: { ios: p.ios || null, android: p.android || null },
    device: { id: p.id, name: p.name || p.id, platform: p.platform, calibrated: p.calibrated === true, source: p.source },
    lane, engine: lane === 'android' ? 'blink-android' : lane === 'ios' ? 'webkit-ios' : 'blink-emulated',
    // On lane emu a phone that is not Android only borrows its identity: the engine is still Blink.
    // (Named deviceFidelity because `fidelity` is already Dragon's human-motion input parameter.)
    deviceFidelity: lane !== 'emu' ? 'real-browser' : p.platform === 'android' || p.platform === 'generic' ? 'emulated' : 'identity-only',
  } };
}

const DEVICE_STEP_KEYS = ['orientation', 'lane'];
function expandSteps(steps) {
  if (!Array.isArray(steps)) return { ok: true, steps };
  const out = [];
  for (const step of steps) {
    if (!step || typeof step !== 'object') { out.push(step); continue; }
    let s = step;
    if (s.device != null) {
      const r = resolve(s.device, { orientation: s.orientation, lane: s.lane });
      if (!r.ok) return r;
      const rest = { ...s }; delete rest.device; for (const k of DEVICE_STEP_KEYS) delete rest[k];
      s = { ...rest, viewport: r.params };
    }
    for (const k of ['then', 'else', 'steps']) {
      if (Array.isArray(s[k])) { const inner = expandSteps(s[k]); if (!inner.ok) return inner; s = { ...s, [k]: inner.steps }; }
    }
    out.push(s);
  }
  return { ok: true, steps: out };
}

// Rewrite an /rpc call's params so {device} reaches the extension as concrete params.
function expandParams(method, params) {
  const p = params || {};
  if ((method === 'emulateViewport' || method === 'setViewport') && p.device != null) {
    const r = resolve(p.device, { orientation: p.orientation, lane: p.lane });
    if (!r.ok) return r;
    const rest = { ...p }; delete rest.device;
    return { ok: true, params: { ...rest, ...r.params } };
  }
  if (method === 'do' && Array.isArray(p.steps)) {
    const r = expandSteps(p.steps);
    if (!r.ok) return r;
    return { ok: true, params: r.steps === p.steps ? p : { ...p, steps: r.steps } };
  }
  return { ok: true, params: p };
}

module.exports = { BUILTIN_DIR, LANES, validateProfile, load, list, get, resolve, expandSteps, expandParams, userDir };
