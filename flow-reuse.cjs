'use strict';
// 1.9.1 — make saved flows findable and suggest saving one when work repeats.
//
// Field evidence 2026-11-19 (a month of receipts): agents ran `do` 13.7k times,
// saveFlow/runFlow 0 times until one session today. Two causes, both fixed here:
//   1. A flow could not be found again. C2 keeps the caller's flow name out of
//      the filename and the record, and held it in memory only, so after a bridge
//      restart listFlows answered name:null for every flow. Flows also carried no
//      site, so nothing could say "a flow exists for this page".
//   2. Nothing suggested saving. experience.maybeCapture only counts a `do` that
//      contains goto + an action + a passing `assert`; in 4,180 recent `do` steps
//      agents wrote `assert` twice (they verify with `read`), so it never fired.
//
// C2: the name never reaches disk in the clear; it is sealed with AES-256-GCM under
// a local key (0600, in the bridge's secrets folder). The site field is a keyed
// digest. A flow's own steps are stored as before: a goto step keeps its URL,
// host included (C2 redacts secrets and named parameters in it, not the host).

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SECRETS_DIR = process.env.DRAGON_SECRETS_DIR || path.join(os.homedir(), '.dragon-browser', 'secrets');
const KEY_FILE = 'flow-names.key';

let cachedKey = null;
function loadKey({ create = true } = {}) {
  if (cachedKey) return cachedKey;
  const file = path.join(SECRETS_DIR, KEY_FILE);
  try {
    const raw = fs.readFileSync(file);
    if (raw.length === 32) return (cachedKey = raw);
  } catch {}
  if (!create) return null;
  fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
  const key = crypto.randomBytes(32);
  try {
    fs.writeFileSync(file, key, { mode: 0o600, flag: 'wx' });
  } catch (e) {
    // Another process won the race: use the key it wrote.
    if (e && e.code === 'EEXIST') { const raw = fs.readFileSync(file); if (raw.length === 32) return (cachedKey = raw); }
    throw e;
  }
  return (cachedKey = key);
}

// aad binds the sealed text to its owner (the flow's nameDigest): moved to another flow, it does not open.
function seal(text, aad) {
  const key = loadKey();
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad != null) c.setAAD(Buffer.from(String(aad), 'utf8'));
  const ct = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return 'v1:' + Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64');
}

// null for anything that is not a v1 blob sealed with this machine's key.
function unseal(blob, aad) {
  if (typeof blob !== 'string' || !blob.startsWith('v1:')) return null;
  const key = loadKey({ create: false });
  if (!key) return null;
  try {
    const raw = Buffer.from(blob.slice(3), 'base64');
    if (raw.length < 29) return null;
    const d = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
    if (aad != null) d.setAAD(Buffer.from(String(aad), 'utf8'));
    d.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString('utf8');
  } catch { return null; }
}

// "https://WWW.Example.com/x" and "example.com" are the same site.
function hostOf(value) {
  const s = String(value == null ? '' : value).trim();
  if (!s) return null;
  let host = null;
  try { host = new URL(s).hostname; } catch {
    try { host = new URL('https://' + s).hostname; } catch { return null; }
  }
  host = String(host || '').toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  return host || null;
}

// Keyed with this machine's flow key (HMAC), so the digest cannot be checked against a list of likely
// domains (consult 19/11: a plain hash can). A digest made on another machine does not match here.
function siteDigest(value) {
  const host = hostOf(value);
  return host ? crypto.createHmac('sha256', loadKey()).update('dragon-site:' + host).digest('hex').slice(0, 32) : null;
}

// The first goto/navigate in a flow names its site when the caller did not.
function siteFromSteps(steps) {
  for (const step of Array.isArray(steps) ? steps : []) {
    if (!step || typeof step !== 'object') continue;
    const url = step.goto || step.navigate;
    if (typeof url !== 'string' || !/^https?:\/\//i.test(url)) continue;
    try { if (!/\{\{|<p>/.test(new URL(url).hostname)) return url; } catch {}
  }
  return null;
}

// ── shape of a `do` sequence: what it does and where, never the values ────────
// Steps that only look (read, wait, scroll, screenshots) do not count toward the
// three actions a sequence needs before it is worth saving, but they stay in the
// shape so two different scripts do not collide.
const LOOK_OPS = new Set(['read', 'wait', 'waitfor', 'settle', 'scroll', 'snapshot', 'capture', 'assert', 'as', 'expect']);
const VALUE_KEYS = new Set(['value', 'text', 'values', 'files', 'path', 'data', 'content']);

// Keys that sit beside a step's operation ({type:"x", selector:"#a"}, {click:"Go", nth:1}) and never are it.
const STEP_META_KEYS = new Set(['as', 'timeoutMs', 'optional', 'note', 'selector', 'nth', 'clear', 'label', 'frame',
  'modifiers', 'hold', 'delay', 'input', 'within', 'exact', 'button', 'clickCount', 'humanize', 'fidelity']);
function stepOp(step) {
  if (!step || typeof step !== 'object') return '';
  const keys = Object.keys(step).filter((k) => !STEP_META_KEYS.has(k)).sort();
  return keys.length ? keys[0] : '';
}

function norm(value) {
  return String(value == null ? '' : value).trim().replace(/\s+/g, ' ')
    .replace(/\{\{[^{}]+\}\}/g, '<p>').replace(/\d+/g, '#').toLowerCase().slice(0, 120);
}

function stepTarget(step, op) {
  const v = step[op];
  if (v == null || typeof v === 'boolean' || typeof v === 'number') return '';
  if (op === 'type' || op === 'fill' || op === 'paste' || op === 'select') {
    // The field, never what goes into it; it may sit inside the op or beside it.
    if (typeof v === 'object') return norm(v.selector || v.label || v.field || v.name || v.triggerSelector || (v.nth != null ? '#' + v.nth : ''));
    return norm(step.selector || step.label || '') + (step.nth != null ? '#' + step.nth : '');
  }
  if (op === 'goto' || op === 'navigate') {
    try { const u = new URL(String(v)); return hostOf(u.href) + norm(u.pathname); } catch { return norm(v); }
  }
  if (op === 'read') return 'js';
  if (typeof v === 'object') {
    const pick = {};
    for (const [k, x] of Object.entries(v)) if (!VALUE_KEYS.has(k) && (typeof x === 'string' || typeof x === 'number')) pick[k] = norm(x);
    return JSON.stringify(pick);
  }
  return norm(v);
}

function shapeOf(steps) {
  const parts = []; let actions = 0;
  for (const step of Array.isArray(steps) ? steps : []) {
    const op = stepOp(step);
    if (!op) continue;
    const lower = op.toLowerCase();
    if (!LOOK_OPS.has(lower)) actions++;
    if (lower === 'wait') continue; // pauses are tuning, not behaviour
    parts.push(lower + '(' + stepTarget(step, op) + ')');
  }
  return { shape: parts.join('>'), actions };
}

const MIN_ACTIONS = 3;

// In memory only, bounded: shape → count. Values never enter it.
class RepeatTracker {
  constructor({ max = 500 } = {}) { this.max = max; this.counts = new Map(); this.saved = new Set(); }
  markSaved(steps) { const { shape } = shapeOf(steps); if (shape) this.saved.add(shape); }
  unmarkSaved(steps) { const { shape } = shapeOf(steps); if (shape) this.saved.delete(shape); }
  // → { count, shape } when this sequence has now run exactly twice (and on every
  // 5th run after that, so a busy session is reminded without being nagged).
  observe(steps, ok = true) {
    if (!ok) return null; // a run that failed or stopped part-way is not a sequence worth saving
    const { shape, actions } = shapeOf(steps);
    if (!shape || actions < MIN_ACTIONS || this.saved.has(shape)) return null;
    const count = (this.counts.get(shape) || 0) + 1;
    this.counts.delete(shape); this.counts.set(shape, count); // keep recent at the end
    if (this.counts.size > this.max) this.counts.delete(this.counts.keys().next().value);
    return count === 2 || (count > 2 && count % 5 === 0) ? { count, shape } : null;
  }
}

function reuseHint(count, host, stepCount) {
  const where = host ? ' on ' + host : '';
  return {
    code: 'REPEATED_SEQUENCE',
    count, site: host || null, steps: stepCount,
    suggestedAction: 'This step sequence has now run ' + count + ' times' + where + '. Save it once: ' +
      "saveFlow {name, steps, site:'" + (host || '<host>') + "'} with {{param}} where values change; " +
      'next time call runFlow {name, tabId, params} instead of rebuilding it. Opening this site will then list it in flowsAvailable.',
  };
}

module.exports = { seal, unseal, hostOf, siteDigest, siteFromSteps, shapeOf, RepeatTracker, reuseHint, MIN_ACTIONS, SECRETS_DIR, KEY_FILE,
  _resetKeyCache: () => { cachedKey = null; } };
