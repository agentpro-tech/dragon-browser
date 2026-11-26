'use strict';
// R1a page helpers and brief results (bridge side). Interface reference: docs/r1a-environment-and-sensors.md §8.
//
// A caller that reads the page many times with the same code (a QA tool's geometry reader, say) sends that code once:
//   helpers.define {helpers: {<name>: "<function expression>", ...}}  -> {ok, helpers: [{name, sha256, bytes}]}
// and then calls it by name in a `do` (or a frames.trial) step:
//   {call: "<name>", args?: [json, ...], as?: "<label>"}
// The bridge expands the step into an ordinary `read` of `(<body>)(...args)` just before dispatch, so the call runs
// exactly like a read (MAIN world, the same firewall check and receipt) and needs no state in the page: it survives
// navigations. Every expanded step's result names the code that ran, `helper: {name, sha256}` (sha-256 of the body
// the bridge holds), so a reader can prove which code produced a value. A name may end in `@<hex>` (8-64 hex): the
// body's sha-256 must then start with it, so two callers that use one name hold the same code. Helpers live in
// bridge memory, at most 64 (the oldest goes first); a restarted bridge forgets them (HELPER_UNKNOWN: define again).
//
// `do {brief: true}`: after the bridge has written every receipt to the audit ledger, the answer carries each step's
// receipt in brief (actionId, ts, durMs, lane, action method and step kind, input kind, pass, evidenceRef and, when
// present, env.conditions), drops the duplicate `receipts[]` and `reads`, and asks for no page snapshot. Nothing is
// lost: the full receipts are in the ledger under their evidenceRef.
//
// A helper pack (fix round 2): `helpers.define {pack: {path, sha256}}` names a local JSON file
// {schema: "dragon/helper-pack/v1", helpers: {<name>: "<body>"}} instead of sending the bodies. The bridge reads it,
// checks its SHA-256 and defines its helpers as if they had been sent inline. Only an absolute path under one of the
// pack roots is read (DRAGON_HELPER_PACK_ROOTS, a path list; without it the usual skill install folders under the home
// directory), and a refusal never echoes the file.
//
// A loop in do (fix round 2): a top-level step {forEach: {name, values: [...] | range: [from, to, step?]}, steps: [...]}
// is expanded by the bridge before anything else looks at the steps (the helper calls, the destructive gate, the tab):
// every string of the inner steps that is `$name` (or `$name.key` for an object value) becomes that value, and inside a
// longer string the value's text. Each expanded step's result carries `ran` (the step as expanded, before a helper call
// becomes a read) and `each: {step, n, sub}` (the loop's index in the request, the iteration, the inner step), so a
// reader can rebuild what ran and check it against the request; a brief answer carries `ranHash` (the first 16 hex of
// the sha-256 of that step's JSON) instead of `ran`. No loop inside a loop, an if or a repeat.
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const nodePath = require('node:path');

const LIMITS = Object.freeze({ bodyBytes: 64 * 1024, helpers: 64, args: 16, argBytes: 8 * 1024, packBytes: 1024 * 1024, loopValues: 200, loopSteps: 50, expandedSteps: 800 });
const NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}(?:@[0-9a-f]{8,64})?$/;
const NESTED = ['if', 'repeat', 'then', 'else'];
const PACK_SCHEMA = 'dragon/helper-pack/v1';
const LOOP_NAME_RE = /^[A-Za-z][A-Za-z0-9_]{0,31}$/;
const LOOP_NESTED = ['forEach', 'if', 'repeat', 'then', 'else', 'steps'];

function typed(code, message, extra) {
  const error = new Error(code + ': ' + message);
  error.code = code;
  if (extra) Object.assign(error, extra);
  return error;
}
const sha256 = (text) => crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

// The folders a helper pack may be read from: DRAGON_HELPER_PACK_ROOTS (a path list) or the usual skill install folders.
function helperPackRoots(env = process.env, home = os.homedir()) {
  const given = String(env.DRAGON_HELPER_PACK_ROOTS || '').split(nodePath.delimiter).map((x) => x.trim()).filter(Boolean);
  const roots = given.length ? given : ['.agents/skills', '.claude/skills', '.claude/plugins', '.codex/skills', '.dragon-browser/helper-packs'].map((rel) => nodePath.join(home, rel));
  return roots.filter((root) => nodePath.isAbsolute(root)).map((root) => nodePath.resolve(root));
}
const realOr = (p) => { try { return fs.realpathSync(p); } catch (_) { return null; } };
const under = (file, root) => file.startsWith(root.endsWith(nodePath.sep) ? root : root + nodePath.sep);

// The helpers of a pack file: its path (absolute, a .json file, under a pack root as written or once resolved), its
// SHA-256 and its JSON are checked; a refusal says why without echoing the file.
function readHelperPack(pack, roots) {
  if (!isObj(pack) || typeof pack.path !== 'string' || !/^[0-9a-f]{64}$/.test(String(pack.sha256 || ''))) throw typed('HELPER_PACK_INVALID', 'a pack is {path: <absolute path of a .json file>, sha256: <64 hex>}');
  if (!nodePath.isAbsolute(pack.path)) throw typed('HELPER_PACK_FORBIDDEN', 'the pack path must be absolute');
  const file = nodePath.resolve(pack.path);
  const real = realOr(file);
  const allowed = roots.some((root) => under(file, root) || (real && realOr(root) && under(real, realOr(root))));
  if (!allowed) throw typed('HELPER_PACK_FORBIDDEN', 'the pack is not under a helper pack root (DRAGON_HELPER_PACK_ROOTS)');
  if (!/\.json$/i.test(file)) throw typed('HELPER_PACK_INVALID', 'a pack is a .json file');
  let stat;
  try { stat = fs.statSync(file); } catch (_) { throw typed('HELPER_PACK_INVALID', 'no pack file at that path'); }
  if (!stat.isFile() || stat.size > LIMITS.packBytes) throw typed('HELPER_PACK_INVALID', 'the pack is not a regular file of at most ' + LIMITS.packBytes + ' bytes');
  const bytes = fs.readFileSync(file);
  const digest = crypto.createHash('sha256').update(bytes).digest('hex');
  if (digest !== pack.sha256) throw typed('HELPER_PACK_HASH', 'the pack file does not hash to the given sha256');
  let doc;
  try { doc = JSON.parse(bytes.toString('utf8')); } catch (_) { throw typed('HELPER_PACK_INVALID', 'the pack file is not JSON'); }
  if (!isObj(doc) || doc.schema !== PACK_SCHEMA || !isObj(doc.helpers)) throw typed('HELPER_PACK_INVALID', 'a pack file is {schema: "' + PACK_SCHEMA + '", helpers: {name: body}}');
  return { helpers: doc.helpers, pack: { path: file, sha256: digest, bytes: bytes.length } };
}

function createHelperRegistry({ packRoots = null } = {}) {
  const table = new Map(); // name -> {body, sha256, bytes, definedAt}

  function define(p) {
    p = p || {};
    let pack = null;
    if (p.pack !== undefined) {
      if (p.helpers !== undefined) throw typed('HELPER_INVALID', 'helpers.define takes {helpers} or {pack}, not both');
      const read = readHelperPack(p.pack, packRoots || helperPackRoots());
      p = { helpers: read.helpers };
      pack = read.pack;
    }
    const given = isObj(p.helpers) ? p.helpers : (typeof p.name === 'string' ? { [p.name]: p.body } : null);
    if (!given || !Object.keys(given).length) throw typed('HELPER_INVALID', 'helpers.define needs {helpers: {name: body}} (or {name, body}, or {pack: {path, sha256}})');
    const entries = Object.entries(given);
    for (const [name, body] of entries) {
      if (!NAME_RE.test(name)) throw typed('HELPER_INVALID', 'helper name ' + JSON.stringify(String(name).slice(0, 80)) + ' must match ' + NAME_RE);
      if (typeof body !== 'string' || !body.trim()) throw typed('HELPER_INVALID', 'helper ' + name + ' needs a function expression as its body');
      if (Buffer.byteLength(body, 'utf8') > LIMITS.bodyBytes) throw typed('HELPER_INVALID', 'helper ' + name + ' is over ' + LIMITS.bodyBytes + ' bytes');
      const pinned = /@([0-9a-f]{8,64})$/.exec(name);
      if (pinned && !sha256(body).startsWith(pinned[1])) throw typed('HELPER_INVALID', 'helper ' + name + ': its body does not hash to ' + pinned[1]);
    }
    const out = [];
    for (const [name, body] of entries) {
      table.delete(name);
      while (table.size >= LIMITS.helpers) table.delete(table.keys().next().value);
      const entry = { body, sha256: sha256(body), bytes: Buffer.byteLength(body, 'utf8'), definedAt: Date.now() };
      table.set(name, entry);
      out.push({ name, sha256: entry.sha256, bytes: entry.bytes });
    }
    return { ok: true, helpers: out, ...(pack ? { pack } : {}) };
  }

  function lookup(p, name) {
    const entry = table.get(String(name));
    if (!entry) throw typed('HELPER_UNKNOWN', 'no helper ' + JSON.stringify(String(name).slice(0, 80)) + ': helpers.define it first');
    return entry;
  }

  function expression(entry, args) {
    if (args !== undefined && !Array.isArray(args)) throw typed('HELPER_INVALID', 'call args must be an array');
    const list = args || [];
    if (list.length > LIMITS.args) throw typed('HELPER_INVALID', 'at most ' + LIMITS.args + ' call args');
    const encoded = JSON.stringify(list);
    if (encoded === undefined || Buffer.byteLength(encoded, 'utf8') > LIMITS.argBytes) throw typed('HELPER_INVALID', 'call args must be JSON of at most ' + LIMITS.argBytes + ' bytes');
    return '(' + entry.body + ').apply(null, ' + encoded + ')';
  }

  // The steps of one `do` with every {call} expanded to a read; `used` maps each expanded step index to its helper.
  // A `do` that calls a helper takes no nested steps (their results would not line up with the steps).
  function expandSteps(steps, p) {
    if (!Array.isArray(steps) || !steps.some((s) => isObj(s) && Object.prototype.hasOwnProperty.call(s, 'call'))) return { steps, used: [] };
    if (steps.some((s) => isObj(s) && NESTED.some((k) => Object.prototype.hasOwnProperty.call(s, k)))) throw typed('HELPER_NESTED', 'a do that calls a helper takes no if/repeat steps');
    const used = [];
    const out = steps.map((s, index) => {
      if (!isObj(s) || !Object.prototype.hasOwnProperty.call(s, 'call')) return s;
      const entry = lookup(p, s.call);
      const { call, args, ...rest } = s;
      used.push({ index, name: String(call), sha256: entry.sha256 });
      return { ...rest, read: expression(entry, args) };
    });
    return { steps: out, used };
  }

  // A frames.trial: its setup and action steps (loops expanded first), and its sample {call, args, at}.
  function expandTrial(p) {
    const setup = expandSteps(expandLoops(p.setup).steps, p), steps = expandSteps(expandLoops(p.steps).steps, p);
    let sample = p.sample;
    if (isObj(sample) && sample.call !== undefined) {
      const entry = lookup(p, sample.call);
      const { call, args, ...rest } = sample;
      sample = { ...rest, expr: expression(entry, args), helper: { name: String(call), sha256: entry.sha256 } };
    } else if (isObj(sample) && sample.expr !== undefined) throw typed('HELPER_INVALID', 'a trial samples with a defined helper: sample {call, args?, at}');
    return { params: { ...p, setup: setup.steps, steps: steps.steps, ...(sample !== undefined ? { sample } : {}) }, used: { setup: setup.used, steps: steps.used } };
  }

  return { define, expandSteps, expandTrial, lookup, _table: table };
}

// Each expanded step's result says which code ran.
function annotateHelperResults(result, used) {
  if (!result || typeof result !== 'object' || !Array.isArray(result.results) || !used || !used.length) return result;
  for (const u of used) {
    const r = result.results[u.index];
    if (r && typeof r === 'object' && r.step === 'read') r.helper = { name: u.name, sha256: u.sha256 };
  }
  return result;
}

function briefReceipt(r) {
  if (!r || typeof r !== 'object') return r;
  const out = { v: r.v, brief: true, actionId: r.actionId, ts: r.ts, durMs: r.durMs, lane: r.lane,
    action: { method: r.action && r.action.method, kind: r.action && r.action.step && typeof r.action.step === 'object' ? Object.keys(r.action.step)[0] || null : null },
    input: { kind: r.input && r.input.kind }, pass: !!(r.postcondition && r.postcondition.pass !== false), evidenceRef: r.evidenceRef == null ? null : r.evidenceRef };
  if (r.env && Object.prototype.hasOwnProperty.call(r.env, 'conditions')) out.env = { conditions: r.env.conditions };
  return out;
}

// A `do` answer in brief (after the receipts were audited into the ledger).
function briefDoResult(result) {
  if (!result || typeof result !== 'object') return result;
  if (Array.isArray(result.results)) for (const step of result.results) if (step && step.receipt) step.receipt = briefReceipt(step.receipt);
  delete result.receipts;
  delete result.reads;
  delete result.snapshot;
  result.brief = true;
  return result;
}

// ── the do loop ────────────────────────────────────────────────────────────────────────────────────────────────
const loopScalar = (v) => v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v));
const loopValue = (v) => loopScalar(v) || (isObj(v) && Object.keys(v).length <= 32 && Object.values(v).every(loopScalar));
function loopValues(spec) {
  if (!isObj(spec) || !LOOP_NAME_RE.test(String(spec.name || ''))) throw typed('FOREACH_INVALID', 'forEach needs {name: <identifier>, values: [...] or range: [from, to, step?]}');
  if (Array.isArray(spec.values) === Array.isArray(spec.range)) throw typed('FOREACH_INVALID', 'forEach takes values or range, one of the two');
  if (Array.isArray(spec.values)) {
    if (spec.values.length > LIMITS.loopValues || !spec.values.every(loopValue)) throw typed('FOREACH_INVALID', 'forEach values are at most ' + LIMITS.loopValues + ' strings, numbers, booleans or flat objects of them');
    return spec.values;
  }
  const [from, to, step = 1] = spec.range;
  if (spec.range.length < 2 || spec.range.length > 3 || ![from, to, step].every(Number.isInteger) || step < 1 || to < from || Math.floor((to - from) / step) + 1 > LIMITS.loopValues) {
    throw typed('FOREACH_INVALID', 'forEach range is [from, to, step?] of integers, from <= to, step >= 1, at most ' + LIMITS.loopValues + ' values');
  }
  const out = [];
  for (let v = from; v <= to; v += step) out.push(v);
  return out;
}
const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function substitute(node, name, value) {
  if (typeof node === 'string') {
    if (node === '$' + name) return value;
    const key = new RegExp('^\\$' + escapeRe(name) + '\\.([A-Za-z0-9_]+)$').exec(node);
    if (key && isObj(value) && Object.prototype.hasOwnProperty.call(value, key[1])) return value[key[1]];
    return node.replace(new RegExp('\\$' + escapeRe(name) + '(?:\\.([A-Za-z0-9_]+))?(?![A-Za-z0-9_])', 'g'), (all, k) => {
      if (k !== undefined) return isObj(value) && Object.prototype.hasOwnProperty.call(value, k) ? String(value[k]) : all;
      return isObj(value) ? all : String(value);
    });
  }
  if (Array.isArray(node)) return node.map((x) => substitute(x, name, value));
  if (isObj(node)) { const out = {}; for (const [k, v] of Object.entries(node)) out[k] = substitute(v, name, value); return out; }
  return node;
}
const hasLoop = (s) => isObj(s) && Object.prototype.hasOwnProperty.call(s, 'forEach');
const nestedLoop = (s) => isObj(s) && NESTED.concat(['steps']).some((k) => Array.isArray(s[k]) && s[k].some((x) => hasLoop(x) || nestedLoop(x)));
/**
 * The steps of one do with every top-level forEach expanded. `origin[i]` says where expanded step i came from:
 * null for a step of the request, {step, n, sub, ran} for a loop's (ran: the expanded step).
 */
function expandLoops(steps) {
  if (!Array.isArray(steps)) return { steps, origin: null };
  if (steps.some(nestedLoop)) throw typed('FOREACH_INVALID', 'a forEach goes at the top level of a do, not inside if/repeat');
  if (!steps.some(hasLoop)) return { steps, origin: null };
  const out = [], origin = [];
  steps.forEach((s, index) => {
    if (!hasLoop(s)) { out.push(s); origin.push(null); return; }
    const values = loopValues(s.forEach);
    const inner = s.steps;
    if (!Array.isArray(inner) || !inner.length || inner.length > LIMITS.loopSteps) throw typed('FOREACH_INVALID', 'forEach needs its steps: 1 to ' + LIMITS.loopSteps + ' plain steps');
    if (inner.some((x) => !isObj(x) || LOOP_NESTED.some((k) => Object.prototype.hasOwnProperty.call(x, k)))) throw typed('FOREACH_INVALID', 'the steps of a forEach are plain steps: no forEach, if or repeat inside');
    if (Object.keys(s).some((k) => k !== 'forEach' && k !== 'steps')) throw typed('FOREACH_INVALID', 'a forEach step is {forEach, steps}');
    values.forEach((value, n) => inner.forEach((step, sub) => {
      const ran = substitute(step, s.forEach.name, value);
      out.push(ran); origin.push({ step: index, n, sub, ran });
    }));
    if (out.length > LIMITS.expandedSteps) throw typed('FOREACH_INVALID', 'a do expands to at most ' + LIMITS.expandedSteps + ' steps');
  });
  return { steps: out, origin };
}
// Each expanded step's result names the step that ran and where it came from. A brief answer names it by the first 16
// hex digits of the sha-256 of its JSON (`ranHash`) instead of echoing it, so a long loop is not sent back.
const ranHashOf = (step) => sha256(JSON.stringify(step)).slice(0, 16);
function annotateLoopResults(result, origin, { brief = false } = {}) {
  if (!result || typeof result !== 'object' || !Array.isArray(origin)) return result;
  if (Array.isArray(result.results)) {
    result.results.forEach((r, i) => {
      const o = origin[i];
      if (!o || !r || typeof r !== 'object') return;
      if (brief) r.ranHash = ranHashOf(o.ran); else r.ran = o.ran;
      r.each = { step: o.step, n: o.n, sub: o.sub };
    });
  }
  const at = origin.map((o, i) => (o ? i : -1)).filter((i) => i >= 0);
  if (at.length) result.expanded = { from: at[0], to: at[at.length - 1], steps: origin.length };
  return result;
}

module.exports = { createHelperRegistry, annotateHelperResults, briefReceipt, briefDoResult, expandLoops, annotateLoopResults, ranHashOf, helperPackRoots, readHelperPack,
  HELPER_LIMITS: LIMITS, HELPER_NAME_RE: NAME_RE, HELPER_PACK_SCHEMA: PACK_SCHEMA };
