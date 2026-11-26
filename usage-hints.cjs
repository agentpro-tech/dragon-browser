'use strict';
/*
 * Dragon Browser 1.11.1 · usage hints — nudge agents onto the fast path.
 *
 * The 20/11 usage report (14 days of receipts and telemetry) found that 91% of page reads went
 * through getPageHtml/executeJs instead of perceive/getPageText, and only 4% of actions ran from a
 * saved flow. Agents read the tool descriptions once; a hint in the answer lands at the moment it
 * matters. Hints are advice only: they are attached as a top-level `hints` array next to `result`
 * (so executeJs keeps its raw result byte for byte), never change what an RPC does, and are
 * throttled so an agent sees each one at most once per scope per window.
 *
 *   PREFER_PERCEIVE  a heavy page read (getPageHtml, or executeJs that pulls page markup/text)
 *   SAVE_FLOW        the same `do` chain (3+ steps) ran twice on one tab/session within 30 min
 *
 * Off with DRAGON_USAGE_HINTS=0. Never records page content: only method names, step shapes and
 * timestamps, in memory.
 */

const READ_HINT_WINDOW_MS = 10 * 60 * 1000;
const FLOW_WINDOW_MS = 30 * 60 * 1000;
const FLOW_MIN_STEPS = 3;
const FLOW_REPEATS = 2;
const LONG_STRING = 4000;
const READ_EXPR = /\b(outerHTML|innerHTML|innerText|textContent)\b|document\.body\b|document\.documentElement\b/;
const TYPING_KEYS = new Set(['type', 'fill', 'typeText', 'text', 'value']);
const MAX_SCOPES = 500;

function enabled(env) {
  return String((env || process.env).DRAGON_USAGE_HINTS || '1') !== '0';
}

function scopeOf(params, laneB) {
  params = params || {};
  const sid = params.sessionId || (params.session && params.session.sessionId);
  if (sid) return 's:' + sid;
  if (params.tabId != null) return (laneB ? 'b:' : 't:') + params.tabId;
  return laneB ? 'b:default' : 'default';
}

function isLaneB(params, body) {
  params = params || {};
  return params.lane === 'B' || params.silent === true || !!(body && body.lane === 'B');
}

// Shape of a step with the values that change between runs taken out: typed text, refs, numbers.
function normalizeValue(key, v) {
  if (typeof v === 'number') return '#';
  if (typeof v === 'string') {
    if (TYPING_KEYS.has(key)) return '<text>';
    if (key === 'ref' || /^@?e\d+$/.test(v)) return '<ref>';
    return v;
  }
  if (Array.isArray(v)) return v.map((x) => normalizeValue(key, x));
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = normalizeValue(k, v[k]);
    return out;
  }
  return v;
}

function signatureOf(steps) {
  return JSON.stringify(steps.map((s) => normalizeValue('', s)));
}

// The steps as a flow template: every typed text becomes {{p1}}, {{p2}}, … (values are not echoed).
function templateOf(steps) {
  let n = 0;
  const walk = (key, v) => {
    if (typeof v === 'string' && TYPING_KEYS.has(key)) { n += 1; return '{{p' + n + '}}'; }
    if (Array.isArray(v)) return v.map((x) => walk(key, x));
    if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v)) o[k] = walk(k, v[k]); return o; }
    return v;
  };
  const tpl = steps.map((s) => walk('', s));
  return { steps: tpl, params: Array.from({ length: n }, (_, i) => 'p' + (i + 1)) };
}

function createUsageHints(options) {
  options = options || {};
  const now = options.now || (() => Date.now());
  const env = options.env || process.env;
  const lastRead = new Map();   // scope → ts of the last PREFER_PERCEIVE
  const doRuns = new Map();     // scope|signature → [ts…]
  const flowHinted = new Set(); // scope|signature

  function trim(map) {
    if (map.size <= MAX_SCOPES) return;
    const drop = map.size - MAX_SCOPES;
    let i = 0;
    for (const k of map.keys()) { if (i++ >= drop) break; map.delete(k); }
  }

  function readHint(method, params, result, body) {
    const laneB = isLaneB(params, body);
    let heavy = false;
    if (method === 'getPageHtml') heavy = true;
    else if (method === 'executeJs') {
      const expr = String((params && (params.expression || params.code || params.script)) || '');
      heavy = READ_EXPR.test(expr) || (typeof result === 'string' && result.length > LONG_STRING);
    }
    if (!heavy) return null;
    const scope = scopeOf(params, laneB);
    const t = now();
    const prev = lastRead.get(scope);
    if (prev != null && t - prev < READ_HINT_WINDOW_MS) return null;
    lastRead.set(scope, t); trim(lastRead);
    return laneB
      ? { code: 'PREFER_PERCEIVE', say: 'Lane B: read text with getPageText; keep executeJs/getPageHtml for what text cannot give.', use: 'getPageText' }
      : { code: 'PREFER_PERCEIVE', say: 'Read the page with perceive (compact element tree with refs to click in one `do`) or getPageText for text; getPageHtml/executeJs are slower and cost far more tokens.', use: 'perceive' };
  }

  function flowHint(params, result) {
    const steps = params && Array.isArray(params.steps) ? params.steps : null;
    if (!steps || steps.length < FLOW_MIN_STEPS) return null;
    if (!result || result.completed !== true) return null;
    // `do` can report completed:true past a step that failed (e.g. SCROLL_INVALID); never suggest saving a broken chain.
    if (Array.isArray(result.results) && result.results.some((r) => r && r.ok === false)) return null;
    const scope = scopeOf(params, isLaneB(params, null));
    const key = scope + '|' + signatureOf(steps);
    if (flowHinted.has(key)) return null;
    const t = now();
    const runs = (doRuns.get(key) || []).filter((x) => t - x < FLOW_WINDOW_MS);
    runs.push(t);
    doRuns.delete(key); doRuns.set(key, runs); trim(doRuns);
    if (runs.length < FLOW_REPEATS) return null;
    flowHinted.add(key);
    const tpl = templateOf(steps);
    return {
      code: 'SAVE_FLOW',
      say: 'This ' + steps.length + '-step `do` ran ' + runs.length + ' times here. Save it once and run it by name next time (runFlow, or flowStart for long waits); navigate/openTab on this site will then list it in flowsAvailable.',
      suggest: { method: 'saveFlow', params: { name: '<short-name>', steps: tpl.steps, tabId: params.tabId != null ? params.tabId : undefined }, flowParams: tpl.params },
    };
  }

  // observe — one finished RPC. Returns an array of hints (possibly empty).
  function observe(method, params, body) {
    if (!enabled(env) || !method || !body || typeof body !== 'object') return [];
    if (body.ok === false) return [];
    const result = body.result;
    if (result && typeof result === 'object' && result.ok === false) return [];
    const out = [];
    try {
      if (method === 'getPageHtml' || method === 'executeJs') { const h = readHint(method, params, result, body); if (h) out.push(h); }
      if (method === 'do') { const h = flowHint(params, result); if (h) out.push(h); }
    } catch (_) { /* hints never break an answer */ }
    return out;
  }

  return { observe };
}

module.exports = { createUsageHints, signatureOf, templateOf, READ_EXPR };
