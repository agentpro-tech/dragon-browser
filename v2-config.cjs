'use strict';
// Dragon Browser 2.0 · v2-config.cjs
// Central feature flags, fail-closed daily budget ledger, and instant kill-switch (E6).
// Zero external dependencies.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const FEATURE_ENV_MAP = Object.freeze({
  reflex: 'DRAGON_V2_REFLEX',
  autoCompile: 'DRAGON_V2_AUTOCOMPILE',
  nativeAgent: 'DRAGON_V2_NATIVE_AGENT',
  oauthServer: 'DRAGON_V2_OAUTH_SERVER',
  relay: 'DRAGON_V2_RELAY',
  living: 'DRAGON_V2_LIVING',
  netXray: 'DRAGON_V2_NET_XRAY',
  injectionShield: 'DRAGON_V2_INJECTION_SHIELD',
});

const DEFAULT_DAILY_USD_CAP = 1.0;

function resolveV2Dir(opts = {}) {
  const env = opts.env || process.env;
  return path.resolve(opts.dir || env.DRAGON_V2_DIR || path.join(os.homedir(), '.dragon-browser', 'v2'));
}

function getFlags(env = process.env) {
  const out = {};
  for (const [feature, envName] of Object.entries(FEATURE_ENV_MAP)) {
    const raw = env && env[envName];
    out[feature] = raw === undefined || raw === '' ? true : String(raw) !== '0' && String(raw).toLowerCase() !== 'false';
  }
  return out;
}

function dailyCapUsd(env = process.env) {
  const raw = env && env.DRAGON_V2_DAILY_USD_CAP;
  if (raw === undefined || raw === '') return DEFAULT_DAILY_USD_CAP;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return 0; // fail-closed on invalid cap
  return n;
}

function utcDateKey(now = () => Date.now()) {
  const ts = typeof now === 'function' ? now() : Number(now);
  return new Date(ts).toISOString().slice(0, 10);
}

function makeCodeError(code, message, extra = {}) {
  const err = new Error(message);
  err.code = code;
  Object.assign(err, extra);
  return err;
}

function isKilled(opts = {}) {
  const env = opts.env || process.env;
  if (env && (String(env.DRAGON_V2_KILL) === '1' || String(env.DRAGON_V2_KILL || '').toLowerCase() === 'true')) {
    return { killed: true, reason: 'env:DRAGON_V2_KILL' };
  }
  const killFile = path.join(resolveV2Dir(opts), 'KILL');
  try {
    if (fs.existsSync(killFile)) {
      let reason = 'KILL file present';
      try {
        const text = fs.readFileSync(killFile, 'utf8').trim();
        if (text) reason = text.slice(0, 200);
      } catch {}
      return { killed: true, reason, file: killFile };
    }
  } catch {
    return { killed: true, reason: 'kill-switch check failed (fail-closed)' };
  }
  return { killed: false, reason: null };
}

function budgetFilePath(opts = {}) {
  return path.join(resolveV2Dir(opts), 'budget.json');
}

function loadBudgetDoc(opts = {}) {
  const fp = budgetFilePath(opts);
  try {
    const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
    if (parsed && typeof parsed === 'object' && parsed.days && typeof parsed.days === 'object') {
      return parsed;
    }
  } catch {}
  return { version: 1, days: {} };
}

function saveBudgetDocAtomic(doc, opts = {}) {
  const fp = budgetFilePath(opts);
  const dir = path.dirname(fp);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = fp + '.' + process.pid + '.' + crypto.randomBytes(4).toString('hex') + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, fp);
}

function readBudget(opts = {}) {
  const env = opts.env || process.env;
  const date = utcDateKey(opts.now);
  const capUsd = dailyCapUsd(env);
  const doc = loadBudgetDoc(opts);
  const day = doc.days[date] || { totalUsd: 0, entries: [] };
  const totalUsd = Number(day.totalUsd) || 0;
  return {
    date,
    totalUsd,
    capUsd,
    remainingUsd: Math.max(0, Number((capUsd - totalUsd).toFixed(6))),
    entries: Array.isArray(day.entries) ? day.entries : [],
  };
}

function assertAllowed(opts = {}) {
  const env = opts.env || process.env;
  const kill = isKilled({ dir: opts.dir, env });
  if (kill.killed) {
    throw makeCodeError('V2_KILLED', 'Dragon v2 kill-switch active: ' + kill.reason, { reason: kill.reason });
  }
  const feature = opts.feature;
  if (feature) {
    const flags = getFlags(env);
    if (Object.prototype.hasOwnProperty.call(flags, feature) && !flags[feature]) {
      throw makeCodeError('V2_FEATURE_DISABLED', 'Dragon v2 feature disabled: ' + feature, { feature });
    }
  }
  const estimatedUsd = Number(opts.estimatedUsd || 0);
  if (!Number.isFinite(estimatedUsd) || estimatedUsd < 0) {
    throw makeCodeError('V2_BUDGET_INVALID', 'Invalid estimatedUsd value');
  }
  if (estimatedUsd > 0) {
    const b = readBudget({ dir: opts.dir, env, now: opts.now });
    if (b.totalUsd + estimatedUsd > b.capUsd + 1e-9) {
      throw makeCodeError(
        'V2_BUDGET_EXCEEDED',
        `Daily v2 budget exceeded ($${(b.totalUsd + estimatedUsd).toFixed(4)} > $${b.capUsd.toFixed(2)})`,
        { date: b.date, totalUsd: b.totalUsd, estimatedUsd, capUsd: b.capUsd }
      );
    }
  }
  return { ok: true };
}

function recordSpend(opts = {}) {
  const env = opts.env || process.env;
  const usd = Math.max(0, Number(opts.usd || 0));
  const date = utcDateKey(opts.now);
  const capUsd = dailyCapUsd(env);
  const doc = loadBudgetDoc(opts);
  if (!doc.days[date]) doc.days[date] = { totalUsd: 0, entries: [] };
  const day = doc.days[date];
  day.totalUsd = Number(((Number(day.totalUsd) || 0) + usd).toFixed(6));
  day.entries.push({
    ts: new Date(typeof opts.now === 'function' ? opts.now() : Date.now()).toISOString(),
    usd,
    provider: String(opts.provider || 'unknown').slice(0, 64),
    feature: String(opts.feature || 'unknown').slice(0, 64),
  });
  if (day.entries.length > 2000) day.entries = day.entries.slice(-2000);
  // Keep only last 30 days.
  const keys = Object.keys(doc.days).sort();
  while (keys.length > 30) {
    delete doc.days[keys.shift()];
  }
  saveBudgetDocAtomic(doc, opts);
  return {
    date,
    totalUsd: day.totalUsd,
    capUsd,
    remainingUsd: Math.max(0, Number((capUsd - day.totalUsd).toFixed(6))),
  };
}

module.exports = {
  FEATURE_ENV_MAP,
  DEFAULT_DAILY_USD_CAP,
  resolveV2Dir,
  getFlags,
  dailyCapUsd,
  utcDateKey,
  isKilled,
  readBudget,
  assertAllowed,
  recordSpend,
};
