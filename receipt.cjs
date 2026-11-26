'use strict';

const crypto = require('node:crypto');
const {
  CORRELATION_KEYS,
  redactedValue,
  redactReceiptStep,
  sanitiseCorrelation,
  isSanitisedCorrelationLabel,
} = require('./extension/redaction.js');
const { classifyModality } = require('./firewall.cjs');
// R1a: receipt.env.conditions is the forced environment a step ran under (env-core.js owns its shape).
const { validateConditionsRecord } = require('./extension/env-core.js');

const SCHEMA_VERSION = 1;
const TOP_KEYS = Object.freeze(['v', 'actionId', 'ts', 'durMs', 'lane', 'session', 'action', 'target', 'input', 'postcondition', 'policyRef', 'firewall', 'evidenceRef', 'correlation', 'env']);
const REQUIRED_TOP_KEYS = Object.freeze(TOP_KEYS.filter((key) => key !== 'correlation' && key !== 'env'));
const ENV_KEYS = Object.freeze(['viewport', 'build']);
const ENV_OPTIONAL_KEYS = Object.freeze(['conditions']);
const INPUT_KINDS = Object.freeze(['pointer', 'key', 'insertText', 'nav', 'file', 'eval', 'env']);
const VIEWPORT_KEYS = Object.freeze(['w', 'h', 'dpr']);
const BUILD_KEYS = Object.freeze(['extVersion', 'gitSha']);
const VALUE_KEYS = Object.freeze(['redacted', 'present', 'length']);

function validateReceipt(r) {
  const errors = [];
  if (!r || typeof r !== 'object' || Array.isArray(r)) return { valid: false, errors: ['receipt must be an object'] };
  if (r.v === 1 && r.error === 'RECEIPT_EMIT_FAILED') {
    if (typeof r.actionId !== 'string' || !r.actionId) errors.push('actionId must be a non-empty string');
    if (typeof r.ts !== 'number' || !Number.isFinite(r.ts)) errors.push('ts must be a finite number');
    for (const key of Object.keys(r)) if (!['v', 'error', 'actionId', 'ts'].includes(key)) errors.push('unknown degraded receipt key: ' + key);
    return errors.length ? { valid: false, errors } : { valid: true };
  }
  for (const key of REQUIRED_TOP_KEYS) if (!Object.prototype.hasOwnProperty.call(r, key)) errors.push('missing top-level field: ' + key);
  for (const key of Object.keys(r)) if (!TOP_KEYS.includes(key)) errors.push('unknown top-level field: ' + key);
  if (r.v !== 1) errors.push('v must equal 1');
  if (typeof r.actionId !== 'string' || !r.actionId) errors.push('actionId must be a non-empty string');
  if (typeof r.ts !== 'number' || !Number.isFinite(r.ts)) errors.push('ts must be a finite number');
  if (typeof r.durMs !== 'number' || !Number.isFinite(r.durMs) || r.durMs < 0) errors.push('durMs must be a non-negative number');
  if (!['A', 'B'].includes(r.lane)) errors.push('lane must be A or B');
  validateSession(r.session, errors);
  validateAction(r.action, errors);
  validateTarget(r.target, errors);
  validateInput(r.input, errors);
  validatePostcondition(r.postcondition, errors);
  if (!(r.policyRef === null || r.policyRef === 'default-allow' || /^pol:[0-9a-f]+$/.test(String(r.policyRef || '')))) errors.push('policyRef must be null, default-allow, or pol:<hex>');
  if (!r.firewall || typeof r.firewall !== 'object' || Array.isArray(r.firewall)) errors.push('firewall must be an object');
  else {
    if (r.firewall.hook !== 'pre-dispatch') errors.push('firewall.hook must be pre-dispatch');
    if (!['allow', 'deny'].includes(r.firewall.verdict)) errors.push('firewall.verdict must be allow or deny');
  }
  if (!(r.evidenceRef === null || typeof r.evidenceRef === 'string')) errors.push('evidenceRef must be string or null');
  if (Object.prototype.hasOwnProperty.call(r, 'correlation')) validateCorrelation(r.correlation, errors);
  if (Object.prototype.hasOwnProperty.call(r, 'env')) validateEnv(r.env, errors);
  return errors.length ? { valid: false, errors } : { valid: true };
}

function validateCorrelation(correlation, errors) {
  if (!correlation || typeof correlation !== 'object' || Array.isArray(correlation)) {
    errors.push('correlation must be a non-empty object');
    return;
  }
  const keys = Object.keys(correlation);
  if (!keys.length) errors.push('correlation must not be empty');
  for (const key of keys) {
    if (!CORRELATION_KEYS.includes(key)) errors.push('correlation unknown key: ' + key);
    else if (!isSanitisedCorrelationLabel(correlation[key])) errors.push('correlation.' + key + ' must be a sanitized string');
  }
}

function validateEnv(env, errors) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    errors.push('env must be an object');
    return;
  }
  for (const key of ENV_KEYS) if (!Object.prototype.hasOwnProperty.call(env, key)) errors.push('env missing: ' + key);
  for (const key of Object.keys(env)) if (!ENV_KEYS.includes(key) && !ENV_OPTIONAL_KEYS.includes(key)) errors.push('env unknown key: ' + key);
  if (Object.prototype.hasOwnProperty.call(env, 'conditions')) validateConditionsRecord(env.conditions, errors);

  if (env.viewport !== null) {
    const viewport = env.viewport;
    if (!viewport || typeof viewport !== 'object' || Array.isArray(viewport)) errors.push('env.viewport must be an object or null');
    else {
      for (const key of VIEWPORT_KEYS) if (!Object.prototype.hasOwnProperty.call(viewport, key)) errors.push('env.viewport missing: ' + key);
      for (const key of Object.keys(viewport)) if (!VIEWPORT_KEYS.includes(key)) errors.push('env.viewport unknown key: ' + key);
      for (const key of VIEWPORT_KEYS) if (typeof viewport[key] !== 'number' || !Number.isFinite(viewport[key]) || viewport[key] <= 0) errors.push('env.viewport.' + key + ' must be a positive finite number');
    }
  }

  const build = env.build;
  if (!build || typeof build !== 'object' || Array.isArray(build)) errors.push('env.build must be an object');
  else {
    for (const key of BUILD_KEYS) if (!Object.prototype.hasOwnProperty.call(build, key)) errors.push('env.build missing: ' + key);
    for (const key of Object.keys(build)) if (!BUILD_KEYS.includes(key)) errors.push('env.build unknown key: ' + key);
    if (typeof build.extVersion !== 'string' || !build.extVersion) errors.push('env.build.extVersion must be a non-empty string');
    if (!(build.gitSha === null || typeof build.gitSha === 'string')) errors.push('env.build.gitSha must be string or null');
  }
}

function validateSession(s, errors) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return errors.push('session must be an object');
  if (typeof s.sessionId !== 'string' || !s.sessionId) errors.push('session.sessionId must be a non-empty string');
  if (!(s.nonce === null || typeof s.nonce === 'string')) errors.push('session.nonce must be string or null');
  if (typeof s.tabId !== 'number' || !Number.isFinite(s.tabId)) errors.push('session.tabId must be a finite number');
  if (typeof s.windowId !== 'number' || !Number.isFinite(s.windowId)) errors.push('session.windowId must be a finite number');
  if (typeof s.browserInstanceId !== 'string' || !s.browserInstanceId) errors.push('session.browserInstanceId must be a non-empty string');
}
function validateAction(a, errors) {
  if (!a || typeof a !== 'object' || Array.isArray(a)) return errors.push('action must be an object');
  if (typeof a.method !== 'string' || !a.method) errors.push('action.method must be a non-empty string');
  if (!(a.step === null || typeof a.step === 'object' || typeof a.step === 'string')) errors.push('action.step must be null, string, or object');
}
function validateTarget(t, errors) {
  if (!t || typeof t !== 'object' || Array.isArray(t)) return errors.push('target must be an object');
  if (!t.requested || typeof t.requested !== 'object' || !['selector', 'text', 'xy'].includes(t.requested.kind)) errors.push('target.requested.kind must be selector, text, or xy');
  if (!t.requested || typeof t.requested.value !== 'string') errors.push('target.requested.value must be a string');
  if (!t.resolved || typeof t.resolved !== 'object' || Array.isArray(t.resolved)) errors.push('target.resolved must be an object');
}
function validateInput(input, errors) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return errors.push('input must be an object');
  if (!INPUT_KINDS.includes(input.kind)) errors.push('input.kind is invalid');
  if (typeof input.trusted !== 'boolean') errors.push('input.trusted must be boolean');
  const v = input.valueSnapshot;
  if (!v || typeof v !== 'object' || Array.isArray(v)) return errors.push('input.valueSnapshot must be an object');
  for (const key of VALUE_KEYS) if (!Object.prototype.hasOwnProperty.call(v, key)) errors.push('input.valueSnapshot missing: ' + key);
  for (const key of Object.keys(v)) if (!VALUE_KEYS.includes(key)) errors.push('input.valueSnapshot unknown key: ' + key);
  if (typeof v.redacted !== 'boolean') errors.push('input.valueSnapshot.redacted must be boolean');
  if (typeof v.present !== 'boolean') errors.push('input.valueSnapshot.present must be boolean');
  if (!(v.length === null || (typeof v.length === 'number' && v.length >= 0))) errors.push('input.valueSnapshot.length must be number or null');
}
function validatePostcondition(p, errors) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return errors.push('postcondition must be an object');
  if (!['value-verify', 'dom-present', 'nav-complete', 'none'].includes(p.checked)) errors.push('postcondition.checked is invalid');
  if (typeof p.pass !== 'boolean') errors.push('postcondition.pass must be boolean');
  if (Object.prototype.hasOwnProperty.call(p, 'dialogRisk') && !['destructive', 'benign'].includes(p.dialogRisk)) errors.push('postcondition.dialogRisk must be destructive or benign');
}

function actionId() { return 'act-' + Date.now().toString(36) + '-' + crypto.randomBytes(6).toString('hex'); }
function degradedReceipt(id, ts) { return { v: 1, error: 'RECEIPT_EMIT_FAILED', actionId: id || actionId(), ts: ts || Date.now() }; }
function createReceipt(opts) {
  opts = opts || {};
  const id = opts.actionId || actionId();
  const ts = Number(opts.ts) || Date.now();
  const inputValue = Object.prototype.hasOwnProperty.call(opts, 'inputValue') ? opts.inputValue : null;
  const receipt = {
    v: 1, actionId: id, ts, durMs: Math.max(0, Number(opts.durMs) || 0), lane: opts.lane === 'B' ? 'B' : 'A',
    session: {
      sessionId: String(opts.sessionId || 'default'), nonce: opts.nonce == null ? null : String(opts.nonce),
      tabId: typeof opts.tabId === 'number' ? opts.tabId : 0, windowId: typeof opts.windowId === 'number' ? opts.windowId : 0,
      browserInstanceId: String(opts.browserInstanceId || 'bi-bridge'),
    },
    action: { method: String(opts.method || 'unknown'), step: sanitiseStep(opts.step) },
    target: { requested: normaliseRequested(opts), resolved: normaliseResolved(opts.resolved) },
    input: { kind: normaliseInputKind(opts.inputKind, opts.method), trusted: opts.trusted !== false, valueSnapshot: redactedValue(inputValue) },
    postcondition: { checked: opts.postcondition || 'none', pass: opts.pass !== false,
      ...(['destructive', 'benign'].includes(opts.dialogRisk) ? { dialogRisk: opts.dialogRisk } : {}) },
    policyRef: opts.policyRef == null ? null : (/^pol:[0-9a-f]+$/.test(String(opts.policyRef)) ? String(opts.policyRef) : 'default-allow'),
    firewall: { hook: 'pre-dispatch', verdict: opts.verdict === 'deny' ? 'deny' : 'allow' },
    evidenceRef: opts.evidenceRef == null ? null : String(opts.evidenceRef),
  };
  const correlation = sanitiseCorrelation(opts.correlation);
  if (correlation) receipt.correlation = correlation;
  if (opts.env !== undefined) receipt.env = opts.env;
  return validateReceipt(receipt).valid ? receipt : degradedReceipt(id, ts);
}
function normaliseRequested(opts) {
  let kind = opts.targetKind;
  let value = opts.targetValue;
  if (!kind) {
    if (opts.selector != null) { kind = 'selector'; value = opts.selector; }
    else if (/type|fill|clear|paste/i.test(String(opts.method || ''))) { kind = 'selector'; value = ''; }
    else if (opts.text != null) { kind = 'text'; value = opts.text; }
    else { kind = 'xy'; value = opts.x != null && opts.y != null ? opts.x + ',' + opts.y : ''; }
  }
  return { kind: ['selector', 'text', 'xy'].includes(kind) ? kind : 'selector', value: String(value == null ? '' : value) };
}
function sanitiseStep(step) {
  return redactReceiptStep(step);
}
function normaliseResolved(value) {
  value = value && typeof value === 'object' ? value : {};
  return { chain: String(value.chain || ''), x: Number(value.x) || 0, y: Number(value.y) || 0, w: Number(value.w) || 0, h: Number(value.h) || 0 };
}
function normaliseInputKind(kind, method) {
  if (INPUT_KINDS.includes(kind)) return kind;
  const modality = classifyModality(method, null);
  if (modality) return modality;
  if (/^(env|sensors|frames)\./.test(String(method || ''))) return 'env';
  method = String(method || '').toLowerCase();
  if (/upload|download/.test(method)) return 'file';
  return 'pointer';
}

module.exports = { SCHEMA_VERSION, validateReceipt, redactedValue, createReceipt, degradedReceipt, sanitiseCorrelation };
