'use strict';

const crypto = require('node:crypto');
const { contentHashNode } = require('./extension/content-hash.js');
const contentHash = (value) => contentHashNode(value, crypto);
const { sliceSince, applyByteBudget } = require('./diag.cjs');
const {
  sanitiseCorrelationLabel,
  isSanitisedCorrelationLabel,
} = require('./extension/redaction.js');

// 'scan' is the additive B1b evidence kind for scanPage/scanSite. The envelope
// fields {v,kind,ts,correlationId,contentHash,ref,meta?} stay frozen; only the
// kind vocabulary grows.
// R1a adds 'sensor' (sensors.read), 'paint' (paintSnapshot) and 'frames' (frames.stop): same frozen envelope.
const EVIDENCE_KINDS = Object.freeze(['screenshot', 'dom', 'console', 'network', 'recording', 'scan', 'visual-diff', 'sensor', 'paint', 'frames']);
const TOP_KEYS = Object.freeze(['v', 'kind', 'ts', 'correlationId', 'contentHash', 'ref', 'meta']);
const REQUIRED_KEYS = Object.freeze(TOP_KEYS.filter((key) => key !== 'meta'));
const META_KEYS = Object.freeze(['cursor', 'truncated', 'omitted']);

function normaliseMeta(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const meta = {};
  for (const key of META_KEYS) if (Object.prototype.hasOwnProperty.call(value, key)) meta[key] = value[key];
  return Object.keys(meta).length ? meta : undefined;
}

function makeEvidence(opts) {
  opts ||= {};
  const hash = contentHash(opts.payload);
  const evidence = {
    v: 1,
    kind: opts.kind,
    ts: typeof opts.ts === 'number' && Number.isFinite(opts.ts) ? opts.ts : Date.now(),
    correlationId: sanitiseCorrelationLabel(opts.correlationId),
    contentHash: hash,
    ref: opts.ref === undefined ? 'observation:' + hash.slice('sha256:'.length) : opts.ref,
  };
  const meta = normaliseMeta(opts.meta);
  if (meta) evidence.meta = meta;
  return evidence;
}

function validateEvidence(evidence) {
  const errors = [];
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) return { valid: false, errors: ['evidence must be an object'] };
  for (const key of REQUIRED_KEYS) if (!Object.prototype.hasOwnProperty.call(evidence, key)) errors.push('missing evidence field: ' + key);
  for (const key of Object.keys(evidence)) if (!TOP_KEYS.includes(key)) errors.push('unknown evidence field: ' + key);
  if (evidence.v !== 1) errors.push('v must equal 1');
  if (!EVIDENCE_KINDS.includes(evidence.kind)) errors.push('kind is invalid');
  if (typeof evidence.ts !== 'number' || !Number.isFinite(evidence.ts)) errors.push('ts must be a finite number');
  if (!(evidence.correlationId === null || isSanitisedCorrelationLabel(evidence.correlationId))) errors.push('correlationId must be a sanitized string or null');
  if (!/^sha256:[0-9a-f]{64}$/.test(String(evidence.contentHash || ''))) errors.push('contentHash must be sha256:<64 hex>');
  if (!(evidence.ref === null || parseEvidenceRef(evidence.ref))) errors.push('ref must resolve or be null');
  if (Object.prototype.hasOwnProperty.call(evidence, 'meta')) validateMeta(evidence.meta, errors);
  return errors.length ? { valid: false, errors } : { valid: true };
}

function validateMeta(meta, errors) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
    errors.push('meta must be a non-empty object');
    return;
  }
  const keys = Object.keys(meta);
  if (!keys.length) errors.push('meta must not be empty');
  for (const key of keys) if (!META_KEYS.includes(key)) errors.push('meta unknown key: ' + key);
  if (Object.prototype.hasOwnProperty.call(meta, 'cursor') && (typeof meta.cursor !== 'number' || !Number.isFinite(meta.cursor))) errors.push('meta.cursor must be a finite number');
  if (Object.prototype.hasOwnProperty.call(meta, 'truncated') && typeof meta.truncated !== 'boolean') errors.push('meta.truncated must be boolean');
  if (Object.prototype.hasOwnProperty.call(meta, 'omitted') && (!Number.isInteger(meta.omitted) || meta.omitted < 0)) errors.push('meta.omitted must be a non-negative integer');
}

function parseEvidenceRef(ref) {
  if (typeof ref !== 'string' || !ref) return null;
  if (/^receipts-\d{8}\.jsonl#.+/.test(ref)) return { scheme: 'receipt', id: ref };
  const separator = ref.indexOf(':');
  if (separator <= 0 || separator === ref.length - 1) return null;
  const scheme = ref.slice(0, separator);
  if (!['receipt', 'artifact', 'recording', 'observation'].includes(scheme)) return null;
  return { scheme, id: ref.slice(separator + 1) };
}

module.exports = {
  EVIDENCE_KINDS,
  contentHash,
  makeEvidence,
  validateEvidence,
  parseEvidenceRef,
  sliceSince,
  applyByteBudget,
};
