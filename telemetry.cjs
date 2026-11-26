'use strict';

/*
 * Dragon Browser · B1b telemetry — dependency-free.
 *
 * Telemetry is additive on the SAME RPC response envelope (spec §4). Structured
 * methods receive result.telemetry; raw-result methods such as executeJs receive
 * top-level telemetry so their result value remains byte-for-byte compatible.
 * It is not a new transport and it never touches the closed receipt v1 or
 * evidence schemas. server.js attaches it through one global /rpc serialization
 * funnel: durMs starts when the HTTP RPC is accepted; bytesOut is the UTF-8 byte
 * count of the result BEFORE telemetry is attached.
 */

// Retryability of a terminal reason when the result does not state its own.
// Ordinary success is `complete` → not retryable; a budget cut can be retried
// with a larger budget; caps and cancellation are caller decisions, not retries.
const RETRYABLE_BY_REASON = Object.freeze({
  'complete': false,
  'budget-time': true,
  'budget-bytes': true,
  'budget-tokens': true,
  'cap-pages': false,
  'cap-depth': false,
  'cancelled': false,
  'error': false,
});

function utf8Bytes(value) {
  try { return Buffer.byteLength(JSON.stringify(value) || '', 'utf8'); } catch (_) { return 0; }
}

function terminalReasonOf(result) {
  if (result && typeof result.terminalReason === 'string' && result.terminalReason) return result.terminalReason;
  if (result && result.ok === false) return 'error';
  return 'complete';
}

function retryableOf(result, reason) {
  if (result && typeof result.retryable === 'boolean') return result.retryable;
  return RETRYABLE_BY_REASON[reason] != null ? RETRYABLE_BY_REASON[reason] : false;
}

function evidenceRefOf(result) {
  if (!result || typeof result !== 'object') return null;
  if (result.evidence && typeof result.evidence.ref === 'string') return result.evidence.ref;
  if (typeof result.evidenceRef === 'string') return result.evidenceRef;
  return null;
}

// makeTelemetry — normalize a measured telemetry record for an RPC result.
function makeTelemetry(fields) {
  fields = fields || {};
  const t = {
    durMs: Math.max(0, Number(fields.durMs) || 0),
    bytesOut: Math.max(0, Number(fields.bytesOut) || 0),
    terminalReason: String(fields.terminalReason || 'complete'),
    retryable: !!fields.retryable,
    evidenceRef: typeof fields.evidenceRef === 'string' ? fields.evidenceRef : null,
  };
  if (fields.tokensEst != null && Number.isFinite(Number(fields.tokensEst))) t.tokensEst = Number(fields.tokensEst);
  return t;
}

// attachRpcEnvelope — measure and attach telemetry to the RPC envelope in place.
// rawResult preserves arbitrary result values by attaching telemetry to body.
// startMs = when the HTTP RPC was accepted; endMs = now. Returns the same body.
function attachRpcEnvelope(body, startMs, endMs, options) {
  if (!body || typeof body !== 'object' || !Object.prototype.hasOwnProperty.call(body, 'result')) return body;
  options = options || {};
  const result = body.result;
  const reason = terminalReasonOf(result);
  const resultIsObject = !!result && typeof result === 'object';
  const existing = resultIsObject && result.telemetry && typeof result.telemetry === 'object' && !Array.isArray(result.telemetry)
    ? result.telemetry : null;
  // bytesOut = size of the result BEFORE telemetry is attached (do not count our
  // own annotation), preferring an existing scan telemetry field is wrong here —
  // this is the wire size of the whole result.
  const priorTelemetry = existing;
  if (existing && !options.rawResult) delete result.telemetry;
  const bytesOut = utf8Bytes(result);
  const measured = makeTelemetry({
    durMs: (Number(endMs) || 0) - (Number(startMs) || 0),
    bytesOut,
    terminalReason: reason,
    retryable: retryableOf(result, reason),
    evidenceRef: evidenceRefOf(result),
    tokensEst: existing && existing.tokensEst != null ? existing.tokensEst
      : (resultIsObject && result.tokensEst != null ? result.tokensEst : undefined),
  });
  if (options.rawResult) {
    body.telemetry = measured;
    return body;
  }
  if (!resultIsObject) return body;
  // Preserve any scan-level counters (chunksScanned/chunksDeduped/…) alongside
  // the RPC-level measurements, without clobbering the authoritative wire size.
  result.telemetry = priorTelemetry ? Object.assign({}, priorTelemetry, measured) : measured;
  return body;
}

module.exports = { makeTelemetry, attachRpcEnvelope, RETRYABLE_BY_REASON };
