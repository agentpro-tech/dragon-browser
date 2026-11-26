'use strict';
// Dragon Browser 2.0 · injection-shield.cjs
// Browser-level Taint Tracking + Cross-Origin Domain Capability Lock.
// Protects authenticated sessions from Indirect Prompt Injection in untrusted web content.

const crypto = require('node:crypto');

const DEFAULT_SENSITIVE_HOSTS = [
  'vietcombank.com.vn', 'techcombank.com.vn', 'tpb.vn', 'mbbank.com.vn', 'acb.com.vn',
  'paypal.com', 'stripe.com', 'wise.com', 'accounts.google.com', 'mail.google.com',
];

function originOf(url) {
  try { return new URL(String(url || '')).origin; } catch { return null; }
}

function hostOf(url) {
  try { return new URL(String(url || '')).hostname.toLowerCase(); } catch { return null; }
}

function extractText(payload) {
  if (typeof payload === 'string') return payload;
  if (!payload || typeof payload !== 'object') return '';
  if (typeof payload.text === 'string') return payload.text;
  if (Array.isArray(payload.elements)) {
    return payload.elements.map((e) => `${e.name || ''} ${e.ariaLabel || ''} ${e.text || ''}`).join('\n');
  }
  try { return JSON.stringify(payload).slice(0, 12000); } catch { return ''; }
}

function createInjectionShield({ reflexBrain, sensitiveHosts = DEFAULT_SENSITIVE_HOSTS } = {}) {
  if (!reflexBrain || typeof reflexBrain.screenInjection !== 'function') {
    throw new Error('injection-shield requires reflexBrain.screenInjection');
  }
  const sessions = new Map(); // sessionId -> { taintedOrigin, risk, findings, locked, ackHash }

  function sessionKey(sessionId) {
    return typeof sessionId === 'string' && sessionId ? sessionId : 'default';
  }

  async function tagObservation({ sessionId, origin, payload, activeGoal } = {}) {
    const sid = sessionKey(sessionId);
    const sample = extractText(payload);
    const scan = await reflexBrain.screenInjection({ text: sample, url: origin || '', activeGoal });
    const trust = {
      boundary: 'untrusted_web',
      origin: origin || null,
      tainted: Boolean(scan.tainted),
      risk: scan.risk || 'none',
      findings: Array.isArray(scan.findings) ? scan.findings : [],
    };
    if (trust.risk === 'high') {
      sessions.set(sid, {
        taintedOrigin: originOf(origin) || origin || null,
        risk: 'high',
        findings: trust.findings,
        locked: true,
        ackHash: null,
        detectedAt: Date.now(),
      });
    }
    if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
      return { ...payload, _trust: trust };
    }
    return { value: payload, _trust: trust };
  }

  function checkNavigation({ sessionId, targetUrl, method = 'navigate', allowlist = null } = {}) {
    const sid = sessionKey(sessionId);
    const state = sessions.get(sid);
    if (!state || !state.locked) {
      return { allowed: true };
    }
    const targetOrigin = originOf(targetUrl);
    const targetHost = hostOf(targetUrl);
    // Same-origin continuation stays allowed; cross-origin jumps while tainted require explicit ack.
    if (targetOrigin && state.taintedOrigin && targetOrigin === state.taintedOrigin) {
      return { allowed: true };
    }
    if (Array.isArray(allowlist) && targetOrigin && allowlist.includes(targetOrigin)) {
      const isSensitive = targetHost && sensitiveHosts.some((h) => targetHost === h || targetHost.endsWith('.' + h));
      if (!isSensitive) return { allowed: true };
    }
    const token = 'shack-' + crypto.randomBytes(16).toString('hex');
    state.ackHash = crypto.createHash('sha256').update(token).digest('hex');
    return {
      allowed: false,
      code: 'INJECTION_LOCKED',
      reason: `Blocked cross-origin ${method} to ${targetOrigin || targetUrl} after high-risk prompt injection on ${state.taintedOrigin}`,
      findings: state.findings,
      ackToken: token,
    };
  }

  function acknowledge({ sessionId, ackToken } = {}) {
    const sid = sessionKey(sessionId);
    const state = sessions.get(sid);
    if (!state || !state.locked || !state.ackHash || typeof ackToken !== 'string' || !ackToken) {
      return { ok: false, code: 'INVALID_ACK_TOKEN' };
    }
    const candidate = crypto.createHash('sha256').update(ackToken).digest('hex');
    const a = Buffer.from(candidate, 'hex');
    const b = Buffer.from(state.ackHash, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { ok: false, code: 'INVALID_ACK_TOKEN' };
    }
    // Single-use: clear lock and destroy hash immediately.
    state.locked = false;
    state.ackHash = null;
    state.acknowledgedAt = Date.now();
    return { ok: true, sessionId: sid };
  }

  function status(sessionId) {
    const sid = sessionKey(sessionId);
    const state = sessions.get(sid);
    if (!state) return { sessionId: sid, locked: false, risk: 'none', findings: [] };
    return {
      sessionId: sid,
      locked: Boolean(state.locked),
      risk: state.risk,
      taintedOrigin: state.taintedOrigin,
      findings: state.findings,
    };
  }

  return {
    tagObservation,
    checkNavigation,
    acknowledge,
    status,
  };
}

module.exports = {
  createInjectionShield,
  DEFAULT_SENSITIVE_HOSTS,
};
