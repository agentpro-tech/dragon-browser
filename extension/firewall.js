(function installDragonFirewall(root) {
  'use strict';

  // Direct mutating RPCs that must pass the same pre-dispatch firewall as the
  // lower-level trusted primitives. Exporting the list keeps coverage scanners
  // and the MV3 runtime on the same definition.
  const CRITICAL_RPC_METHODS = Object.freeze([
    'openTab', 'closeTab', 'navigate', 'navigateTab', 'trustedClick', 'scroll',
    'drag', 'clear', 'humanMove', 'trustedType', 'pressKey', 'dismissObstacle',
    'handleDialog', 'awaitDownload', 'clickText', 'fillField', 'selectOption',
    'menuSelect', 'actAndWait', 'uploadFile', 'clickSelector', 'executeJs',
    'contextClick', 'rightClick', 'contextMenuSelect', 'keyChord', 'hover', 'trustedScroll',
    'dragDrop', 'clickVision', 'goto', 'reloadTab', 'goBack', 'goForward', 'setActiveTab',
    'showTab',   // 1.8 A2: activate + bring forward (same gate as setActiveTab)
    'emulateViewport',
    // R1a: environment conditions, sensors and the frame window change what the tab runs under,
    // so they take the session gate and carry a receipt (env.conditions) like trusted actions.
    'env.set', 'env.reset', 'env.release', 'sensors.start', 'sensors.stop', 'frames.start', 'frames.mark', 'frames.stop',
    'frames.trial',
  ]);

  // 1.7.1: a session reads and scripts the page unless it asks for forbidSyntheticDOM:true (QA sessions do).
  const DEFAULT_POLICY = Object.freeze({
    allowedInput: Object.freeze(['pointer', 'key']),
    requireTrusted: true,
    forbidSyntheticDOM: false,
    expiry: null,
  });
  // A policy that expired falls back to this, never to something looser than it was.
  const EXPIRED_POLICY = Object.freeze({
    allowedInput: Object.freeze(['pointer', 'key']),
    requireTrusted: true,
    forbidSyntheticDOM: true,
    expiry: null,
  });

  function normalisePolicy(value) {
    value = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    const allowedInput = Array.isArray(value.allowedInput)
      ? value.allowedInput.filter((kind, index, all) => (kind === 'pointer' || kind === 'key') && all.indexOf(kind) === index)
      : DEFAULT_POLICY.allowedInput.slice();
    const expiry = value.expiry == null ? null : Number(value.expiry);
    const policy = {
      allowedInput,
      requireTrusted: typeof value.requireTrusted === 'boolean' ? value.requireTrusted : DEFAULT_POLICY.requireTrusted,
      forbidSyntheticDOM: typeof value.forbidSyntheticDOM === 'boolean' ? value.forbidSyntheticDOM : DEFAULT_POLICY.forbidSyntheticDOM,
      expiry: Number.isFinite(expiry) ? expiry : null,
    };
    if (Number.isFinite(value.setAt)) policy.setAt = Number(value.setAt);
    if (typeof value.locked === 'boolean') policy.locked = value.locked;
    return policy;
  }

  function resolvePolicy(binding, nowMs) {
    binding = binding && typeof binding === 'object' && !Array.isArray(binding) ? binding : {};
    const hasPolicy = binding.policy && typeof binding.policy === 'object' && !Array.isArray(binding.policy);
    if (!hasPolicy) return { policy: normalisePolicy(DEFAULT_POLICY), expired: false, source: 'default' };
    const policy = normalisePolicy(binding.policy);
    const now = Number(nowMs);
    if (policy.expiry != null && Number.isFinite(now) && now > policy.expiry) {
      return { policy: normalisePolicy(EXPIRED_POLICY), expired: true, source: 'expired-default' };
    }
    return { policy, expired: false, source: 'binding' };
  }

  const POINTER_METHODS = Object.freeze([
    'trustedClick', 'clickSelector', 'clickText', 'contextClick', 'rightClick',
    'contextMenuSelect', 'hover', 'trustedScroll', 'scroll', 'dragDrop', 'drag',
    'humanMove', 'selectOption', 'menuSelect', 'dismissObstacle', 'actAndWait',
    'clickVision',
  ]);
  const KEY_METHODS = Object.freeze([
    'trustedType', 'pressKey', 'keyChord', 'clear', 'fillField', 'handleDialog',
  ]);
  const NAV_METHODS = Object.freeze(['navigate', 'goto', 'openTab', 'closeTab', 'navigateTab', 'reloadTab', 'goBack', 'goForward', 'setActiveTab', 'showTab']);

  // 1.6.11 raw trusted input: the modalities a {raw:[...]} event list uses, pointer first.
  // A raw step is checked against the session policy for every modality it carries.
  const RAW_POINTER_KEYS = ['mouse', 'wheel', 'touch'];
  const RAW_KEY_KEYS = ['keyDown', 'keyUp', 'text'];
  function rawModalities(events) {
    const list = Array.isArray(events) ? events : [];
    const has = (keys) => list.some((ev) => ev && typeof ev === 'object' && keys.some((key) => Object.prototype.hasOwnProperty.call(ev, key)));
    const out = [];
    if (has(RAW_POINTER_KEYS) || !list.length) out.push('pointer');
    if (has(RAW_KEY_KEYS)) out.push('key');
    return out;
  }

  function classifyModality(method, step) {
    method = String(method || '');
    if (method === 'do' && step && typeof step === 'object') {
      const has = (keys) => keys.some((key) => Object.prototype.hasOwnProperty.call(step, key));
      if (has(['read', 'eval', 'permissions', 'readClipboard'])) return 'eval';
      if (Object.prototype.hasOwnProperty.call(step, 'assert')) {
        const a = step.assert;
        if (typeof a === 'string') return 'eval';
        if (a && typeof a === 'object' && !Array.isArray(a) && (a.js != null || a.expr != null || a.expression != null)) return 'eval';
        // assert on {text|selector} presence only is non-eval (harmless: evaluates "false")
      }
      if (has(['raw'])) return rawModalities(step.raw)[0] || 'pointer';
      if (has(['click', 'clickXY', 'clickSelector', 'clickVision', 'contextClick', 'rightClick', 'contextSelect', 'hover', 'scroll', 'drag', 'select', 'menuSelect', 'dismiss', 'swipe', 'pinch', 'pullToRefresh'])) return 'pointer';
      if (has(['chord', 'type', 'fill', 'clear', 'key', 'dialog'])) return 'key';
      if (has(['goto', 'navigate'])) return 'nav';
      return null;
    }
    if (method === 'executeJs') return 'eval';
    if (POINTER_METHODS.includes(method)) return 'pointer';
    if (KEY_METHODS.includes(method)) return 'key';
    if (NAV_METHODS.includes(method)) return 'nav';
    return null;
  }

  function classifyDialogRisk(type, text) {
    type = String(type || '').toLowerCase();
    if (type === 'beforeunload') return 'destructive';
    if (type === 'alert' || (type !== 'confirm' && type !== 'prompt')) return 'benign';
    const normalised = String(text || '').toLowerCase().normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/\s+/g, ' ').trim();
    const destructive = /\b(?:delete|remove|discard|erase|destroy|leave|reset|overwrite)\b|close\s+without\s+sav|without\s+sav|lose\s+(?:your\s+)?changes|\b(?:xoa|huy|bo\s+thay\s+doi|roi\s+khoi|dong\s+ma\s+khong\s+luu|khong\s+luu)\b/;
    return destructive.test(normalised) ? 'destructive' : 'benign';
  }

  function policyShape(policy) {
    const p = normalisePolicy(policy || DEFAULT_POLICY);
    return {
      allowedInput: p.allowedInput.slice(),
      requireTrusted: p.requireTrusted,
      forbidSyntheticDOM: p.forbidSyntheticDOM,
      expiry: p.expiry,
    };
  }

  function policyRef(policy) {
    if (policy == null) return 'default-allow';
    const p = policyShape(policy);
    const canonical = JSON.stringify({
      allowedInput: p.allowedInput.slice().sort(),
      requireTrusted: p.requireTrusted,
      forbidSyntheticDOM: p.forbidSyntheticDOM,
      expiry: p.expiry,
    });
    let hash = 0x811c9dc5;
    for (let i = 0; i < canonical.length; i++) {
      hash ^= canonical.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return 'pol:' + hash.toString(16).padStart(8, '0');
  }

  function policyAuditEvent(fields) {
    fields = fields && typeof fields === 'object' ? fields : {};
    const knownKinds = ['deny', 'expired', 'lock', 'setPolicy'];
    return {
      v: 1,
      kind: knownKinds.includes(fields.kind) ? fields.kind : 'deny',
      ts: Number.isFinite(Number(fields.ts)) ? Number(fields.ts) : 0,
      sessionId: String(fields.sessionId || 'default'),
      actionId: String(fields.actionId || ''),
      code: String(fields.code || ''),
      method: String(fields.method || ''),
      inputKind: fields.inputKind === 'pointer' || fields.inputKind === 'key' || fields.inputKind === 'nav' || fields.inputKind === 'eval' ? fields.inputKind : null,
      policy: policyShape(fields.policy),
    };
  }

  // The checkFirewall(ctx) signature is frozen by docs/spec-p0.md. Phase 2 may
  // replace this body, but callers must keep using this one pre-dispatch checkpoint.
  function checkFirewall(ctx) {
    ctx = ctx && typeof ctx === 'object' ? ctx : {};
    const session = ctx.session && typeof ctx.session === 'object' ? ctx.session : {};
    const policyAttached = session.policy && typeof session.policy === 'object' && !Array.isArray(session.policy);
    const policy = policyAttached ? session.policy : null;
    if (session.circuitOpen === true) {
      return {
        allow: false,
        code: 'CIRCUIT_OPEN',
        reason: 'session circuit is open',
        safeAlternative: 'session.acknowledge',
        ...(session.circuitActionId ? { actionId: session.circuitActionId } : {}),
      };
    }
    if (ctx.syntheticRequested === true) {
      return { allow: false, code: 'SYNTHETIC_FORBIDDEN', reason: 'trusted actions cannot request a synthetic DOM path', safeAlternative: 'use a trusted input primitive' };
    }
    const effectiveForbidSyntheticDOM = policyAttached ? policy.forbidSyntheticDOM === true : session.forbidSyntheticDOM === true;
    if (effectiveForbidSyntheticDOM && (ctx.method === 'executeJs' || ctx.inputKind === 'eval' || ctx.evalRequested === true)) {
      return { allow: false, code: 'SYNTHETIC_FORBIDDEN', reason: 'session forbids synthetic DOM', safeAlternative: 'use a trusted input primitive' };
    }
    const explicitBinding = session.nonce != null || session.browserInstanceId != null;
    const browserMismatch = session.liveBrowserInstanceId != null && session.browserInstanceId !== session.liveBrowserInstanceId;
    const nonceMismatch = session.liveNonce != null && session.nonce !== session.liveNonce;
    if (explicitBinding && (browserMismatch || nonceMismatch || session.bindingMatches === false)) {
      return { allow: false, code: 'SESSION_MISMATCH', reason: 'session binding is stale or does not match the live browser instance', safeAlternative: 'use the nonce returned by session.create (session.list never returns nonces), or create a new sessionId' };
    }
    if (policyAttached && (ctx.inputKind === 'pointer' || ctx.inputKind === 'key') && (!Array.isArray(policy.allowedInput) || !policy.allowedInput.includes(ctx.inputKind))) {
      return {
        allow: false,
        code: 'MODALITY_VIOLATION',
        reason: 'input modality ' + ctx.inputKind + ' is not allowed by the session policy',
        safeAlternative: ctx.inputKind === 'pointer'
          ? 'use keyboard navigation: pressKey Tab/Enter or a key chord'
          : 'use pointer: trustedClick the target',
      };
    }
    if (ctx.trusted === false && (!policyAttached || policy.requireTrusted !== false)) {
      return { allow: false, code: 'TRUST_REQUIRED', reason: 'session policy requires trusted browser input', safeAlternative: 'use a trusted input primitive' };
    }
    return { allow: true };
  }

  const api = Object.freeze({
    checkFirewall,
    CRITICAL_RPC_METHODS,
    DEFAULT_POLICY,
    resolvePolicy,
    classifyModality,
    rawModalities,
    classifyDialogRisk,
    policyRef,
    policyAuditEvent,
  });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonFirewall = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
