(function installDragonRedaction(root) {
  'use strict';
  const CORRELATION_KEYS = Object.freeze(['taskId', 'coverageDimension', 'variant', 'correlationId', 'revision']);
  const FORBIDDEN_LABEL_CHARS = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/g;
  const HAS_FORBIDDEN_LABEL_CHARS = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/;
  // Ref inputs are persisted in receipts/audit. Keep the same explicit-redaction
  // doctrine as receipt values: secret-shaped literals become a marker before any
  // deterministic digest is computed. The source is also passed into isolated
  // pageSnapshot execution, where this module is not directly visible.
  const REF_SENSITIVE_TEXT_SOURCE = String.raw`\b(password|passwd|passcode|pwd|secret|pin|otp|2fa|mfa|verification[-_\s]*code|api[-_\s]*(?:key|token)|authorization|bearer|cookie|session(?:[-_\s]*id)?|credit[-_\s]*card|card[-_\s]*number|cc[-_\s]*number|cvv|cvc|(?:access|refresh|id|auth|csrf|reset)[-_\s]*token|token)\b(\s*[:=]\s*)([^\s,;"'<>]+)`;
  // C2 field policy. A control is classified ONLY by what it declares — input type,
  // name, id, autocomplete. Page prose is never scanned, so nothing here can turn a
  // paragraph into a false positive. Callers that run inside an injected page function
  // cannot see this scope, so they rebuild the same policy from these two sources.
  const SECRET_FIELD_SOURCE = String.raw`password|passwd|passcode|pwd|(?:new|old|current|confirm|confirmation|repeat)[-_\s]*pass(?:word)?\b|\bpass(?!-(?:through|thru))\b|\bsecret\b|(?<![\w-])pin(?![\w-])|[-_\s]pin(?![\w-])|\bpin[-_]?(?:code|number|num)\b|otp|2fa|mfa|verification[-_\s]*code|api[-_\s]*(?:key|token)|authorization|bearer|cookie|session(?:[-_\s]*id)?|credit[-_\s]*card|card[-_\s]*number|cc[-_\s]*number|cvv|cvc|(?:access|refresh|id|auth|csrf|reset)[-_\s]*token\b|(?<!design[-_\s])(?<!css[-_\s])(?<!theme[-_\s])(?<!color[-_\s])(?<!spacing[-_\s])\btoken\b`;
  const PII_CONTROL_TYPES = Object.freeze(['email', 'tel']);
  // `\b` is the wrong boundary here: field names separate with `_`, which is a word
  // character, so `\bemail\b` misses `contact_email`. These lookarounds treat any
  // non-alphanumeric as a separator while still refusing `telemetry` for `tel`.
  const PII_FIELD_SOURCE = String.raw`(?<![A-Za-z0-9])(?:e[-_]?mail|tel|telephone|phone|mobile|street[-_\s]?address|address[-_\s]?line\d?|postal[-_\s]?code|zip[-_\s]?code|bday|birthday|birth[-_\s]?date|date[-_\s]?of[-_\s]?birth|given[-_\s]?name|family[-_\s]?name|first[-_\s]?name|last[-_\s]?name|full[-_\s]?name)(?![A-Za-z0-9])`;
  const SECRET_FIELD_RE = new RegExp(SECRET_FIELD_SOURCE, 'i');
  const PII_FIELD_RE = new RegExp(PII_FIELD_SOURCE, 'i');
  // Printable keystrokes ARE the typed text. Navigation keys stay readable so a
  // recording still shows what was pressed to move through a form.
  const NAVIGATION_KEY_RE = /^(?:Enter|Tab|Escape|Backspace|Delete|Insert|Home|End|PageUp|PageDown|Arrow(?:Up|Down|Left|Right)|Shift|Control|Alt|Meta|CapsLock|F\d{1,2})$/;

  function controlDeclaration(control) {
    if (!control || typeof control !== 'object') return { type: '', declared: '' };
    const attribute = typeof control.getAttribute === 'function' ? (n) => control.getAttribute(n) : () => null;
    const read = (n) => (control[n] == null || control[n] === '' ? attribute(n) : control[n]);
    return {
      type: String(read('type') || '').toLowerCase(),
      declared: [read('name'), read('id'), read('autocomplete')].filter(Boolean).join(' '),
    };
  }
  // → 'secret' | 'pii' | null. Secret wins: a `type=email` named `reset_token` is a secret.
  function privacyControlKind(control) {
    const { type, declared } = controlDeclaration(control);
    if (type === 'password' || SECRET_FIELD_RE.test(declared)) return 'secret';
    if (PII_CONTROL_TYPES.indexOf(type) >= 0 || PII_FIELD_RE.test(declared)) return 'pii';
    return null;
  }
  function redactRecordingKey(keyName) {
    const key = String(keyName == null ? '' : keyName);
    return NAVIGATION_KEY_RE.test(key) ? key : '[REDACTED]';
  }

  function redactRefText(value) {
    return String(value == null ? '' : value)
      .replace(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)[^/?#@]+@/, '$1[REDACTED]@')
      .replace(new RegExp(REF_SENSITIVE_TEXT_SOURCE, 'gi'), '$1$2[REDACTED]')
      .replace(/(?:\d[ -]?){13,19}/g, '[REDACTED]')
      .replace(/[A-Za-z0-9+/_=-]{32,}/g, '[REDACTED]');
  }

  function redactedValue(value) {
    return { redacted: true, present: value != null && String(value) !== '', length: value == null ? null : String(value).length };
  }
  function redactReceiptStep(step) {
    if (step == null) return null;
    if (typeof step === 'string') return step;
    if (!step || typeof step !== 'object' || Array.isArray(step)) return String(step);
    const safe = { ...step };
    for (const key of ['type', 'text', 'value', 'promptText']) {
      if (Object.prototype.hasOwnProperty.call(safe, key)) safe[key] = redactedValue(safe[key]);
    }
    // A non-object `fill` names the field only in the skill grammar {fill: selector, value}
    // (a `value` beside it and no selector). Every other shape carries a value in `fill`:
    // the do-step alias {fill: value, selector} with any selector type, a lone {fill}, or
    // both companions. Those are redacted like a typed value, refused steps included.
    const fillIsTarget = Object.prototype.hasOwnProperty.call(step, 'value') && step.selector == null;
    if (safe.fill != null && typeof safe.fill !== 'object' && !fillIsTarget) safe.fill = redactedValue(safe.fill);
    if (safe.fill && typeof safe.fill === 'object') {
      safe.fill = { ...safe.fill };
      if (Object.prototype.hasOwnProperty.call(safe.fill, 'value')) safe.fill.value = redactedValue(safe.fill.value);
    }
    if (safe.dialog && typeof safe.dialog === 'object') {
      safe.dialog = { ...safe.dialog };
      for (const key of ['text', 'promptText']) {
        if (Object.prototype.hasOwnProperty.call(safe.dialog, key)) safe.dialog[key] = redactedValue(safe.dialog[key]);
      }
    }
    return safe;
  }
  function sanitiseCorrelationLabel(value) {
    if (typeof value !== 'string') return null;
    const clean = value.replace(FORBIDDEN_LABEL_CHARS, '').trim().slice(0, 200);
    return clean || null;
  }
  function isSanitisedCorrelationLabel(value) {
    return typeof value === 'string' && value.length > 0 && value.length <= 200 && !HAS_FORBIDDEN_LABEL_CHARS.test(value);
  }
  function sanitiseCorrelation(value) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const nested = value.correlation && typeof value.correlation === 'object' && !Array.isArray(value.correlation)
      ? value.correlation : {};
    const correlation = {};
    for (const key of CORRELATION_KEYS) {
      const raw = Object.prototype.hasOwnProperty.call(value, key) ? value[key] : nested[key];
      const clean = sanitiseCorrelationLabel(raw);
      if (clean) correlation[key] = clean;
    }
    return Object.keys(correlation).length ? correlation : null;
  }
  // B2 correlateRun: an observe-only strict normalizer over the same axis. Unlike
  // sanitiseCorrelation (which silently drops invalid labels), this REQUIRES a
  // sanitized taskId and variant and throws a typed validation failure otherwise;
  // revision stays optional. It never persists, compares, or assigns severity.
  function normaliseRunCorrelation(value) {
    value = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    const taskId = sanitiseCorrelationLabel(value.taskId);
    if (!taskId) { const e = new Error('correlateRun requires a non-empty taskId label'); e.code = 'BAD_REQUEST'; throw e; }
    const variant = sanitiseCorrelationLabel(value.variant);
    if (!variant) { const e = new Error('correlateRun requires a non-empty variant label'); e.code = 'BAD_REQUEST'; throw e; }
    const out = { taskId, variant };
    const revision = sanitiseCorrelationLabel(value.revision);
    if (revision) out.revision = revision;
    return out;
  }
  const api = Object.freeze({
    CORRELATION_KEYS,
    REF_SENSITIVE_TEXT_SOURCE,
    SECRET_FIELD_SOURCE,
    PII_FIELD_SOURCE,
    PII_CONTROL_TYPES,
    privacyControlKind,
    redactRecordingKey,
    redactedValue,
    redactRefText,
    redactReceiptStep,
    sanitiseCorrelationLabel,
    isSanitisedCorrelationLabel,
    sanitiseCorrelation,
    normaliseRunCorrelation,
  });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonRedaction = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
