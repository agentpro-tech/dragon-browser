// Dragon Browser v2.2 — Caller-Controlled Masking Policy Helper (zero-dependency CommonJS).
// Aligned with the open-default masking contract (2.1.2 + 2.2.0):
//   - Default maskMode is 'off' (open — Dragon never arbitrarily blacks out app UI or cross-origin iframes).
//   - The calling agent decides per call: 'off' | 'secrets' | 'strict' (or boolean mask: false | true).
//   - Optional operator default via envDefault (DRAGON_MASK_MODE=off|secrets|strict).
//   - Optional opt-in sensitive-origin classifier (isSensitiveOrigin) for callers/policies that request it.
'use strict';

const MASK_MODES = Object.freeze(['off', 'secrets', 'strict']);
const MASK_MODE_SET = new Set(MASK_MODES);
const DEFAULT_MASK_MODE = 'off';

const SENSITIVE_HOST_RE = /(?:^|\.)(?:stripe\.com|paypal\.com|checkout\.stripe\.com|accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|auth0\.com|okta\.com|vnpay\.vn|momo\.vn|zalopay\.vn|vietcombank\.com\.vn|techcombank\.com\.vn|acb\.com\.vn|bidv\.com\.vn|mbbank\.com\.vn|vpbank\.com\.vn|tpb\.vn|sacombank\.com\.vn|bankofamerica\.com|chase\.com|wellsfargo\.com|citi\.com)(?:$|:)/i;
const SENSITIVE_HOST_KEYWORD_RE = /(?:^|[.-])(?:bank|banking|ibanking|ebanking|payment|payments|checkout|billing|wallet|oauth|sso|accounts|signin|login)(?:[.-]|$)/i;
const SENSITIVE_PATH_RE = /\/(?:checkout|payment|payments|billing|bank|oauth|authorize|signin|login|2fa|mfa|verify-otp)(?:\/|$|\?)/i;

function isSensitiveOrigin(url) {
  if (typeof url !== 'string' || !url.trim()) return false;
  let parsed;
  try { parsed = new URL(url); } catch { return false; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return SENSITIVE_PATH_RE.test(parsed.pathname) && /checkout|payment|billing|2fa|mfa/i.test(parsed.pathname);
  }
  if (SENSITIVE_HOST_RE.test(host)) return true;
  if (SENSITIVE_HOST_KEYWORD_RE.test(host)) return true;
  if (SENSITIVE_PATH_RE.test(parsed.pathname)) return true;
  return false;
}

function normalizeMaskMode(raw, fallback = null) {
  if (raw === false) return 'off';
  if (raw === true) return 'strict';
  if (raw == null || raw === '') return fallback;
  const s = String(raw).trim().toLowerCase();
  return MASK_MODE_SET.has(s) ? s : fallback;
}

function resolveEffectiveMaskMode({
  requested = null,
  mask = undefined,
  url = '',
  envDefault = null,
  enforceSensitiveOrigin = false,
} = {}) {
  const rawInput = requested != null && requested !== '' ? requested : mask;
  const req = normalizeMaskMode(rawInput, null);
  if (rawInput !== undefined && rawInput !== null && rawInput !== '' && !req) {
    const err = new Error(`invalid maskMode "${rawInput}": expected one of off, secrets, strict`);
    err.code = 'BAD_REQUEST';
    throw err;
  }
  if (enforceSensitiveOrigin && isSensitiveOrigin(url)) {
    return {
      mode: 'strict',
      requested: req,
      forcedBy: 'sensitive-origin',
      sensitiveOriginBlocked: req !== null && req !== 'strict',
      iframePolicy: 'blackout-unreadable',
    };
  }
  const envMode = normalizeMaskMode(envDefault, DEFAULT_MASK_MODE);
  const mode = req || envMode;
  return {
    mode,
    requested: req,
    forcedBy: null,
    sensitiveOriginBlocked: false,
    iframePolicy: mode === 'strict' ? 'blackout-unreadable' : (mode === 'secrets' ? 'secrets-only' : 'unmasked-open-default'),
  };
}

module.exports = Object.freeze({
  MASK_MODES,
  DEFAULT_MASK_MODE,
  isSensitiveOrigin,
  normalizeMaskMode,
  resolveEffectiveMaskMode,
});
