'use strict';
// Dragon Browser 2.0 · vault-broker.cjs
// Zero-Knowledge Credential & OTP Fill Broker.
// SECURITY INVARIANTS:
//   - Secrets encrypted at rest (AES-256-GCM, 0600).
//   - Exact origin match required before filling (anti-phishing).
//   - Guarded credentials (banking/wallets) require explicit humanApproved=true.
//   - 0 bytes of password/secret ever returned to caller, LLM context, or audit logs.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { sealJson, unsealJson } = require('./auth-providers.cjs');

const AAD = 'dragon-v2-vault-v1';

function normalizeOrigin(url) {
  try { return new URL(String(url || '')).origin.toLowerCase(); } catch { return null; }
}

function maskUsername(u) {
  const s = String(u || '');
  if (s.length <= 3) return '***';
  const at = s.indexOf('@');
  if (at > 1) return s.slice(0, 2) + '***' + s.slice(at);
  return s.slice(0, 2) + '***' + s.slice(-1);
}

function createVaultBroker(options = {}) {
  const secretsDir = path.resolve(options.secretsDir || process.env.DRAGON_SECRETS_DIR || path.join(os.homedir(), '.dragon-browser', 'secrets'));
  const vaultFile = path.join(secretsDir, 'vault.enc');

  function loadStore() {
    try {
      const blob = fs.readFileSync(vaultFile, 'utf8').trim();
      const doc = unsealJson(secretsDir, blob, AAD);
      return doc && typeof doc === 'object' && doc.items ? doc : { version: 1, items: {} };
    } catch { return { version: 1, items: {} }; }
  }

  function saveStore(doc) {
    fs.mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    const blob = sealJson(secretsDir, doc, AAD);
    const tmp = vaultFile + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, blob + '\n', { mode: 0o600 });
    fs.renameSync(tmp, vaultFile);
  }

  function storeCredential({ origin, username, password, label = '', guarded = false } = {}) {
    const normOrig = normalizeOrigin(origin);
    if (!normOrig) return { ok: false, code: 'INVALID_ORIGIN', error: 'Valid https:// or http:// origin required' };
    if (!username || !password) return { ok: false, code: 'MISSING_CREDENTIAL', error: 'username and password required' };
    const doc = loadStore();
    const handleId = 'vh-' + crypto.randomBytes(8).toString('hex');
    doc.items[handleId] = {
      handleId,
      origin: normOrig,
      label: String(label || normOrig).slice(0, 80),
      username: String(username),
      password: String(password),
      guarded: Boolean(guarded),
      createdAt: new Date().toISOString(),
    };
    saveStore(doc);
    return {
      ok: true,
      handleId,
      origin: normOrig,
      usernameHint: maskUsername(username),
      guarded: Boolean(guarded),
    };
  }

  function listHandles({ origin = null } = {}) {
    const want = origin ? normalizeOrigin(origin) : null;
    const doc = loadStore();
    return Object.values(doc.items)
      .filter((it) => !want || it.origin === want)
      .map((it) => ({
        handleId: it.handleId,
        origin: it.origin,
        label: it.label,
        usernameHint: maskUsername(it.username),
        guarded: Boolean(it.guarded),
      }));
  }

  async function fillCredential({ handleId, origin, tabId, fields = {}, dispatchFill, humanApproved = false } = {}) {
    const doc = loadStore();
    const item = doc.items[handleId];
    if (!item) return { ok: false, code: 'VAULT_HANDLE_NOT_FOUND', error: 'Unknown handleId' };

    const targetOrigin = normalizeOrigin(origin);
    // Strict exact-origin lock prevents cross-origin phishing exfiltration.
    if (!targetOrigin || targetOrigin !== item.origin) {
      return {
        ok: false,
        code: 'VAULT_ORIGIN_MISMATCH',
        error: `Credential origin mismatch (requested ${targetOrigin || 'invalid'}, bound to ${item.origin})`,
      };
    }

    if (item.guarded && humanApproved !== true) {
      return {
        ok: false,
        code: 'VAULT_GUARD_REQUIRED',
        error: 'Guarded credential requires explicit human confirmation (C3/Face ID)',
        handleId,
        origin: item.origin,
      };
    }

    if (typeof dispatchFill !== 'function') {
      return { ok: false, code: 'VAULT_NO_DISPATCHER', error: 'dispatchFill callback required' };
    }

    const filled = [];
    if (fields.usernameSelector) {
      await dispatchFill({ tabId, selector: fields.usernameSelector, value: item.username, secret: false });
      filled.push('username');
    }
    if (fields.passwordSelector) {
      await dispatchFill({ tabId, selector: fields.passwordSelector, value: item.password, secret: true });
      filled.push('password');
    }

    // Never echo username or password values in the returned result!
    return {
      ok: true,
      handleId,
      origin: item.origin,
      filled,
      redacted: true,
    };
  }

  return {
    storeCredential,
    listHandles,
    fillCredential,
  };
}

module.exports = {
  createVaultBroker,
};
