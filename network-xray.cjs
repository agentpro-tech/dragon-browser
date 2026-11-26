'use strict';
// Dragon Browser 2.0 · network-xray.cjs
// Lane 0C: Extracts live-session JSON XHR/Fetch API calls into typed Virtual Tools.
// SECURITY INVARIANT: Strips 100% of Cookie/Authorization/API-key headers before touching disk.
// Replay runs ONLY inside the browser tab's own authenticated context (`credentials: 'include'`),
// and mutating HTTP methods (POST/PUT/PATCH/DELETE) require explicit C3 approval.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SENSITIVE_HEADER_RE = /^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
const READ_ONLY_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function sanitizeHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;
  for (const [k, v] of Object.entries(headers)) {
    if (SENSITIVE_HEADER_RE.test(k)) continue;
    if (/token|secret|auth|cookie|session/i.test(k)) continue;
    if (typeof v === 'string' && v.length < 256) out[k] = v;
  }
  return out;
}

function summarizeResponseShape(body) {
  if (!body) return null;
  let obj = body;
  if (typeof body === 'string') {
    try { obj = JSON.parse(body); } catch { return { kind: 'text', length: body.length }; }
  }
  if (Array.isArray(obj)) return { kind: 'array', length: obj.length, itemKeys: obj[0] && typeof obj[0] === 'object' ? Object.keys(obj[0]).slice(0, 12) : [] };
  if (obj && typeof obj === 'object') return { kind: 'object', keys: Object.keys(obj).slice(0, 20) };
  return { kind: typeof obj };
}

function createNetworkXray({ storeDir } = {}) {
  if (!storeDir) throw new Error('network-xray requires storeDir');
  fs.mkdirSync(storeDir, { recursive: true, mode: 0o700 });
  const toolsById = new Map();

  function fileForOrigin(origin) {
    const key = crypto.createHash('sha256').update(String(origin || 'unknown')).digest('hex').slice(0, 24);
    return path.join(storeDir, `xray-${key}.json`);
  }

  function loadAll() {
    toolsById.clear();
    let files = [];
    try { files = fs.readdirSync(storeDir).filter((f) => f.startsWith('xray-') && f.endsWith('.json')); } catch {}
    for (const f of files) {
      try {
        const doc = JSON.parse(fs.readFileSync(path.join(storeDir, f), 'utf8'));
        for (const t of Array.isArray(doc.tools) ? doc.tools : []) {
          if (t && t.toolId) toolsById.set(t.toolId, t);
        }
      } catch {}
    }
  }
  loadAll();

  function persistOrigin(origin) {
    const list = [...toolsById.values()].filter((t) => t.origin === origin);
    const fp = fileForOrigin(origin);
    const tmp = fp + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, origin, updatedAt: new Date().toISOString(), tools: list }, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, fp);
  }

  function extractFromTraffic({ origin, entries = [] } = {}) {
    const baseOrigin = origin ? new URL(origin).origin : null;
    const discovered = [];
    for (const e of Array.isArray(entries) ? entries : []) {
      if (!e || typeof e.url !== 'string') continue;
      const type = String(e.type || '').toLowerCase();
      if (type && type !== 'fetch' && type !== 'xhr') continue;
      if (e.status != null && (Number(e.status) < 200 || Number(e.status) >= 300)) continue;
      const ct = String(e.responseContentType || '');
      if (ct && !/json/i.test(ct)) continue;

      let parsed;
      try { parsed = new URL(e.url); } catch { continue; }
      const entryOrigin = parsed.origin;
      if (baseOrigin && entryOrigin !== baseOrigin) continue;

      const method = String(e.method || 'GET').toUpperCase();
      const paramSchema = [...new Set([...parsed.searchParams.keys()])].sort();
      const pathTemplate = parsed.pathname;
      const toolId = 'xr-' + crypto.createHash('sha256').update(`${entryOrigin}|${method}|${pathTemplate}`).digest('hex').slice(0, 12);

      const tool = {
        toolId,
        origin: entryOrigin,
        method,
        pathTemplate,
        paramSchema,
        safeHeaders: sanitizeHeaders(e.requestHeaders),
        readOnly: READ_ONLY_METHODS.has(method),
        sampleResponseShape: summarizeResponseShape(e.responseBody),
        updatedAt: new Date().toISOString(),
      };
      toolsById.set(toolId, tool);
      discovered.push(tool);
    }

    const touchedOrigins = new Set(discovered.map((t) => t.origin));
    for (const orig of touchedOrigins) persistOrigin(orig);
    return discovered;
  }

  function listTools({ origin = null } = {}) {
    const want = origin ? (() => { try { return new URL(origin).origin; } catch { return origin; } })() : null;
    return [...toolsById.values()].filter((t) => !want || t.origin === want);
  }

  function buildInTabFetchScript({ toolId, params = {}, body = null, allowMutating = false } = {}) {
    const tool = toolsById.get(toolId);
    if (!tool) return { ok: false, code: 'XRAY_TOOL_NOT_FOUND', error: 'Unknown X-Ray toolId: ' + toolId };
    if (!tool.readOnly && allowMutating !== true) {
      return {
        ok: false,
        code: 'XRAY_MUTATION_REQUIRES_C3',
        error: `Mutating X-Ray tool ${tool.method} ${tool.pathTemplate} requires explicit C3 approval (allowMutating: true)`,
        tool,
      };
    }
    const qs = new URLSearchParams();
    for (const k of tool.paramSchema) {
      if (params && params[k] !== undefined && params[k] !== null) qs.set(k, String(params[k]));
    }
    const pathWithQuery = tool.pathTemplate + (qs.toString() ? '?' + qs.toString() : '');
    const init = {
      method: tool.method,
      credentials: 'include',
      headers: { Accept: 'application/json', ...(body != null ? { 'Content-Type': 'application/json' } : {}) },
    };
    const bodyExpr = body != null ? `, body: JSON.stringify(${JSON.stringify(body)})` : '';
    const script = `(async () => {
  if (location.origin !== ${JSON.stringify(tool.origin)}) {
    return { ok: false, code: 'XRAY_ORIGIN_MISMATCH', currentOrigin: location.origin, expectedOrigin: ${JSON.stringify(tool.origin)} };
  }
  const r = await fetch(${JSON.stringify(pathWithQuery)}, { method: ${JSON.stringify(init.method)}, credentials: 'include', headers: ${JSON.stringify(init.headers)}${bodyExpr} });
  const text = await r.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { ok: r.ok, status: r.status, data };
})()`;
    return { ok: true, toolId, method: tool.method, pathWithQuery, readOnly: tool.readOnly, script };
  }

  return {
    extractFromTraffic,
    listTools,
    buildInTabFetchScript,
  };
}

module.exports = {
  createNetworkXray,
  sanitizeHeaders,
};
