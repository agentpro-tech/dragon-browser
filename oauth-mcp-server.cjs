'use strict';
// Dragon Browser 2.0 · oauth-mcp-server.cjs
// Remote MCP Server implementing OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (RFC 7591)
// + RFC 9207 `iss` + Rotating Refresh Tokens with Reuse-Detection Family Revocation + Granular Scope Enforcement.
// Zero external dependencies (Node 24 built-in node:crypto + node:sqlite).

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const ACCESS_TTL_MS = 3_600_000;
const REFRESH_TTL_MS = 30 * 86_400_000;
const CODE_TTL_MS = 10 * 60_000;

const ALLOWED_REDIRECTS = [
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
  'https://chatgpt.com/connector_platform_oauth_redirect',
  'https://platform.openai.com/apps-manage/oauth',
];
const LOOPBACK_RE = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?\/[^\s#]*$/;

const READ_TOOLS = new Set(['perceive', 'elementTree', 'getPageText', 'listTabs', 'help', 'v2.status', 'handoff.list', 'workspace.list']);
const WRITE_TOOLS = new Set(['do', 'navigate', 'openTab', 'runFlow', 'runSkill', 'runTask', 'dragon.task.start']);

function sha256Hex(v) {
  return crypto.createHash('sha256').update(String(v)).digest('hex');
}
function s256B64u(v) {
  return crypto.createHash('sha256').update(String(v)).digest('base64url');
}
function safeEq(a, b) {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function loopbackKey(u) {
  const m = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(\/[^\s#]*)$/.exec(String(u || ''));
  return m ? m[1] + m[2] : null;
}
function redirectAllowed(u, extra = []) {
  return typeof u === 'string' && u.length < 500 && (ALLOWED_REDIRECTS.includes(u) || LOOPBACK_RE.test(u) || extra.some((p) => u.startsWith(p)));
}
function redirectMatchesRegistered(uris, candidate) {
  if (uris.includes(candidate)) return true;
  const k = loopbackKey(candidate);
  return k !== null && uris.some((r) => loopbackKey(r) === k);
}

function readBody(req) {
  return new Promise((resolve) => {
    let b = '';
    req.on('data', (c) => { b += c; if (b.length > 2e6) req.destroy(); });
    req.on('end', () => {
      const ct = String(req.headers['content-type'] || '');
      if (ct.includes('application/x-www-form-urlencoded')) {
        const out = {};
        for (const [k, v] of new URLSearchParams(b).entries()) out[k] = v;
        resolve(out);
        return;
      }
      try { resolve(JSON.parse(b || '{}')); } catch { resolve({}); }
    });
  });
}

function sendJson(res, status, obj, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(obj));
  return true;
}

function requiredScopeForTool(toolName) {
  if (READ_TOOLS.has(toolName)) return 'browser:read';
  if (toolName === 'runTask' || toolName === 'dragon.task.start') return 'task:run';
  if (WRITE_TOOLS.has(toolName)) return 'browser:act';
  return 'browser:act';
}

function checkDomainScope(scopes, args) {
  const domainScopes = scopes.filter((s) => s.startsWith('domain:')).map((s) => s.slice(7).toLowerCase());
  if (!domainScopes.length) return true; // unrestricted if no domain:* constraint specified
  const candidateUrl = (args && (args.url || args.startUrl)) || null;
  if (!candidateUrl) return true;
  let host = '';
  try { host = new URL(candidateUrl).hostname.toLowerCase(); } catch { return false; }
  return domainScopes.some((d) => host === d || host.endsWith('.' + d));
}

function createOAuthMcpServer({ publicUrl, storeDir, invokeRpc, extraRedirects = [], clock = () => Date.now() } = {}) {
  if (!publicUrl || !storeDir) throw new Error('oauth-mcp-server requires publicUrl and storeDir');
  fs.mkdirSync(storeDir, { recursive: true, mode: 0o700 });
  const dbPath = path.join(storeDir, 'oauth.sqlite');
  const db = new DatabaseSync(dbPath);
  try { fs.chmodSync(dbPath, 0o600); } catch {}

  db.exec(`
    CREATE TABLE IF NOT EXISTS clients (
      client_id TEXT PRIMARY KEY,
      client_name TEXT,
      redirect_uris TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS auth_codes (
      code_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL,
      redirect_uri TEXT NOT NULL,
      scope TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      used INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS tokens (
      token_hash TEXT PRIMARY KEY,
      family_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      client_id TEXT NOT NULL,
      scope TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      rotated INTEGER NOT NULL DEFAULT 0
    );
  `);

  const issuer = String(publicUrl).replace(/\/+$/, '');
  const resource = `${issuer}/mcp`;

  function issueTokenPair(clientId, scope, familyId = 'fam-' + crypto.randomBytes(8).toString('hex')) {
    const now = clock();
    const accessToken = 'dat_' + crypto.randomBytes(24).toString('base64url');
    const refreshToken = 'drt_' + crypto.randomBytes(32).toString('base64url');
    const ins = db.prepare('INSERT INTO tokens (token_hash, family_id, kind, client_id, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?)');
    ins.run(sha256Hex(accessToken), familyId, 'access', clientId, scope, now + ACCESS_TTL_MS);
    ins.run(sha256Hex(refreshToken), familyId, 'refresh', clientId, scope, now + REFRESH_TTL_MS);
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: Math.floor(ACCESS_TTL_MS / 1000),
      refresh_token: refreshToken,
      scope,
    };
  }

  function revokeFamily(familyId) {
    db.prepare('UPDATE tokens SET revoked = 1 WHERE family_id = ?').run(familyId);
  }

  function verifyAccessToken(authHeader) {
    const m = /^Bearer\s+(.+)$/i.exec(String(authHeader || '').trim());
    if (!m) return null;
    const row = db.prepare('SELECT * FROM tokens WHERE token_hash = ? AND kind = ?').get(sha256Hex(m[1]), 'access');
    if (!row || row.revoked || row.expires_at < clock()) return null;
    return { clientId: row.client_id, familyId: row.family_id, scopes: String(row.scope || '').split(/\s+/).filter(Boolean) };
  }

  async function handleHttp(req, res) {
    const parsed = new URL(req.url || '/', issuer);
    const pathname = parsed.pathname;

    if (req.method === 'GET' && pathname === '/.well-known/oauth-protected-resource') {
      return sendJson(res, 200, {
        resource,
        authorization_servers: [issuer],
        scopes_supported: ['browser:read', 'browser:act', 'task:run', 'c3:require-human'],
        bearer_methods_supported: ['header'],
        resource_name: 'Dragon Browser 2.0 MCP',
      });
    }

    if (req.method === 'GET' && pathname === '/.well-known/oauth-authorization-server') {
      return sendJson(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/oauth/authorize`,
        token_endpoint: `${issuer}/oauth/token`,
        registration_endpoint: `${issuer}/oauth/register`,
        revocation_endpoint: `${issuer}/oauth/revoke`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
        scopes_supported: ['browser:read', 'browser:act', 'task:run', 'c3:require-human'],
        authorization_response_iss_parameter_supported: true,
      });
    }

    if (req.method === 'POST' && pathname === '/oauth/register') {
      const body = await readBody(req);
      const uris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
      if (!uris.length || !uris.every((u) => redirectAllowed(u, extraRedirects))) {
        return sendJson(res, 400, { error: 'invalid_redirect_uri', error_description: 'redirect_uris must be loopback or allowlisted AI host' });
      }
      const clientId = 'dc_' + crypto.randomBytes(12).toString('hex');
      db.prepare('INSERT INTO clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)')
        .run(clientId, String(body.client_name || 'MCP Client').slice(0, 80), JSON.stringify(uris), clock());
      return sendJson(res, 201, {
        client_id: clientId,
        client_name: String(body.client_name || 'MCP Client').slice(0, 80),
        redirect_uris: uris,
        token_endpoint_auth_method: 'none',
      });
    }

    if (req.method === 'GET' && pathname === '/oauth/authorize') {
      const clientId = parsed.searchParams.get('client_id') || '';
      const scope = parsed.searchParams.get('scope') || 'browser:read';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><body style="font-family:system-ui;padding:24px;background:#0f172a;color:#e2e8f0">
        <h2>🐉 Dragon Browser 2.0 — Authorize Client</h2>
        <p>Client: <code>${clientId.replace(/[<>&"]/g, '')}</code></p>
        <p>Requested scopes: <code>${scope.replace(/[<>&"]/g, '')}</code></p>
      </body></html>`);
      return true;
    }

    if (req.method === 'POST' && pathname === '/oauth/authorize') {
      const body = await readBody(req);
      const client = db.prepare('SELECT * FROM clients WHERE client_id = ?').get(String(body.client_id || ''));
      if (!client) return sendJson(res, 400, { error: 'invalid_client', error_description: 'unknown client_id' });
      const uris = JSON.parse(client.redirect_uris);
      if (!redirectMatchesRegistered(uris, body.redirect_uri)) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'redirect_uri mismatch' });
      }
      if (body.code_challenge_method !== 'S256' || !body.code_challenge) {
        return sendJson(res, 400, { error: 'invalid_request', error_description: 'PKCE S256 required' });
      }
      if (body.decision !== 'approve') {
        return sendJson(res, 403, { error: 'access_denied', error_description: 'owner denied authorization' });
      }
      const code = 'dcode_' + crypto.randomBytes(24).toString('base64url');
      const scope = String(body.scope || 'browser:read').trim();
      db.prepare('INSERT INTO auth_codes (code_hash, client_id, redirect_uri, scope, code_challenge, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
        .run(sha256Hex(code), client.client_id, String(body.redirect_uri), scope, String(body.code_challenge), clock() + CODE_TTL_MS);
      return sendJson(res, 200, { code, state: body.state || null, iss: issuer, scope });
    }

    if (req.method === 'POST' && pathname === '/oauth/token') {
      const body = await readBody(req);
      if (body.grant_type === 'authorization_code') {
        const row = db.prepare('SELECT * FROM auth_codes WHERE code_hash = ?').get(sha256Hex(body.code || ''));
        if (!row || row.used || row.expires_at < clock() || row.client_id !== body.client_id || row.redirect_uri !== body.redirect_uri) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'invalid or expired authorization code' });
        }
        // Mark code used immediately (one-time code).
        db.prepare('UPDATE auth_codes SET used = 1 WHERE code_hash = ?').run(row.code_hash);
        if (!body.code_verifier || !safeEq(s256B64u(body.code_verifier), row.code_challenge)) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE code_verifier verification failed' });
        }
        return sendJson(res, 200, issueTokenPair(row.client_id, row.scope));
      }

      if (body.grant_type === 'refresh_token') {
        const hash = sha256Hex(body.refresh_token || '');
        const row = db.prepare('SELECT * FROM tokens WHERE token_hash = ? AND kind = ?').get(hash, 'refresh');
        if (!row || row.client_id !== body.client_id) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'unknown refresh token' });
        }
        // Refresh token reuse detection -> revoke entire token family!
        if (row.rotated || row.revoked) {
          revokeFamily(row.family_id);
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'refresh token reuse detected; token family revoked' });
        }
        if (row.expires_at < clock()) {
          return sendJson(res, 400, { error: 'invalid_grant', error_description: 'refresh token expired' });
        }
        db.prepare('UPDATE tokens SET rotated = 1 WHERE token_hash = ?').run(hash);
        return sendJson(res, 200, issueTokenPair(row.client_id, row.scope, row.family_id));
      }

      return sendJson(res, 400, { error: 'unsupported_grant_type' });
    }

    if (req.method === 'POST' && pathname === '/oauth/revoke') {
      const body = await readBody(req);
      const row = db.prepare('SELECT family_id FROM tokens WHERE token_hash = ?').get(sha256Hex(body.token || ''));
      if (row) revokeFamily(row.family_id);
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'POST' && pathname === '/mcp') {
      const auth = verifyAccessToken(req.headers.authorization);
      if (!auth) {
        return sendJson(res, 401, { error: { code: 'UNAUTHORIZED', message: 'valid OAuth Bearer token required' } }, {
          'WWW-Authenticate': `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource"`,
        });
      }
      const rpc = await readBody(req);
      const id = rpc.id ?? null;
      if (rpc.method === 'initialize') {
        return sendJson(res, 200, { jsonrpc: '2.0', id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'dragon-browser-remote', version: '2.0.0' } } });
      }
      if (rpc.method === 'tools/list') {
        return sendJson(res, 200, {
          jsonrpc: '2.0',
          id,
          result: {
            tools: [
              { name: 'perceive', scope: 'browser:read' },
              { name: 'getPageText', scope: 'browser:read' },
              { name: 'do', scope: 'browser:act' },
              { name: 'runTask', scope: 'task:run' },
            ],
          },
        });
      }
      if (rpc.method === 'tools/call') {
        const toolName = rpc.params && rpc.params.name;
        const toolArgs = (rpc.params && rpc.params.arguments) || {};
        const needed = requiredScopeForTool(toolName);
        if (!auth.scopes.includes(needed) || !checkDomainScope(auth.scopes, toolArgs)) {
          return sendJson(res, 403, {
            jsonrpc: '2.0',
            id,
            error: { code: 'INSUFFICIENT_SCOPE', message: `Tool "${toolName}" requires scope "${needed}" and matching domain scope`, requiredScope: needed },
          });
        }
        const out = await invokeRpc(toolName === 'runTask' ? 'dragon.task.start' : toolName, toolArgs);
        return sendJson(res, 200, { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out) }] } });
      }
      return sendJson(res, 400, { jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found' } });
    }

    return false;
  }

  return {
    handleHttp,
    verifyAccessToken,
    close: () => { try { db.close(); } catch {} },
  };
}

module.exports = {
  createOAuthMcpServer,
};
