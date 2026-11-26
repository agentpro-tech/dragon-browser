'use strict';
// Dragon Browser 2.0 · auth-providers.cjs
// Dual-Mode LLM Auth Adapter (zero external dependencies):
//   Mode A · Local BYO Subscription OAuth via MIXER runtime (~/.mixer/mcp/engine or ~/Dev/mixer/lib)
//            Never copies/proxies consumer OAuth tokens off-device.
//   Mode B · Direct API / BYOK (OpenAI, Anthropic, Gemini) sealed at rest with AES-256-GCM (0600).

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ALLOWED_BYOK_PROVIDERS = new Set(['openai', 'anthropic', 'gemini']);
const MIXER_ENGINES = ['codex', 'claude', 'antigravity', 'grok', 'ollama'];

function loadOrCreateKey(secretsDir, keyFilename = 'v2-providers.key') {
  fs.mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
  const fp = path.join(secretsDir, keyFilename);
  try {
    const raw = fs.readFileSync(fp);
    if (raw.length === 32) return raw;
  } catch {}
  const key = crypto.randomBytes(32);
  try {
    fs.writeFileSync(fp, key, { mode: 0o600, flag: 'wx' });
  } catch (e) {
    if (e && e.code === 'EEXIST') {
      const raw = fs.readFileSync(fp);
      if (raw.length === 32) return raw;
    } else throw e;
  }
  return key;
}

function sealJson(secretsDir, obj, aad) {
  const key = loadOrCreateKey(secretsDir);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final()]);
  return 'v1:' + Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64');
}

function unsealJson(secretsDir, blob, aad) {
  if (typeof blob !== 'string' || !blob.startsWith('v1:')) return null;
  const key = loadOrCreateKey(secretsDir);
  try {
    const raw = Buffer.from(blob.slice(3), 'base64');
    if (raw.length < 29) return null;
    const dec = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
    dec.setAAD(Buffer.from(String(aad), 'utf8'));
    dec.setAuthTag(raw.subarray(12, 28));
    const text = Buffer.concat([dec.update(raw.subarray(28)), dec.final()]).toString('utf8');
    return JSON.parse(text);
  } catch { return null; }
}

function tryLoadMixer(customPath) {
  const candidates = [
    customPath,
    process.env.DRAGON_MIXER_PATH,
    path.join(os.homedir(), '.mixer', 'mcp', 'engine', 'lib', 'index.js'),
    path.join(os.homedir(), 'Dev', 'mixer', 'lib', 'index.js'),
  ].filter(Boolean);
  for (const p of candidates) {
    try {
      if (fs.existsSync(p)) return require(p);
    } catch {}
  }
  return null;
}

function createAuthProviders(options = {}) {
  const env = options.env || process.env;
  const secretsDir = path.resolve(options.secretsDir || env.DRAGON_SECRETS_DIR || path.join(os.homedir(), '.dragon-browser', 'secrets'));
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const mixer = options.mixerModule !== undefined ? options.mixerModule : tryLoadMixer(options.mixerPath);
  const encFile = path.join(secretsDir, 'providers.enc');
  const AAD = 'dragon-v2-byok-v1';

  function loadByokMap() {
    try {
      const blob = fs.readFileSync(encFile, 'utf8').trim();
      const map = unsealJson(secretsDir, blob, AAD);
      return map && typeof map === 'object' ? map : {};
    } catch { return {}; }
  }

  function saveByokMap(map) {
    fs.mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    const blob = sealJson(secretsDir, map, AAD);
    const tmp = encFile + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, blob + '\n', { mode: 0o600 });
    fs.renameSync(tmp, encFile);
  }

  function setByokKey({ provider, apiKey } = {}) {
    const p = String(provider || '').toLowerCase().trim();
    if (!ALLOWED_BYOK_PROVIDERS.has(p)) {
      return { ok: false, code: 'UNSUPPORTED_PROVIDER', error: 'Supported BYOK providers: openai, anthropic, gemini' };
    }
    const keyStr = String(apiKey || '').trim();
    if (!keyStr || keyStr.length < 8) {
      return { ok: false, code: 'INVALID_API_KEY', error: 'API key is missing or too short' };
    }
    const map = loadByokMap();
    map[p] = { apiKey: keyStr, updatedAt: new Date().toISOString() };
    saveByokMap(map);
    return { ok: true, provider: p, configured: true };
  }

  function resolveByokKey(provider) {
    const map = loadByokMap();
    if (map[provider] && map[provider].apiKey) return map[provider].apiKey;
    if (provider === 'openai' && env.OPENAI_API_KEY) return env.OPENAI_API_KEY;
    if (provider === 'anthropic' && env.ANTHROPIC_API_KEY) return env.ANTHROPIC_API_KEY;
    if (provider === 'gemini' && env.GEMINI_API_KEY) return env.GEMINI_API_KEY;
    return null;
  }

  async function status() {
    const map = loadByokMap();
    const configuredProviders = [...ALLOWED_BYOK_PROVIDERS].filter((p) => Boolean(resolveByokKey(p) || map[p]));
    const mixerEngines = [];
    if (mixer && mixer.engines && typeof mixer.engines.checkAuth === 'function') {
      for (const id of MIXER_ENGINES) {
        try {
          const chk = await Promise.resolve(mixer.engines.checkAuth(id));
          mixerEngines.push({
            id,
            authenticated: Boolean(chk && (chk.authenticated || chk.ok)),
            accountLabel: (chk && (chk.account || chk.email || chk.label)) || null,
            quotaState: (chk && chk.quotaState) || 'unknown',
          });
        } catch {
          mixerEngines.push({ id, authenticated: false, accountLabel: null, quotaState: 'unknown' });
        }
      }
    }
    return {
      ok: true,
      modes: {
        mixerOAuth: { available: Boolean(mixer), engines: mixerEngines },
        byok: { configuredProviders },
      },
    };
  }

  async function completeViaMixer({ engine = 'codex', model, system, messages, timeoutMs = 45000 }) {
    if (!mixer || typeof mixer.chat !== 'function') {
      return { ok: false, code: 'MIXER_UNAVAILABLE', error: 'Local MIXER runtime not installed', fixAction: 'npx @agentpro/mixer@latest setup' };
    }
    if (mixer.engines && typeof mixer.engines.checkAuth === 'function') {
      const auth = await Promise.resolve(mixer.engines.checkAuth(engine));
      if (!auth || (!auth.authenticated && !auth.ok)) {
        const plan = typeof mixer.engines.reauthPlan === 'function' ? mixer.engines.reauthPlan(engine) : { command: `${engine} login` };
        return {
          ok: false,
          code: 'AUTH_REQUIRED',
          engine,
          error: `Local OAuth engine "${engine}" is not authenticated`,
          fixAction: plan,
        };
      }
    }
    const prompt = (messages || []).map((m) => `[${String(m.role || 'user').toUpperCase()}]\n${String(m.content || '')}`).join('\n\n');
    const startedAt = Date.now();
    const chatOpts = {
      prompt,
      ...(system ? { systemPrompt: String(system) } : {}),
      ...(model ? { model: String(model) } : {}),
      timeoutMs,
      app: 'dragon-browser-2.0',
    };
    const res = await mixer.chat(engine, chatOpts);
    return {
      ok: Boolean(res && (res.ok !== false) && (res.text != null || res.output != null)),
      text: String((res && (res.text ?? res.output)) || ''),
      usage: (res && res.usage) || {},
      modelUsed: (res && res.modelUsed) || null,
      authMode: 'mixer_oauth',
      engine,
      latencyMs: Date.now() - startedAt,
      ...(res && res.error ? { error: String(res.error.message || res.error) } : {}),
    };
  }

  async function completeViaByok({ engine = 'openai', model, system, messages, maxTokens = 1024, timeoutMs = 30000 }) {
    const provider = ALLOWED_BYOK_PROVIDERS.has(engine) ? engine : 'openai';
    const apiKey = resolveByokKey(provider);
    if (!apiKey) {
      return { ok: false, code: 'BYOK_KEY_MISSING', provider, error: `No API key configured for ${provider}` };
    }
    const startedAt = Date.now();
    let url;
    let headers;
    let body;

    if (provider === 'openai') {
      url = env.DRAGON_OPENAI_API_URL || 'https://api.openai.com/v1/responses';
      headers = { 'Content-Type': 'application/json', Authorization: 'Bearer ' + apiKey };
      body = {
        model: model || 'gpt-5-mini',
        instructions: system || undefined,
        input: (messages || []).map((m) => ({ role: m.role || 'user', content: String(m.content || '') })),
        max_output_tokens: maxTokens,
      };
    } else if (provider === 'anthropic') {
      url = env.DRAGON_ANTHROPIC_API_URL || 'https://api.anthropic.com/v1/messages';
      headers = { 'Content-Type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' };
      body = {
        model: model || 'claude-sonnet-4-5',
        system: system || undefined,
        max_tokens: maxTokens,
        messages: (messages || []).map((m) => ({ role: m.role || 'user', content: String(m.content || '') })),
      };
    } else {
      const mName = model || 'gemini-2.5-flash';
      url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(mName)}:generateContent`;
      headers = { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey };
      body = {
        contents: (messages || []).map((m) => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: String(m.content || '') }] })),
        ...(system ? { systemInstruction: { parts: [{ text: system }] } } : {}),
      };
    }

    const r = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!r || !r.ok) {
      return { ok: false, code: 'PROVIDER_HTTP_' + (r ? r.status : 'ERROR'), authMode: 'byok', engine: provider, latencyMs: Date.now() - startedAt };
    }
    const data = await r.json();
    let text = '';
    if (provider === 'openai') text = data.output_text || (data.output && data.output[0] && data.output[0].content && data.output[0].content[0] && data.output[0].content[0].text) || '';
    else if (provider === 'anthropic') text = (data.content && data.content[0] && data.content[0].text) || '';
    else text = (data.candidates && data.candidates[0] && data.candidates[0].content && data.candidates[0].content.parts && data.candidates[0].content.parts[0] && data.candidates[0].content.parts[0].text) || '';

    return {
      ok: true,
      text: String(text),
      usage: data.usage || {},
      authMode: 'byok',
      engine: provider,
      latencyMs: Date.now() - startedAt,
    };
  }

  async function complete(opts = {}) {
    const mode = opts.authMode || 'auto';
    if (mode === 'mixer_oauth') return completeViaMixer(opts);
    if (mode === 'byok') return completeViaByok(opts);
    // auto: prefer local MIXER OAuth when available & authenticated, else BYOK
    if (mixer) {
      const mx = await completeViaMixer(opts);
      if (mx.ok) return mx;
    }
    return completeViaByok(opts);
  }

  return {
    status,
    setByokKey,
    complete,
  };
}

module.exports = {
  createAuthProviders,
  sealJson,
  unsealJson,
};
