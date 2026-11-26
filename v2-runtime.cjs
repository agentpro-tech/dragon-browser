'use strict';
// Dragon Browser 2.0 · v2-runtime.cjs
// Modular runtime hub wiring Dragon 2.0 layers (M1..M5) into server.js with minimal coupling.
// Zero external dependencies. Preserves all v1.12 contracts, strict QA invariants, and zero-leakage guarantees.

const path = require('node:path');
const v2Config = require('./v2-config.cjs');
const { createDecisionClient } = require('./decision-client.cjs');
const { createReflexBrain } = require('./reflex-brain.cjs');
const { createInjectionShield } = require('./injection-shield.cjs');

function optionalRequire(relPath) {
  try { return require(relPath); } catch (e) {
    if (e && e.code === 'MODULE_NOT_FOUND') return null;
    throw e;
  }
}

function createV2Runtime(deps = {}) {
  const env = deps.env || process.env;
  const v2Dir = v2Config.resolveV2Dir({ dir: deps.v2Dir, env });
  const secretsDir = deps.secretsDir || env.DRAGON_SECRETS_DIR || path.join(path.dirname(v2Dir), 'secrets');
  const publicBaseUrl = deps.publicBaseUrl || env.DRAGON_PUBLIC_URL || `http://127.0.0.1:${deps.port || Number(env.DRAGON_BROWSER_PORT) || 9233}`;

  const envBool = (key, defaultVal) => {
    const raw = env && env[key];
    if (raw === undefined || raw === '') return defaultVal;
    const s = String(raw).trim().toLowerCase();
    return s !== '0' && s !== 'false';
  };

  const decisionClient = createDecisionClient({
    v2Dir,
    env,
    cascade: envBool('DRAGON_DECISION_CASCADE', true),
    fallbackOnCap: envBool('DRAGON_V2_BUDGET_FALLBACK', true),
  });
  const reflexBrain = createReflexBrain({ decisionClient });
  const injectionShield = createInjectionShield({ reflexBrain });

  // Lazily wired subsystems as milestones M2..M5 land:
  const m2Auto = optionalRequire('./auto-compiler.cjs');
  const m2Xray = optionalRequire('./network-xray.cjs');
  const m2Webmcp = optionalRequire('./webmcp-bridge.cjs');
  const m2Router = optionalRequire('./smart-router.cjs');
  const m3Auth = optionalRequire('./auth-providers.cjs');
  const m3Vault = optionalRequire('./vault-broker.cjs');
  const m3Oauth = optionalRequire('./oauth-mcp-server.cjs');
  const m3Agent = optionalRequire('./native-agent.cjs');
  const m4Relay = optionalRequire('./handoff-relay.cjs');
  const m4Notifiers = optionalRequire('./notifiers.cjs');
  const m5Living = optionalRequire('./living-workspace.cjs');
  const m5Watchers = optionalRequire('./event-watchers.cjs');

  const autoCompiler = m2Auto && deps.experience && deps.flowReuse
    ? m2Auto.createAutoCompiler({ experience: deps.experience, flowReuse: deps.flowReuse })
    : null;
  const networkXray = m2Xray ? m2Xray.createNetworkXray({ storeDir: path.join(v2Dir, 'xray') }) : null;
  const smartRouter = m2Router
    ? m2Router.createSmartRouter({ webmcp: m2Webmcp, xray: networkXray, autoCompiler })
    : null;

  const authProviders = m3Auth ? m3Auth.createAuthProviders({ secretsDir, env }) : null;
  const vaultBroker = m3Vault ? m3Vault.createVaultBroker({ secretsDir, riverVaultUrl: env.DRAGON_RIVER_VAULT_URL }) : null;
  const notifiers = m4Notifiers ? m4Notifiers.createNotifiers({ env }) : null;

  let nativeAgent = null;
  const handoffRelay = m4Relay
    ? m4Relay.createHandoffRelay({
      publicBaseUrl,
      invokeRpc: (m, p) => (deps.invokeInternalRpc ? deps.invokeInternalRpc(m, p) : Promise.resolve({ ok: false, error: 'no internal rpc' })),
      onResolved: async (record) => {
        if (nativeAgent && record && record.taskId) {
          await nativeAgent.resume(record.taskId, { handoffId: record.handoffId, outcome: record.outcome });
        }
      },
      notifiers,
    })
    : null;

  if (m3Agent) {
    nativeAgent = m3Agent.createNativeAgent({
      router: smartRouter,
      reflex: reflexBrain,
      shield: injectionShield,
      auth: authProviders,
      vault: vaultBroker,
      config: v2Config,
      v2Dir,
      env,
      storeDir: path.join(v2Dir, 'tasks'),
      invokeRpc: (m, p) => (deps.invokeInternalRpc ? deps.invokeInternalRpc(m, p) : Promise.resolve({ ok: false, error: 'no internal rpc' })),
      onHandoffRequired: async (req) => {
        if (!handoffRelay) return null;
        return handoffRelay.create(req);
      },
    });
  }

  const oauthMcpServer = m3Oauth
    ? m3Oauth.createOAuthMcpServer({
      publicUrl: publicBaseUrl,
      storeDir: path.join(v2Dir, 'oauth'),
      invokeRpc: (m, p) => (deps.invokeInternalRpc ? deps.invokeInternalRpc(m, p) : Promise.resolve({ ok: false, error: 'no internal rpc' })),
    })
    : null;

  const livingWorkspaces = m5Living
    ? m5Living.createLivingWorkspaces({
      rootDir: path.join(v2Dir, 'workspaces'),
      handoffRelay,
    })
    : null;

  const eventWatchers = m5Watchers
    ? m5Watchers.createEventWatchers({
      storeDir: path.join(v2Dir, 'watchers'),
      config: v2Config,
      v2Dir,
      env,
      probePage: async (w) => (deps.invokeInternalRpc ? deps.invokeInternalRpc('watcher.probeInternal', w) : { ok: false }),
      onTrigger: async (watcher, ev) => {
        if (watcher.action && watcher.action.type === 'native_task' && nativeAgent) {
          return nativeAgent.start({
            goal: watcher.action.goal || `Handle event on ${watcher.url}`,
            startUrl: watcher.url,
            sessionId: 'watcher-' + watcher.id,
            maxSteps: 15,
          });
        }
        if (watcher.action && watcher.action.type === 'webhook' && watcher.action.webhookUrl) {
          await fetch(watcher.action.webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ watcherId: watcher.id, url: watcher.url, event: ev }),
            signal: AbortSignal.timeout(3000),
          }).catch(() => {});
        }
        return { ok: true };
      },
    })
    : null;

  async function handleRpc(method, params = {}, ctx = {}) {
    const p = params || {};
    // M0 status/budget
    if (method === 'v2.status') {
      return {
        ok: true,
        flags: v2Config.getFlags(env),
        kill: v2Config.isKilled({ dir: v2Dir, env }),
        budget: v2Config.readBudget({ dir: v2Dir, env }),
        decision: {
          provider: decisionClient.provider,
          model: decisionClient.model,
          cascade: Boolean(decisionClient.cascade),
          fallbackOnCap: Boolean(decisionClient.fallbackOnCap),
        },
        modules: {
          reflex: true,
          injectionShield: true,
          autoCompiler: Boolean(autoCompiler),
          networkXray: Boolean(networkXray),
          webmcp: Boolean(m2Webmcp),
          smartRouter: Boolean(smartRouter),
          authProviders: Boolean(authProviders),
          vaultBroker: Boolean(vaultBroker),
          nativeAgent: Boolean(nativeAgent),
          oauthMcpServer: Boolean(oauthMcpServer),
          handoffRelay: Boolean(handoffRelay),
          livingWorkspaces: Boolean(livingWorkspaces),
          eventWatchers: Boolean(eventWatchers),
        },
      };
    }

    // M1 · Reflex Brain & Injection Shield
    if (method === 'reflex.decide') {
      return await decisionClient.decide(p);
    }
    if (method === 'reflex.triage') {
      v2Config.assertAllowed({ dir: v2Dir, env, feature: 'reflex', estimatedUsd: 0 });
      return await reflexBrain.triageObstacle(p);
    }
    if (method === 'reflex.heal') {
      v2Config.assertAllowed({ dir: v2Dir, env, feature: 'reflex', estimatedUsd: 0 });
      return await reflexBrain.healTarget(p);
    }
    if (method === 'reflex.verify') {
      v2Config.assertAllowed({ dir: v2Dir, env, feature: 'reflex', estimatedUsd: 0 });
      return await reflexBrain.verifySemantic(p);
    }
    if (method === 'shield.screen') {
      v2Config.assertAllowed({ dir: v2Dir, env, feature: 'injectionShield', estimatedUsd: 0 });
      return await injectionShield.tagObservation(p);
    }
    if (method === 'shield.check') {
      v2Config.assertAllowed({ dir: v2Dir, env, feature: 'injectionShield', estimatedUsd: 0 });
      return injectionShield.checkNavigation(p);
    }
    if (method === 'shield.status') {
      return injectionShield.status(p.sessionId);
    }
    if (method === 'shield.ack') {
      return injectionShield.acknowledge(p);
    }

    // M2 · Auto-Compiler, Network X-Ray, WebMCP, Smart Router
    if (autoCompiler) {
      if (method === 'teach.start') return autoCompiler.startTeach(p);
      if (method === 'teach.record') return autoCompiler.recordTeachStep(p);
      if (method === 'teach.stop') return autoCompiler.stopTeach(p);
      if (method === 'skill.suggest') return { ok: true, skills: autoCompiler.matchForUrl(p) };
    }
    if (networkXray) {
      if (method === 'xray.extract') return { ok: true, tools: networkXray.extractFromTraffic(p) };
      if (method === 'xray.list') return { ok: true, tools: networkXray.listTools(p) };
      if (method === 'xray.buildScript') return networkXray.buildInTabFetchScript(p);
    }
    if (m2Webmcp) {
      if (method === 'webmcp.discoverScript') return { ok: true, script: m2Webmcp.buildDiscoverScript() };
      if (method === 'webmcp.normalize') return { ok: true, tools: m2Webmcp.normalizeCatalog(p.raw) };
      if (method === 'webmcp.invokeScript') return m2Webmcp.buildInvokeScript(p);
    }
    if (smartRouter && method === 'router.plan') {
      return smartRouter.plan(p);
    }

    // M3 · Auth Providers, Vault Broker, Native Agent
    if (authProviders) {
      if (method === 'auth.status') return authProviders.status();
      if (method === 'auth.setByokKey') return authProviders.setByokKey(p);
    }
    if (vaultBroker) {
      if (method === 'vault.list') return { ok: true, handles: vaultBroker.listHandles(p) };
      if (method === 'vault.store') return vaultBroker.storeCredential(p);
      if (method === 'vault.fill') return await vaultBroker.fillCredential(p);
    }
    if (nativeAgent) {
      if (method === 'dragon.task.start') return await nativeAgent.start(p);
      if (method === 'dragon.task.status') return nativeAgent.status(p.taskId);
      if (method === 'dragon.task.pause') return nativeAgent.pause(p.taskId);
      if (method === 'dragon.task.resume') return await nativeAgent.resume(p.taskId, p.resumeData);
      if (method === 'dragon.task.cancel') return nativeAgent.cancel(p.taskId);
      if (method === 'dragon.task.list') return { ok: true, tasks: nativeAgent.list() };
    }

    // M4 · 1-Tap Human-in-the-Loop Relay
    if (handoffRelay) {
      if (method === 'handoff.create') return await handoffRelay.create(p);
      if (method === 'handoff.list') return { ok: true, queue: handoffRelay.listQueue() };
      if (method === 'handoff.resolve') return await handoffRelay.resolve(p);
      if (method === 'handoff.cancel') return await handoffRelay.resolve({ ...p, outcome: 'aborted' });
    }

    // M5 · Living Workspaces & Event Watchers
    if (livingWorkspaces) {
      if (method === 'workspace.create') return livingWorkspaces.create(p);
      if (method === 'workspace.list') return { ok: true, workspaces: livingWorkspaces.list() };
      if (method === 'workspace.get') return livingWorkspaces.get(p.name);
      if (method === 'workspace.start') return await livingWorkspaces.start(p);
      if (method === 'workspace.stop') return await livingWorkspaces.stop(p);
      if (method === 'workspace.navigate') return await livingWorkspaces.navigate(p);
      if (method === 'workspace.evalJs') return await livingWorkspaces.evalJs(p);
      if (method === 'workspace.click') return await livingWorkspaces.click(p);
      if (method === 'workspace.screenshot') return await livingWorkspaces.screenshot(p);
      if (method === 'workspace.snapshot') return p.live === true ? await livingWorkspaces.snapshotLive(p) : livingWorkspaces.snapshot(p);
      if (method === 'workspace.fork') return livingWorkspaces.fork(p);
      if (method === 'workspace.rollback') return livingWorkspaces.rollback(p);
      if (method === 'workspace.archive') return livingWorkspaces.archive(p.name);
      if (method === 'workspace.coBrowse') return await livingWorkspaces.coBrowse(p);
      // Dragon 2.1 · Team QA Isolated Multi-Role Workspace RPCs
      if (method === 'workspace.accountIdentity') return await livingWorkspaces.accountIdentity(p);
      if (method === 'workspace.envSet') return await livingWorkspaces.envSet(p);
      if (method === 'workspace.envGet') return livingWorkspaces.envGet(p);
      if (method === 'workspace.envReset') return await livingWorkspaces.envReset(p);
      if (method === 'workspace.captureEvidence') return await livingWorkspaces.captureEvidence(p);
      if (method === 'workspace.startRecording') return await livingWorkspaces.startRecording(p);
      if (method === 'workspace.stopRecording') return await livingWorkspaces.stopRecording(p);
    }
    if (eventWatchers) {
      if (method === 'watcher.register') return eventWatchers.register(p);
      if (method === 'watcher.list') return { ok: true, watchers: eventWatchers.list() };
      if (method === 'watcher.pause') return eventWatchers.pause(p.id);
      if (method === 'watcher.resume') return eventWatchers.resume(p.id);
      if (method === 'watcher.remove') return eventWatchers.remove(p.id);
      if (method === 'watcher.tickOnce') return await eventWatchers.tickOnce(p.id);
    }

    return undefined;
  }

  async function handleHttp(req, res) {
    const pathname = (req.url || '/').split('?')[0];
    if (oauthMcpServer && (
      pathname.startsWith('/.well-known/oauth-')
      || pathname.startsWith('/oauth/')
      || pathname === '/mcp'
    )) {
      return await oauthMcpServer.handleHttp(req, res);
    }
    if (handoffRelay && pathname.startsWith('/handoff/')) {
      return await handoffRelay.handleHttp(req, res);
    }
    if (req.method === 'GET' && pathname === '/console') {
      const fs = require('node:fs');
      const fp = path.join(__dirname, 'ui', 'agent-console.html');
      if (fs.existsSync(fp)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(fs.readFileSync(fp, 'utf8'));
        return true;
      }
    }
    return false;
  }

  function handleUpgrade(req, socket, head) {
    const pathname = (req.url || '/').split('?')[0];
    if (handoffRelay && /^\/handoff\/[^/]+\/ws$/.test(pathname)) {
      handoffRelay.handleUpgrade(req, socket, head);
      return true;
    }
    return false;
  }

  function observeAfterDo(params, result) {
    if (!autoCompiler || !v2Config.getFlags(env).autoCompile) return null;
    try {
      const url = (result && result.url) || (params && params.url) || null;
      const sessionId = (params && (params.sessionId || (params.session && params.session.sessionId))) || 'default';
      return autoCompiler.observeDo({ sessionId, url, steps: params && params.steps, result });
    } catch { return null; }
  }

  function shutdown() {
    if (eventWatchers) try { eventWatchers.stopAll(); } catch {}
    if (handoffRelay) try { handoffRelay.shutdown(); } catch {}
    if (livingWorkspaces) try { livingWorkspaces.shutdown(); } catch {}
  }

  return {
    v2Dir,
    decisionClient,
    reflexBrain,
    injectionShield,
    autoCompiler,
    networkXray,
    smartRouter,
    authProviders,
    vaultBroker,
    nativeAgent,
    oauthMcpServer,
    handoffRelay,
    livingWorkspaces,
    eventWatchers,
    handleRpc,
    handleHttp,
    handleUpgrade,
    observeAfterDo,
    shutdown,
  };
}

module.exports = { createV2Runtime };
