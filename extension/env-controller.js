// R1a — the per-tab driver behind env.*, sensors.*, frames.* and paintSnapshot. It talks CDP only
// through deps.send(method, params), so the same code runs over chrome.debugger in the service
// worker and over any CDP session in the tests. Dual export, like env-core.js.
//
// deps: {
//   send(method, params) → Promise<result>           CDP command on this tab's session
//   now() → epoch ms                                    defaults to Date.now
//   setTimeout / clearTimeout                           defaults to the globals
//   hash(base64) → Promise<hex>                         frame dedupe (sha-256 of the frame bytes)
//   privacy: { install(), attest({hold}|{verifyOnly,expect}), renderCheck(b64, mime, geo, quality), remove(), owned() }
//                                                       C2 masks for the frame window (the extension wires the real ones)
//   redactUrl(url) → string                             what a request log may keep of a URL
//   busy() → string|null                                another capture owns the tab (a recording)
// }
(function (root) {
  'use strict';
  const E = (typeof module !== 'undefined' && module.exports) ? require('./env-core.js') : root.DragonEnv;
  const { LIMITS, typed } = E;
  const READBACK_WORLD = '__dragon_readback';

  function utf8Base64(text) {
    const bytes = new TextEncoder().encode(String(text || ''));
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  const defaultRedact = (url) => { try { const u = new URL(String(url)); return u.origin + u.pathname; } catch (_) { return null; } };
  const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
  const clampNum = (v, [lo, hi], dflt) => { const n = Number(v); return v == null || !Number.isFinite(n) ? dflt : Math.max(lo, Math.min(hi, Math.round(n))); };

  function createEnvController(deps) {
    deps = deps || {};
    const send = deps.send;
    if (typeof send !== 'function') throw new Error('createEnvController: deps.send is required');
    const now = deps.now || (() => Date.now());
    const setT = deps.setTimeout || ((fn, ms) => setTimeout(fn, ms));
    const clearT = deps.clearTimeout || ((id) => clearTimeout(id));
    const redactUrl = deps.redactUrl || defaultRedact;
    const sleep = (ms) => new Promise((resolve) => setT(resolve, ms));
    const caps = { byRule: true };

    const state = {
      conditions: E.defaultConditions(), caseId: null, role: 'test', ttlMs: LIMITS.defaultTtlMs,
      setAt: null, expiresAt: null, verified: null, touched: new Set(), baseline: null, cpu: null,
      ruleStats: {}, held: new Map(), requestLog: [], reapplied: 0, lostHeld: 0, animationOn: false,
      sensors: null, sensorSeq: 0, frames: null, readbackCtx: null,
    };

    // ── isolated-world evaluation (readback) ───────────────────────────────
    async function isolatedEval(expression) {
      for (let attempt = 0; attempt < 2; attempt++) {
        const tree = await send('Page.getFrameTree', {});
        const frame = tree && tree.frameTree && tree.frameTree.frame;
        if (!frame) throw typed('ENV_READBACK_FAILED', 'no main frame');
        if (!state.readbackCtx || state.readbackCtx.loaderId !== frame.loaderId || state.readbackCtx.frameId !== frame.id) {
          const world = await send('Page.createIsolatedWorld', { frameId: frame.id, worldName: READBACK_WORLD, grantUniveralAccess: false });
          state.readbackCtx = { id: world.executionContextId, frameId: frame.id, loaderId: frame.loaderId };
        }
        try {
          const r = await send('Runtime.evaluate', { expression, contextId: state.readbackCtx.id, returnByValue: true, awaitPromise: true });
          if (r && r.exceptionDetails) throw typed('ENV_READBACK_FAILED', String((r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text).slice(0, 160));
          return r && r.result ? r.result.value : undefined;
        } catch (error) {
          if (attempt === 0 && /context|Cannot find|not found|destroyed/i.test(String(error && error.message))) { state.readbackCtx = null; continue; }
          throw error;
        }
      }
      throw typed('ENV_READBACK_FAILED', 'isolated world unavailable');
    }
    async function cpuMeasure() {
      if (!state.cpu) {
        // Calibrate once per case so the default loop takes a few milliseconds.
        let iterations = 2e6, ms = Number(await isolatedEval(E.cpuProbeExpression(iterations)));
        if (ms > 0 && ms < 3) { iterations = Math.min(5e7, Math.round(iterations * 5 / ms)); ms = Number(await isolatedEval(E.cpuProbeExpression(iterations))); }
        state.cpu = { iterations, baselineMs: ms };
      }
      const ms = Number(await isolatedEval(E.cpuProbeExpression(state.cpu.iterations)));
      return Math.round((ms / Math.max(0.05, state.cpu.baselineMs)) * 100) / 100;
    }
    async function readback(conditions, which) {
      which = which || {};
      const page = await isolatedEval(E.readbackExpression(conditions));
      const extra = {};
      if (which.animation) {
        try { await send('Animation.enable', {}); state.animationOn = true; const r = await send('Animation.getPlaybackRate', {}); extra.playbackRate = r && r.playbackRate; }
        catch (error) { extra.playbackRate = null; }
      }
      if (which.cpu) extra.cpuSlowdown = await cpuMeasure();
      extra.fetch = { enabled: (state.conditions.requests || []).length > 0 && state.fetchOn === true, held: state.held.size };
      if (which.fetchEnabled !== undefined) extra.fetch.enabled = which.fetchEnabled;
      return { page, ...extra };
    }
    function verify(conditions, rb) {
      return E.verifyReadback(conditions, rb.page, state.baseline && state.baseline.page, { playbackRate: rb.playbackRate, cpuSlowdown: rb.cpuSlowdown, fetch: rb.fetch });
    }

    // ── one dimension ──────────────────────────────────────────────────────
    async function applyDimension(dim, value) {
      if (dim === 'requests') await releaseHeld((h) => !(value || []).some((r) => r.id === h.ruleId), 'rule-removed');
      let commands;
      try { commands = E.dimensionCommands(dim, value, { byRule: caps.byRule }); }
      catch (error) { throw error; }
      for (const [method, params] of commands) {
        try { await send(method, params); }
        catch (error) {
          const message = String((error && error.message) || error);
          if (dim === 'network' && caps.byRule && /emulateNetworkConditionsByRule|overrideNetworkState/.test(method) && /not found|wasn't found|Unknown method|unknown/i.test(message)) {
            caps.byRule = false;
            return applyDimension(dim, value);
          }
          if (/wasn't found|not found|Unknown method/i.test(message)) throw typed('ENV_UNSUPPORTED', dim + ': this CDP client has no ' + method + ' (chrome.debugger exposes no Animation domain): nothing was changed', { dimension: dim });
          throw typed('ENV_APPLY_FAILED', dim + ': ' + method + ' failed: ' + message.slice(0, 160), { dimension: dim });
        }
      }
      if (dim === 'requests') state.fetchOn = !!(value && value.length);
      if (dim === 'animation') { if (value) state.animationOn = true; else await maybeDisableAnimation(); }
    }
    async function maybeDisableAnimation() {
      const needed = !!state.conditions.animation || !!(state.sensors && state.sensors.running && state.sensors.cfg.streamKinds.includes('animation'));
      if (!needed && state.animationOn) { try { await send('Animation.disable', {}); } catch (_) {} state.animationOn = false; }
    }

    // ── env.set ────────────────────────────────────────────────────────────
    async function apply(params) {
      const n = E.normaliseConditions(params, state.conditions);
      if (n.errors.length) throw typed('ENV_INVALID', n.errors.join('; '), { errors: n.errors });
      let previousCase = null;
      if (n.caseId && state.caseId && n.caseId !== state.caseId && active()) {
        const ended = await reset({ reason: 'case-change' });
        previousCase = { caseId: ended.endedCase, restored: ended.restored, atDefault: ended.atDefault };
      }
      const role = n.role || state.role || 'test';
      if (n.conditions.animation && role !== 'evidence') {
        throw typed('ENV_EVIDENCE_TAB_REQUIRED', 'animation playback rate is for evidence tabs only: pass role:"evidence" (the receipt then marks every action on this tab as evidence, not verdict)');
      }
      if (!state.baseline) state.baseline = await readback(E.defaultConditions(), { cpu: n.changed.includes('cpu') && !!n.conditions.cpu });
      else if (n.changed.includes('cpu') && n.conditions.cpu && !state.cpu) await cpuMeasure();
      const prev = E.cloneConditions(state.conditions);
      const next = n.conditions;
      const changed = n.changed.filter((dim) => !E.dimensionEqual(prev, next, dim));
      const done = [];
      const rollback = async () => { for (const dim of done.reverse()) { try { await applyDimension(dim, prev[dim]); } catch (_) {} } };
      for (const dim of E.DIMENSIONS) {
        if (!changed.includes(dim)) continue;
        try { await applyDimension(dim, next[dim]); done.push(dim); }
        catch (error) {
          state.conditions = prev;
          await rollback();
          throw error.code ? error : typed('ENV_APPLY_FAILED', String(error && error.message || error).slice(0, 200), { dimension: dim });
        }
        // Rules that change apply to new traffic only: their counters start again.
        if (dim === 'requests') state.ruleStats = {};
      }
      state.conditions = next;
      const wasCase = state.caseId;
      if (n.caseId) state.caseId = n.caseId;
      state.role = role;
      for (const dim of done) state.touched.add(dim);
      if (n.ttlMs) state.ttlMs = n.ttlMs;
      state.setAt = now();
      state.expiresAt = E.isDefault(next) && !probing() ? null : state.setAt + state.ttlMs;
      let rb = await readback(next, { cpu: done.includes('cpu'), animation: done.includes('animation') || !!next.animation });
      let check = verify(next, rb);
      for (let retry = 0; retry < 2 && !check.verified && check.mismatches.every((m) => m.dim === 'cpu'); retry++) {
        rb.cpuSlowdown = await cpuMeasure();
        check = verify(next, rb);
      }
      if (!check.verified) {
        state.conditions = prev;
        state.caseId = wasCase;
        await rollback();
        state.verified = prev && !E.isDefault(prev) ? state.verified : null;
        return { ok: false, code: 'ENV_READBACK_MISMATCH', error: 'the page does not read the requested conditions: ' + check.mismatches.map((m) => m.dim + '.' + m.field).join(', '),
          mismatches: check.mismatches, readback: rb, rolledBack: done, conditions: record() };
      }
      state.verified = true;
      return { ok: true, applied: done, conditions: record(), readback: rb, ...(previousCase ? { previousCase } : {}) };
    }

    // ── env.reset ──────────────────────────────────────────────────────────
    async function reset(opts) {
      opts = opts || {};
      const endedCase = state.caseId;
      const out = { restored: [], released: 0, sensors: null, frames: null };
      if (state.frames) out.frames = await framesAbort('reset');
      if (state.sensors) {
        if (state.sensors.running) out.sensors = await sensorsStop();
        state.sensors = null;
      }
      out.released = await releaseHeld(() => true, 'reset');
      const dims = E.DIMENSIONS.filter((dim) => state.touched.has(dim) || !E.dimensionEqual(state.conditions, E.defaultConditions(), dim));
      const errors = [];
      for (const dim of dims) {
        try { await applyDimension(dim, dim === 'requests' ? [] : null); out.restored.push(dim); }
        catch (error) { errors.push({ dim, error: String(error && error.message || error).slice(0, 160) }); }
      }
      state.conditions = E.defaultConditions();
      await maybeDisableAnimation();
      let rb = null, check = { verified: true, mismatches: [] };
      if (state.baseline && (dims.length || opts.readback)) {
        rb = await readback(state.conditions, { cpu: dims.includes('cpu'), animation: dims.includes('animation'), fetchEnabled: state.fetchOn === true });
        check = verify(state.conditions, rb);
        if (!check.verified) {
          // One more pass over what still reads wrong (a noisy CPU timing is measured again).
          for (const dim of [...new Set(check.mismatches.map((m) => m.dim))]) { if (dim !== 'cpu') { try { await applyDimension(dim, dim === 'requests' ? [] : null); } catch (_) {} } }
          rb = await readback(state.conditions, { cpu: dims.includes('cpu'), animation: dims.includes('animation'), fetchEnabled: state.fetchOn === true });
          check = verify(state.conditions, rb);
          for (let retry = 0; retry < 2 && !check.verified && check.mismatches.every((m) => m.dim === 'cpu'); retry++) { rb.cpuSlowdown = await cpuMeasure(); check = verify(state.conditions, rb); }
        }
      }
      const atDefault = check.verified && errors.length === 0;
      if (atDefault) {
        state.caseId = null; state.role = 'test'; state.touched = new Set(); state.baseline = null; state.cpu = null;
        state.ruleStats = {}; state.setAt = null; state.expiresAt = null; state.ttlMs = LIMITS.defaultTtlMs;
        // The defaults themselves are now confirmed by readback (null: nothing had been forced to compare).
        state.verified = rb ? true : null;
      } else state.verified = false;
      return { ok: atDefault, ...(atDefault ? {} : { code: 'ENV_RESET_UNVERIFIED', error: 'defaults could not be confirmed: ' + [...errors.map((e) => e.dim), ...check.mismatches.map((m) => m.dim + '.' + m.field)].join(', ') }),
        reason: opts.reason || 'reset', endedCase, atDefault, ...out, errors, mismatches: check.mismatches, readback: rb, conditions: record() };
    }

    // ── requests (Fetch) ───────────────────────────────────────────────────
    function logRequest(entry) { state.requestLog.push(entry); if (state.requestLog.length > 200) state.requestLog.shift(); }
    async function continueRequest(requestId, why) {
      const h = state.held.get(requestId);
      if (h) { clearT(h.timer); state.held.delete(requestId); }
      try { await send('Fetch.continueRequest', { requestId }); if (h) logRequest({ t: now(), ruleId: h.ruleId, action: h.action, url: h.url, method: h.method, outcome: 'released:' + why }); return true; }
      catch (_) { return false; }
    }
    async function releaseHeld(predicate, why) {
      let n = 0;
      for (const [requestId, h] of [...state.held.entries()]) if (predicate(h)) { if (await continueRequest(requestId, why)) n++; else state.held.delete(requestId); }
      return n;
    }
    async function onRequestPaused(p) {
      const rule = E.matchRule(state.conditions.requests, p.request, p.resourceType, state.ruleStats);
      const url = redactUrl(p.request && p.request.url);
      const method = String((p.request && p.request.method) || 'GET');
      if (!rule) { try { await send('Fetch.continueRequest', { requestId: p.requestId }); } catch (_) {} return; }
      const stats = state.ruleStats[rule.id] || (state.ruleStats[rule.id] = { matched: 0, lastAt: null });
      stats.matched++; stats.lastAt = now();
      if (rule.action === 'hold' || rule.action === 'delay') {
        const ms = rule.action === 'hold' ? rule.holdMs : rule.delayMs;
        const timer = setT(() => { continueRequest(p.requestId, rule.action === 'hold' ? 'hold-timeout' : 'delay'); }, ms);
        state.held.set(p.requestId, { requestId: p.requestId, ruleId: rule.id, action: rule.action, url, method, resourceType: p.resourceType, t: now(), until: now() + ms, timer });
        logRequest({ t: now(), ruleId: rule.id, action: rule.action, url, method, outcome: 'held' });
        return;
      }
      try {
        if (rule.action === 'fail') await send('Fetch.failRequest', { requestId: p.requestId, errorReason: rule.errorReason });
        else await send('Fetch.fulfillRequest', { requestId: p.requestId, responseCode: rule.status,
          responseHeaders: [{ name: 'Content-Type', value: rule.contentType }, { name: 'Cache-Control', value: 'no-store' }], body: utf8Base64(rule.body) });
        logRequest({ t: now(), ruleId: rule.id, action: rule.action, url, method, outcome: rule.action === 'fail' ? 'failed:' + rule.errorReason : 'responded:' + rule.status });
      } catch (error) {
        logRequest({ t: now(), ruleId: rule.id, action: rule.action, url, method, outcome: 'error:' + String(error && error.message || error).slice(0, 80) });
        try { await send('Fetch.continueRequest', { requestId: p.requestId }); } catch (_) {}
      }
    }
    async function release(params) {
      params = params || {};
      const ruleId = params.ruleId == null ? null : String(params.ruleId);
      const requestId = params.requestId == null ? null : String(params.requestId);
      const released = await releaseHeld((h) => (!ruleId || h.ruleId === ruleId) && (!requestId || h.requestId === requestId), 'release');
      return { ok: true, released, held: heldList() };
    }
    function heldList() { return [...state.held.values()].map((h) => ({ requestId: h.requestId, ruleId: h.ruleId, action: h.action, url: h.url, method: h.method, resourceType: h.resourceType || null, t: h.t, until: h.until })); }

    // ── env.get ────────────────────────────────────────────────────────────
    async function get(params) {
      params = params || {};
      let rb = null, check = null;
      if (params.readback !== false) {
        try { rb = await readback(state.conditions, { animation: !!state.conditions.animation, cpu: params.cpu === true }); check = verify(state.conditions, rb); }
        catch (error) { rb = { error: String(error && error.message || error).slice(0, 160) }; }
      }
      return { ok: true, conditions: record(), atDefault: !active(), readback: rb, verified: check ? check.verified : null, mismatches: check ? check.mismatches : [],
        held: heldList(), requests: state.requestLog.slice(-50), ruleStats: JSON.parse(JSON.stringify(state.ruleStats)), reapplied: state.reapplied, lostHeld: state.lostHeld,
        baseline: state.baseline ? state.baseline.page : null };
    }

    // ── sensors ────────────────────────────────────────────────────────────
    function ingest(ev) {
      const s = state.sensors;
      if (!s) return;
      ev.seq = ++state.sensorSeq;
      s.buffer.push(ev);
      s.total++;
      if (s.buffer.length > LIMITS.sensorBuffer) { s.buffer.shift(); s.overflow++; }
    }
    async function sensorsStart(params) {
      params = params || {};
      if (state.sensors && state.sensors.running) await sensorsStop();
      const cfg = E.sensorConfig(params);
      if (cfg.errors.length) throw typed('ENV_INVALID', cfg.errors.join('; '), { errors: cfg.errors });
      // A stream kind whose CDP domain this client lacks is measured in the isolated world instead.
      const streams = {};
      for (const kind of cfg.streamKinds.slice()) {
        const probe = kind === 'layout-shift' ? ['PerformanceTimeline.enable', { eventTypes: ['layout-shift'] }] : ['Animation.enable', {}];
        try { await send(probe[0], probe[1]); streams[kind] = 'cdp'; if (kind === 'animation') state.animationOn = true; }
        catch (error) {
          if (!/wasn't found|not found|Unknown method/i.test(String(error && error.message))) throw typed('SENSORS_START_FAILED', String(error && error.message || error).slice(0, 200));
          cfg.streamKinds = cfg.streamKinds.filter((k) => k !== kind);
          cfg.pageKinds.push(kind);
          streams[kind] = 'isolated-world';
        }
      }
      for (const kind of cfg.pageKinds) if (E.STREAM_KINDS.includes(kind) && !streams[kind]) streams[kind] = 'isolated-world';
      // running from the start: runImmediately evaluates the script during the command, so the
      // current document's first batch (hello, initial sizes and visibility) arrives before it returns.
      const s = { cfg, identifier: null, contexts: new Set(), buffer: [], total: 0, overflow: 0, pageDropped: 0, docs: {}, startedAt: now(), running: true, clock: null };
      state.sensors = s;
      const undo = [];
      try {
        try { await send('Runtime.enable', {}); } catch (_) {}
        if (cfg.pageKinds.length) {
          await send('Runtime.addBinding', { name: cfg.binding, executionContextName: cfg.worldName });
          undo.push(() => send('Runtime.removeBinding', { name: cfg.binding }));
          const added = await send('Page.addScriptToEvaluateOnNewDocument', { source: E.sensorSource(cfg), worldName: cfg.worldName, runImmediately: true });
          s.identifier = added && added.identifier;
          undo.push(() => send('Page.removeScriptToEvaluateOnNewDocument', { identifier: s.identifier }));
        }
        if (cfg.streamKinds.includes('layout-shift')) undo.push(() => send('PerformanceTimeline.enable', { eventTypes: [] }));
      } catch (error) {
        s.running = false;
        for (const fn of undo.reverse()) { try { await fn(); } catch (_) {} }
        state.sensors = null;
        throw typed('SENSORS_START_FAILED', String(error && error.message || error).slice(0, 200));
      }
      // Clock: page time (timeOrigin + now) against Dragon's, measured once at start.
      try {
        const before = now();
        const page = Number(await isolatedEval('performance.timeOrigin + performance.now()'));
        const after = now();
        s.clock = { unit: 'ms', base: 'unix-epoch', pageSkewMs: Math.round((page - (before + after) / 2) * 10) / 10, measuredWithinMs: after - before };
      } catch (_) { s.clock = { unit: 'ms', base: 'unix-epoch', pageSkewMs: null, measuredWithinMs: null }; }
      if (!state.setAt) { state.setAt = now(); state.expiresAt = state.setAt + state.ttlMs; }
      return { ok: true, startedAt: s.startedAt, worldName: cfg.worldName, kinds: cfg.kinds, streams, watch: cfg.watch, maxTargets: cfg.maxTargets, clock: s.clock, cursor: state.sensorSeq, conditions: record() };
    }
    function sensorsRead(params) {
      params = params || {};
      const s = state.sensors;
      if (!s) return { ok: false, code: 'SENSORS_NOT_RUNNING', error: 'no sensors on this tab: call sensors.start first' };
      const since = Number.isFinite(Number(params.since)) ? Number(params.since) : 0;
      const max = clampNum(params.max, [1, LIMITS.sensorReadMax], 500);
      const kinds = Array.isArray(params.kinds) && params.kinds.length ? new Set(params.kinds) : null;
      const events = [];
      let cursor = since, more = false;
      for (const ev of s.buffer) {
        if (ev.seq <= since) continue;
        if (kinds && !kinds.has(ev.k)) { cursor = ev.seq; continue; }
        if (events.length >= max) { more = true; break; }
        events.push(ev); cursor = ev.seq;
      }
      const oldest = s.buffer.length ? s.buffer[0].seq : state.sensorSeq + 1;
      return { ok: true, running: s.running, events, cursor, latest: state.sensorSeq, more, gap: since + 1 < oldest && since < state.sensorSeq && s.overflow > 0,
        overflow: s.overflow, pageDropped: s.pageDropped, total: s.total, clock: s.clock, docs: Object.keys(s.docs).length, contexts: s.contexts.size, conditions: record() };
    }
    async function sensorsStop() {
      const s = state.sensors;
      if (!s) return { ok: false, code: 'SENSORS_NOT_RUNNING', error: 'no sensors on this tab' };
      if (!s.running) return { ok: true, stopped: true, already: true, total: s.total };
      s.running = false;
      let stopped = 0;
      for (const contextId of [...s.contexts]) {
        try { const r = await send('Runtime.evaluate', { contextId, expression: '!!(globalThis.__dragonSensors && globalThis.__dragonSensors.stop())', returnByValue: true }); if (r && r.result && r.result.value === true) stopped++; } catch (_) {}
      }
      const errors = [];
      if (s.identifier) { try { await send('Page.removeScriptToEvaluateOnNewDocument', { identifier: s.identifier }); } catch (e) { errors.push('removeScript'); } }
      if (s.cfg.pageKinds.length) { try { await send('Runtime.removeBinding', { name: s.cfg.binding }); } catch (e) { errors.push('removeBinding'); } }
      if (s.cfg.streamKinds.includes('layout-shift')) { try { await send('PerformanceTimeline.enable', { eventTypes: [] }); } catch (e) { errors.push('timeline'); } }
      await maybeDisableAnimation();
      if (E.isDefault(state.conditions) && !state.frames) { state.setAt = null; state.expiresAt = null; }
      return { ok: errors.length === 0, stopped: true, contextsStopped: stopped, contexts: s.contexts.size, total: s.total, cursor: state.sensorSeq, errors, conditions: record() };
    }

    // ── frame window ───────────────────────────────────────────────────────
    async function framesStart(params) {
      params = params || {};
      if (state.frames) throw typed('FRAMES_BUSY', 'a frame window is already open on this tab: frames.stop it first');
      const busy = deps.busy && deps.busy();
      if (busy) throw typed('FRAMES_BUSY', busy);
      const privacy = deps.privacy;
      if (!privacy) throw typed('C2_MASK_FAILED', 'no privacy mask provider: frames refused');
      const rawMask = params.maskMode !== undefined ? params.maskMode : params.mask;
      const maskMode = rawMask === false || rawMask === 'off' ? 'off'
        : (rawMask === 'secrets' ? 'secrets' : 'strict');
      const maskRequired = maskMode !== 'off';
      const opts = {
        maxWidth: clampNum(params.maxWidth, LIMITS.framesMaxWidth, LIMITS.framesDefaultWidth),
        maxHeight: params.maxHeight == null ? null : clampNum(params.maxHeight, LIMITS.framesMaxWidth, null),
        quality: clampNum(params.quality, LIMITS.framesQuality, LIMITS.framesDefaultQuality),
        everyNthFrame: clampNum(params.everyNthFrame, [1, 10], 1),
        maxMs: clampNum(params.maxMs, LIMITS.framesMaxMs, LIMITS.framesDefaultMs),
        maxFrames: clampNum(params.maxFrames, LIMITS.framesMaxFrames, LIMITS.framesDefaultFrames),
        maskMode,
      };
      const fw = { id: 'fw-' + now().toString(36) + '-' + Math.random().toString(16).slice(2, 8), opts, frames: [], bytes: 0, pairs: [], marks: [],
        counts: { received: 0, preGuard: 0, capped: 0 }, startedAt: now(), guardFrom: null, capturing: false, stoppedAt: null, endReason: null, loop: null, wake: null, timer: null, purge: null, ownsMask: false, maskMode, maskRequired };
      state.frames = fw;
      try {
        if (maskRequired) {
          const installed = await privacy.install({ maskMode });
          if (!installed || installed.privacyMasked !== true) throw typed('C2_MASK_FAILED', 'mask not attested (' + ((installed && installed.maskError) || 'unknown') + '); frames refused');
          fw.ownsMask = true;
          // The first frame Dragon may keep comes after a shutter whose own bytes show the mask.
          const hold = await privacy.attest({ hold: true, maskMode });
          if (!hold || !hold.privacyMasked) throw typed('C2_MASK_FAILED', 'mask hold failed (' + ((hold && hold.maskError) || 'unknown') + '); frames refused');
          const shot = await send('Page.captureScreenshot', { format: 'jpeg', quality: opts.quality, captureBeyondViewport: false });
          const after = await privacy.attest({ verifyOnly: true, expect: hold });
          if (!after || !after.privacyMasked) throw typed('C2_MASK_FAILED', 'mask changed during the proof shutter; frames refused');
          const rendered = await privacy.renderCheck(shot && shot.data, 'image/jpeg', after.renderGeometry, opts.quality);
          if (!rendered || !rendered.ok) throw typed('C2_MASK_FAILED', 'mask did not render in the proof shutter (' + ((rendered && rendered.reason) || 'unknown') + '); frames refused');
          fw.guardFrom = now();
          fw.capturing = true;
          fw.loop = pairLoop(fw);
        } else {
          fw.guardFrom = now();
          fw.capturing = true;
        }
        await send('Page.startScreencast', { format: 'jpeg', quality: opts.quality, maxWidth: opts.maxWidth, ...(opts.maxHeight ? { maxHeight: opts.maxHeight } : {}), everyNthFrame: opts.everyNthFrame });
        fw.timer = setT(() => { stopCapture(fw, 'max-ms'); }, opts.maxMs);
      } catch (error) {
        fw.capturing = false;
        if (fw.wake) fw.wake();
        try { if (fw.loop) await fw.loop; } catch (_) {}
        try { await send('Page.stopScreencast', {}); } catch (_) {}
        if (fw.ownsMask) { try { await privacy.remove(); } catch (_) {} }
        state.frames = null;
        throw error.code ? error : typed('FRAMES_START_FAILED', String(error && error.message || error).slice(0, 200));
      }
      if (!state.setAt) { state.setAt = now(); state.expiresAt = state.setAt + state.ttlMs; }
      return { ok: true, windowId: fw.id, startedAt: fw.startedAt, guardFrom: fw.guardFrom, params: opts, clock: { unit: 'ms', base: 'unix-epoch', frames: 'Page.screencastFrame metadata.timestamp' }, conditions: record() };
    }
    async function pairLoop(fw) {
      const privacy = deps.privacy;
      while (fw.capturing) {
        let hold = null;
        try { hold = await privacy.attest({ hold: true }); } catch (_) { hold = null; }
        const from = now();
        await new Promise((resolve) => { fw.wake = resolve; const id = setT(resolve, LIMITS.framesPairMs); fw.wakeTimer = id; });
        fw.wake = null;
        const to = now();
        let verify = null;
        try { verify = hold && hold.privacyMasked ? await privacy.attest({ verifyOnly: true, expect: hold }) : null; } catch (_) { verify = null; }
        const ok = !!(hold && hold.privacyMasked && verify && verify.privacyMasked);
        fw.pairs.push({ from, to, ok, geo: verify && verify.renderGeometry || null, reason: ok ? null : String((verify && verify.maskError) || (hold && hold.maskError) || 'attestation-error').slice(0, 60) });
        if (!ok && fw.capturing) await sleep(25);
      }
    }
    function onScreencastFrame(p) {
      try { Promise.resolve(send('Page.screencastFrameAck', { sessionId: p.sessionId })).catch(() => {}); } catch (_) {}
      const fw = state.frames;
      if (!fw || !fw.capturing) return;
      const m = p.metadata || {};
      const t = Number.isFinite(m.timestamp) && m.timestamp > 0 ? m.timestamp * 1000 : now();
      fw.counts.received++;
      if (t < fw.guardFrom) { fw.counts.preGuard++; return; }
      const len = typeof p.data === 'string' ? p.data.length : 0;
      if (!len) return;
      if (fw.frames.length >= fw.opts.maxFrames || fw.bytes + len > LIMITS.framesMaxBytes) {
        fw.counts.capped++;
        if (fw.counts.capped === 1) stopCapture(fw, 'cap');
        return;
      }
      fw.bytes += len;
      fw.frames.push({ seq: fw.counts.received, t, data: p.data, len,
        meta: { deviceWidth: m.deviceWidth, deviceHeight: m.deviceHeight, scrollX: m.scrollOffsetX, scrollY: m.scrollOffsetY, pageScaleFactor: m.pageScaleFactor } });
    }
    async function stopCapture(fw, reason) {
      if (!fw.capturing) { if (fw.loop) { try { await fw.loop; } catch (_) {} } return; }
      fw.capturing = false;
      fw.endReason = reason;
      fw.stoppedAt = now();
      clearT(fw.timer);
      try { await send('Page.stopScreencast', {}); } catch (_) {}
      if (fw.wake) { clearT(fw.wakeTimer); fw.wake(); }
      try { await fw.loop; } catch (_) {}
      // A window nobody collects is dropped from memory.
      if (reason !== 'stop' && reason !== 'abort') fw.purge = setT(() => { if (state.frames === fw) framesAbort('unclaimed'); }, 60000);
    }
    function framesMark(params) {
      const fw = state.frames;
      if (!fw) return { ok: false, code: 'FRAMES_NOT_RUNNING', error: 'no frame window on this tab' };
      const mark = { t: params && Number.isFinite(params.t) ? params.t : now(), label: String((params && params.label) || 'mark').slice(0, 60) };
      if (fw.marks.length < 64) fw.marks.push(mark);
      return { ok: true, t: mark.t, label: mark.label, capturing: fw.capturing };
    }
    async function framesStop(params) {
      params = params || {};
      const fw = state.frames;
      if (!fw) return { ok: false, code: 'FRAMES_NOT_RUNNING', error: 'no frame window on this tab: call frames.start first' };
      await stopCapture(fw, 'stop');
      clearT(fw.purge);
      const hash = deps.hash || (async (b64) => String(b64.length) + ':' + b64.slice(-64));
      for (const f of fw.frames) f.hash = await hash(f.data);
      let keep = params.keep;
      if (keep != null && keep !== 'all' && keep !== 'none' && !Array.isArray(keep)) keep = 'none';
      const plan = E.selectFrames(fw.frames, { keep, edges: params.edges, marks: fw.marks, maxKeep: params.maxKeep });
      const bySeq = new Map(fw.frames.map((f) => [f.seq, f]));
      const counts = { ...fw.counts, buffered: fw.frames.length, duplicates: plan.duplicates, selected: plan.selected.length, truncated: plan.truncated, kept: 0, privacyUnverified: 0, privacyDropped: 0, maskFailures: 0 };
      const kept = [];
      for (const pick of plan.selected) {
        const f = bySeq.get(pick.seq);
        if (fw.maskRequired !== false) {
          const pair = E.bracketPair(fw.pairs, f.t);
          if (!pair) { counts.privacyUnverified++; continue; }
          let rendered = null;
          try { rendered = await deps.privacy.renderCheck(f.data, 'image/jpeg', pair.geo, fw.opts.quality); } catch (error) { rendered = { ok: false, reason: 'mask-render-unverified' }; }
          if (!rendered || !rendered.ok) {
            if (rendered && rendered.reason === 'mask-not-rendered' && !rendered.overlap) counts.maskFailures++;
            else counts.privacyDropped++;
            continue;
          }
        }
        kept.push({ seq: f.seq, t: f.t, reason: pick.reason, data: f.data, hash: f.hash, ...f.meta });
      }
      let cleanup = null;
      if (fw.ownsMask) { try { cleanup = await deps.privacy.remove(); } catch (error) { cleanup = { removed: false, error: String(error && error.message || error).slice(0, 120) }; } }
      const failed = counts.maskFailures > 0;
      counts.kept = failed ? 0 : kept.length;
      const keptSeq = new Set(failed ? [] : kept.map((f) => f.seq));
      const dupSeq = new Set();
      { let prev = null; for (const f of fw.frames.slice().sort((a, b) => a.t - b.t)) { if (prev && prev.hash === f.hash) dupSeq.add(f.seq); prev = f; } }
      const result = {
        ok: !failed, ...(failed ? { code: 'C2_MASK_FAILED', error: 'a kept frame did not show the privacy mask: the whole window is refused' } : {}),
        windowId: fw.id, startedAt: fw.startedAt, guardFrom: fw.guardFrom, stoppedAt: fw.stoppedAt, endReason: fw.endReason, params: fw.opts,
        marks: fw.marks.slice(), clock: { unit: 'ms', base: 'unix-epoch' }, counts,
        privacy: { masked: fw.maskRequired !== false, maskMode: fw.maskMode || 'strict', pairs: fw.pairs.length, pairsFailed: fw.pairs.filter((p) => !p.ok).length, maskFailures: counts.maskFailures, cleanup },
        index: fw.frames.slice(0, LIMITS.framesIndexMax).map((f) => ({ seq: f.seq, t: Math.round(f.t * 10) / 10, len: f.len, hash: String(f.hash).slice(0, 16), dup: dupSeq.has(f.seq), kept: keptSeq.has(f.seq) })),
        frames: failed ? [] : kept,
      };
      state.frames = null;
      if (E.isDefault(state.conditions) && !(state.sensors && state.sensors.running)) { state.setAt = null; state.expiresAt = null; }
      result.conditions = record();
      return result;
    }
    async function framesAbort(why) {
      const fw = state.frames;
      if (!fw) return null;
      await stopCapture(fw, 'abort');
      clearT(fw.purge);
      let cleanup = null;
      if (fw.ownsMask && deps.privacy) { try { cleanup = await deps.privacy.remove(); } catch (_) { cleanup = { removed: false }; } }
      const discarded = fw.frames.length;
      fw.frames = [];
      state.frames = null;
      return { aborted: true, reason: why || 'abort', discarded, cleanup };
    }

    // ── one probe trial in one call (frames.trial) ─────────────────────────
    // The window opens, the action runs and the window closes inside this one call, so no caller latency can fall
    // between them: sensors (unless already running) and the frame window open, `sample` is read once before the
    // action, the action steps run through the caller's do engine (their trusted input marks the window), `sample`
    // is read again at each `at` offset after the mark, the window stays open to +afterMs and then, one extendStepMs
    // at a time up to +maxMs, while the tab has a request in flight ('network'), a change event arrived in the last
    // quietMs ('dom') or the last sample says {hold:true} ('sample'); then the frames are kept and the window closed,
    // the sensor events of the trial read (at most maxEvents; the rest through sensors.read from `cursor`) and the
    // sensors this call started stopped. Nothing it opened is left behind (`after`).
    // io: { runSteps(steps) -> the do answer, sample(expr) -> the page value, networkBusy(fromT) -> bool,
    //       network?(fromT) -> [{t, method, url, status, type, failed?}] (the tab's requests since fromT), sleep?(ms) }
    const CHANGE_KINDS = ['mutation', 'layout-shift', 'resize', 'animation'];
    function recentChange(fromT) {
      const s = state.sensors;
      if (!s) return false;
      for (let i = s.buffer.length - 1, n = 0; i >= 0 && n < 400; i--, n++) {
        const e = s.buffer[i];
        if (Number.isFinite(e.t) && e.t >= fromT && CHANGE_KINDS.includes(e.k)) return true;
      }
      return false;
    }
    async function trial(params, io) {
      params = params || {}; io = io || {};
      const pause = typeof io.sleep === 'function' ? io.sleep : sleep;
      if (!Array.isArray(params.steps) || !params.steps.length) throw typed('TRIAL_INVALID', 'frames.trial needs the action steps');
      if (typeof io.runSteps !== 'function') throw typed('TRIAL_INVALID', 'no do engine for the trial steps');
      const w = isObj(params.window) ? params.window : {};
      const win = {
        leadMs: clampNum(w.leadMs, [0, 2000], 150), beforeMs: clampNum(w.beforeMs, [0, 1000], 100), afterMs: clampNum(w.afterMs, [100, 5000], 1000),
        maxMs: clampNum(w.maxMs, [100, 8000], 3000), extendStepMs: clampNum(w.extendStepMs, [50, 1000], 250), quietMs: clampNum(w.quietMs, [0, 1000], 150),
      };
      if (win.maxMs < win.afterMs) win.maxMs = win.afterMs;
      const extendWhile = Array.isArray(params.extendWhile) ? params.extendWhile.filter((x) => ['network', 'dom', 'sample'].includes(x)) : ['network', 'dom', 'sample'];
      const sample = isObj(params.sample) && typeof params.sample.expr === 'string' ? params.sample : null;
      const offsets = sample && Array.isArray(sample.at) ? sample.at.map(Number).filter((n) => Number.isFinite(n) && n > 0 && n <= win.afterMs).sort((a, b) => a - b) : [];
      const maxEvents = clampNum(params.maxEvents, [1, LIMITS.sensorReadMax], 200);
      if (state.frames) throw typed('FRAMES_BUSY', 'a frame window is already open on this tab: frames.stop it first');
      const busy = deps.busy && deps.busy();
      if (busy) throw typed('FRAMES_BUSY', busy);
      const t0 = now(), timing = {};
      let setup = null;
      if (Array.isArray(params.setup) && params.setup.length) {
        setup = await io.runSteps(params.setup);
        timing.setupMs = now() - t0;
        if (!setup || setup.ok === false || setup.completed === false) return { ok: false, code: 'TRIAL_SETUP_FAILED', error: 'the setup steps did not complete; the window was not opened', setup, timing, conditions: record() };
      }
      const startedHere = !(state.sensors && state.sensors.running);
      const seq0 = state.sensorSeq;
      let started = null;
      try {
        const s0 = now();
        started = startedHere ? await sensorsStart(isObj(params.sensors) ? params.sensors : {})
          : { startedAt: state.sensors.startedAt, worldName: state.sensors.cfg.worldName, kinds: state.sensors.cfg.kinds, streams: null, clock: state.sensors.clock };
        timing.sensorsStartMs = now() - s0;
        await pause(win.leadMs);
        const f0 = now();
        await framesStart({ ...(isObj(params.frames) ? params.frames : {}), maxMs: Math.min(LIMITS.framesMaxMs[1], win.beforeMs + win.maxMs + 3000) });
        timing.framesStartMs = now() - f0;
        const samples = [];
        const take = async (at) => {
          if (!sample) return;
          let value;
          try { value = await io.sample(sample.expr); } catch (error) { value = { __read_error: String((error && error.message) || error).slice(0, 160) }; }
          samples.push({ at, t: now(), value });
        };
        await take('pre');
        await pause(win.beforeMs);
        const actedAt = now();
        const done = await io.runSteps(params.steps);
        timing.actionMs = now() - actedAt;
        const marks = state.frames ? state.frames.marks.slice() : [];
        const mark = marks.find((m) => m.t >= actedAt - 5) || null;
        const receiptTs = (Array.isArray(done && done.results) ? done.results : []).map((r) => r && r.receipt && r.receipt.ts).find(Number.isFinite);
        const markT = mark ? mark.t : (Number.isFinite(receiptTs) ? receiptTs : actedAt);
        const until = async (t) => { const d = t - now(); if (d > 0) await pause(d); };
        for (const d of offsets) { await until(markT + d); await take(d); }
        await until(markT + win.afterMs);
        const reasons = [];
        while (now() - markT < win.maxMs) {
          const why = [];
          if (extendWhile.includes('network') && typeof io.networkBusy === 'function' && io.networkBusy(markT - win.beforeMs)) why.push('network');
          if (extendWhile.includes('dom') && recentChange(now() - win.quietMs)) why.push('dom');
          const last = samples[samples.length - 1];
          if (extendWhile.includes('sample') && last && isObj(last.value) && last.value.hold === true) why.push('sample');
          if (!why.length) break;
          for (const r of why) if (!reasons.includes(r)) reasons.push(r);
          await pause(Math.min(win.extendStepMs, Math.max(1, markT + win.maxMs - now())));
          await take('x');
        }
        const closedAt = now();
        const k0 = now();
        const stop = await framesStop({ keep: params.keep === undefined ? 'all' : params.keep, edges: params.edges !== false, maxKeep: params.maxKeep });
        timing.framesStopMs = now() - k0;
        const read = sensorsRead({ since: seq0, max: maxEvents });
        // The tab's requests seen from the start of the window (what the rules weigh as the action's writes).
        let network = null;
        if (typeof io.network === 'function') { try { network = io.network(markT - win.beforeMs); } catch (_) { network = null; } }
        let stopped = null;
        if (startedHere) stopped = await sensorsStop();
        timing.windowMs = closedAt - markT;
        timing.totalMs = now() - t0;
        // Fix round 2 (E8): a host that saves a long answer to a file shows only its start, so whether the events are
        // whole (more, cursor) and the counts lead; the long parts (the events, the frame index) come last.
        const events = read.events || [];
        return {
          ok: stop.ok !== false, more: read.more === true, cursor: read.cursor,
          counts: { events: events.length, eventsTotal: Math.max(0, Number(read.latest) - seq0) || events.length, framesKept: Array.isArray(stop.frames) ? stop.frames.length : 0,
            frames: stop.counts && Number.isFinite(stop.counts.received) ? stop.counts.received : null, requests: Array.isArray(network) ? network.length : 0, samples: samples.length },
          ...(stop.ok === false ? { code: stop.code, error: stop.error } : {}),
          markT, actedAt, mark,
          window: { from: markT - win.beforeMs, to: closedAt, ...win, extendWhile, extended: reasons.length > 0, reasons },
          do: done, ...(setup ? { setup } : {}), timing,
          after: { atDefault: !active(), sensors: state.sensors && state.sensors.running ? 'running' : 'stopped', frames: state.frames ? 'open' : 'closed' },
          conditions: record(),
          sample: sample ? { helper: sample.helper || null, at: offsets } : null, samples, ...(Array.isArray(network) ? { network } : {}),
          sensors: { more: read.more === true, cursor: read.cursor, latest: read.latest, total: read.total, gap: read.gap === true, overflow: read.overflow || 0,
            pageDropped: read.pageDropped || 0, startedAt: started.startedAt, startedHere, worldName: started.worldName, kinds: started.kinds, streams: started.streams, clock: started.clock,
            stopped: startedHere ? !!(stopped && stopped.ok) : false, events },
          frames: stop,
        };
      } catch (error) {
        try { if (state.frames) await framesAbort('trial'); } catch (_) {}
        try { if (startedHere && state.sensors && state.sensors.running) await sensorsStop(); } catch (_) {}
        throw error;
      }
    }

    // ── paint-ordered snapshot ─────────────────────────────────────────────
    async function paintSnapshot(params) {
      params = params || {};
      const selector = typeof params.selector === 'string' ? params.selector.trim() : '';
      if (!selector || selector.length > 1000) throw typed('ENV_INVALID', 'paintSnapshot needs a CSS selector of at most 1000 characters');
      const docNode = await send('DOM.getDocument', { depth: 0 });
      let nodeIds = [];
      try { nodeIds = (await send('DOM.querySelectorAll', { nodeId: docNode.root.nodeId, selector })).nodeIds || []; }
      catch (error) { throw typed('ENV_INVALID', 'selector did not parse: ' + String(error && error.message || error).slice(0, 120)); }
      if (!nodeIds.length) return { ok: false, code: 'PAINT_TARGET_NOT_FOUND', error: 'no element matches ' + selector.slice(0, 120), selector, count: 0 };
      const limit = params.all === true ? LIMITS.paintTargets : 1;
      const nth = Number.isInteger(params.nth) && params.nth >= 0 ? params.nth : 0;
      const chosen = params.all === true ? nodeIds.slice(0, limit) : nodeIds.slice(nth, nth + 1);
      if (!chosen.length) return { ok: false, code: 'PAINT_TARGET_NOT_FOUND', error: 'nth ' + nth + ' is past the ' + nodeIds.length + ' matches', selector, count: nodeIds.length };
      const targets = [];
      for (let i = 0; i < chosen.length; i++) {
        const described = await send('DOM.describeNode', { nodeId: chosen[i] });
        targets.push({ backendNodeId: described && described.node && described.node.backendNodeId, selector, index: params.all === true ? i : nth });
      }
      const metrics = await send('Page.getLayoutMetrics', {});
      const lv = (metrics && (metrics.cssLayoutViewport || metrics.layoutViewport)) || {};
      const [method, snapParams] = E.snapshotCommand();
      const snap = await send(method, snapParams);
      const analysis = E.analysePaintSnapshot(snap, targets, { vw: lv.clientWidth, vh: lv.clientHeight });
      return { ok: true, t: now(), selector, count: nodeIds.length, ...analysis, conditions: record() };
    }

    // ── lifecycle ──────────────────────────────────────────────────────────
    function onEvent(method, params) {
      if (method === 'Fetch.requestPaused') { if (state.conditions.requests.length) onRequestPaused(params || {}); else { try { Promise.resolve(send('Fetch.continueRequest', { requestId: params.requestId })).catch(() => {}); } catch (_) {} } return true; }
      if (method === 'Page.screencastFrame') { if (state.frames) { onScreencastFrame(params || {}); return true; } return false; }
      const s = state.sensors;
      if (method === 'Runtime.bindingCalled' && s && params && params.name === s.cfg.binding) {
        if (!s.running) return true;
        if (Number.isInteger(params.executionContextId)) s.contexts.add(params.executionContextId);
        const batch = E.parseSensorBatch(params.payload);
        s.pageDropped += batch.dropped;
        for (const ev of batch.events) {
          ev.src = 'page'; ev.doc = batch.doc;
          if (ev.k === 'hello' && batch.doc) s.docs[batch.doc] = { timeOrigin: ev.timeOrigin, url: ev.url, installed: ev.installed };
          ingest(ev);
        }
        return true;
      }
      if (method === 'Runtime.executionContextCreated' && s && params && params.context && params.context.name === s.cfg.worldName) { s.contexts.add(params.context.id); return true; }
      if (method === 'Runtime.executionContextDestroyed' && s && params) { s.contexts.delete(params.executionContextId); return false; }
      if (method === 'Runtime.executionContextsCleared') { state.readbackCtx = null; if (s) s.contexts.clear(); return false; }
      if (method === 'PerformanceTimeline.timelineEventAdded' && s && s.running && s.cfg.streamKinds.includes('layout-shift')) { const ev = E.layoutShiftEvent(params); if (ev) ingest(ev); return true; }
      if (/^Animation\.animation/.test(method) && s && s.running && s.cfg.streamKinds.includes('animation')) {
        const docs = Object.values(s.docs);
        const ev = E.animationEvent(method, params, now(), docs.length ? docs[docs.length - 1].timeOrigin : null);
        if (ev) ingest(ev);
        return true;
      }
      return false;
    }
    function onDetached() {
      state.readbackCtx = null;
      // Chrome dropped the session's overrides: until a reattach reads them back, they are unverified.
      if (!E.isDefault(state.conditions)) state.verified = false;
      if (state.held.size) { state.lostHeld += state.held.size; for (const h of state.held.values()) clearT(h.timer); state.held.clear(); }
      state.fetchOn = false;
      state.animationOn = false;
      const fw = state.frames;
      if (fw && fw.capturing) { fw.capturing = false; fw.endReason = 'detached'; fw.stoppedAt = now(); clearT(fw.timer); if (fw.wake) fw.wake(); }
      if (state.sensors) state.sensors.contexts.clear();
    }
    // After a fresh debugger session: Chrome dropped every override with the old one.
    async function reapply() {
      if (!active()) return { reapplied: false };
      // A fresh session may come without a detach event (resetDebugger, the self-heal reattach):
      // what the old one held (paused requests, contexts, the screencast) is gone either way.
      onDetached();
      const errors = [];
      for (const dim of E.DIMENSIONS) {
        const value = state.conditions[dim];
        if (dim === 'requests' ? !(value && value.length) : !value) continue;
        try { await applyDimension(dim, value); } catch (error) { errors.push(dim); }
      }
      const s = state.sensors;
      if (s && s.running) {
        try {
          if (s.cfg.pageKinds.length) {
            await send('Runtime.addBinding', { name: s.cfg.binding, executionContextName: s.cfg.worldName });
            const added = await send('Page.addScriptToEvaluateOnNewDocument', { source: E.sensorSource(s.cfg), worldName: s.cfg.worldName, runImmediately: true });
            s.identifier = added && added.identifier;
          }
          if (s.cfg.streamKinds.includes('layout-shift')) await send('PerformanceTimeline.enable', { eventTypes: ['layout-shift'] });
          if (s.cfg.streamKinds.includes('animation')) { await send('Animation.enable', {}); state.animationOn = true; }
        } catch (_) { errors.push('sensors'); }
      }
      state.reapplied++;
      let verified = false;
      if (!errors.length) {
        try { verified = verify(state.conditions, await readback(state.conditions, { animation: !!state.conditions.animation })).mismatches.filter((m) => m.dim !== 'cpu').length === 0; }
        catch (_) { verified = false; }
      }
      state.verified = verified;
      return { reapplied: true, errors, verified };
    }
    function probing() { return !!(state.sensors && state.sensors.running) || !!state.frames; }
    function active() { return !E.isDefault(state.conditions) || probing() || state.held.size > 0; }
    function record() {
      return E.conditionsRecord({ ...state, sensorsOn: !!(state.sensors && state.sensors.running), framesOn: !!(state.frames && state.frames.capturing) });
    }
    function expired(nowMs) { return active() && state.expiresAt != null && (nowMs == null ? now() : nowMs) > state.expiresAt; }

    return {
      apply, reset, release, get, sensorsStart, sensorsRead, sensorsStop, framesStart, framesMark, framesStop, framesAbort, paintSnapshot, trial,
      onEvent, onDetached, reapply, active, probing, record, expired,
      framesCapturing: () => !!(state.frames && state.frames.capturing),
      framesOpen: () => !!state.frames,
      maskOwned: () => !!(state.frames && state.frames.ownsMask),
      persistable: () => (active() ? { caseId: state.caseId, record: record(), setAt: state.setAt, expiresAt: state.expiresAt } : null),
      _state: state,
    };
  }

  const api = Object.freeze({ createEnvController, READBACK_WORLD, utf8Base64 });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonEnvController = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
