'use strict';
// Dragon Browser 2.0 · event-watchers.cjs
// Reactive "Living" Event Engine (Push Triggers) with mandatory E6 safeguards:
//   - Deduplication cooldown (`cooldownMs`)
//   - Hard hourly circuit breaker (`maxTriggersPerHour` -> trips to `tripped` + digest log)
//   - Instant global KILL-switch enforcement (`v2-config.isKilled`)
//   - Supports `dom_change`, `network_match`, and `session_health` (proactive logout detection).

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function sha256Hex(s) {
  return crypto.createHash('sha256').update(String(s || '')).digest('hex');
}

function createEventWatchers({ storeDir, probePage, onTrigger, config, v2Dir, env = process.env, clock = () => Date.now() } = {}) {
  if (!storeDir) throw new Error('event-watchers requires storeDir');
  fs.mkdirSync(storeDir, { recursive: true, mode: 0o700 });

  const watchers = new Map();
  const timers = new Map();
  const digestLog = path.join(storeDir, 'watcher-digest.jsonl');

  function appendDigest(entry) {
    try {
      fs.appendFileSync(digestLog, JSON.stringify({ ts: new Date(clock()).toISOString(), ...entry }) + '\n', { mode: 0o600 });
    } catch {}
  }

  function persistAll() {
    const list = [...watchers.values()];
    const fp = path.join(storeDir, 'watchers.json');
    const tmp = fp + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({ version: 1, watchers: list }, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, fp);
  }

  function register(opts = {}) {
    if (!opts.url) return { ok: false, code: 'URL_REQUIRED', error: 'watcher url is required' };
    const id = opts.id || ('wt-' + crypto.randomBytes(6).toString('hex'));
    const rec = {
      id,
      workspace: opts.workspace || 'default',
      url: String(opts.url),
      kind: opts.kind || 'dom_change',
      selector: opts.selector || null,
      pattern: opts.pattern || null,
      loginPattern: opts.loginPattern || '/login|sign.?in|đăng nhập',
      intervalMs: Math.max(1000, Number(opts.intervalMs || 15000)),
      cooldownMs: Math.max(0, Number(opts.cooldownMs ?? 60000)),
      maxTriggersPerHour: Math.max(1, Number(opts.maxTriggersPerHour || 10)),
      action: opts.action || { type: 'native_task', goal: `Handle change on ${opts.url}` },
      status: 'active',
      lastHash: null,
      lastTriggeredAt: 0,
      triggerTimestamps: [],
      createdAt: new Date(clock()).toISOString(),
    };
    watchers.set(id, rec);
    persistAll();

    if (opts.autoStart === true) {
      const t = setInterval(() => { tickOnce(id).catch(() => {}); }, rec.intervalMs);
      if (t.unref) t.unref();
      timers.set(id, t);
    }
    return { ok: true, id, watcher: rec };
  }

  function list() {
    return [...watchers.values()].map((w) => ({
      id: w.id,
      workspace: w.workspace,
      url: w.url,
      kind: w.kind,
      status: w.status,
      triggersLastHour: w.triggerTimestamps.filter((ts) => clock() - ts < 3_600_000).length,
      maxTriggersPerHour: w.maxTriggersPerHour,
      lastTriggeredAt: w.lastTriggeredAt || null,
    }));
  }

  function pause(id) {
    const w = watchers.get(id);
    if (!w) return { ok: false, code: 'WATCHER_NOT_FOUND' };
    w.status = 'paused';
    if (timers.has(id)) { clearInterval(timers.get(id)); timers.delete(id); }
    persistAll();
    return { ok: true, id, status: w.status };
  }

  function resume(id) {
    const w = watchers.get(id);
    if (!w) return { ok: false, code: 'WATCHER_NOT_FOUND' };
    w.status = 'active';
    persistAll();
    return { ok: true, id, status: w.status };
  }

  function remove(id) {
    if (timers.has(id)) { clearInterval(timers.get(id)); timers.delete(id); }
    const existed = watchers.delete(id);
    persistAll();
    return { ok: existed, id };
  }

  async function tickOnce(id) {
    const w = watchers.get(id);
    if (!w) return { ok: false, triggered: false, reason: 'WATCHER_NOT_FOUND' };

    // Global kill-switch guard (E6)
    if (config && typeof config.isKilled === 'function') {
      const k = config.isKilled({ dir: v2Dir, env });
      if (k.killed) {
        w.status = 'killed';
        appendDigest({ id, event: 'killed', reason: k.reason });
        persistAll();
        return { ok: false, triggered: false, reason: 'V2_KILLED' };
      }
    }

    if (w.status !== 'active') {
      return { ok: true, triggered: false, reason: 'NOT_ACTIVE_' + w.status.toUpperCase() };
    }

    const now = clock();
    // Prune hourly window and enforce circuit breaker BEFORE probing/firing!
    w.triggerTimestamps = w.triggerTimestamps.filter((ts) => now - ts < 3_600_000);
    if (w.triggerTimestamps.length >= w.maxTriggersPerHour) {
      w.status = 'tripped';
      appendDigest({ id, event: 'circuit_breaker_tripped', triggersLastHour: w.triggerTimestamps.length, maxTriggersPerHour: w.maxTriggersPerHour });
      persistAll();
      return { ok: true, triggered: false, reason: 'CIRCUIT_BREAKER_TRIPPED' };
    }

    const probed = await probePage(w);
    if (!probed || probed.ok === false) {
      return { ok: false, triggered: false, reason: 'PROBE_FAILED' };
    }

    let event = null;
    if (w.kind === 'dom_change') {
      const sample = String(probed.text || '');
      const hash = sha256Hex(sample);
      if (w.lastHash === null) {
        w.lastHash = hash;
        persistAll();
        return { ok: true, triggered: false, reason: 'BASELINE_RECORDED' };
      }
      if (hash !== w.lastHash) {
        event = { kind: 'dom_change', prevHash: w.lastHash, nextHash: hash, url: probed.url || w.url };
        w.lastHash = hash;
      }
    } else if (w.kind === 'session_health') {
      const re = new RegExp(w.loginPattern, 'i');
      if (re.test(String(probed.url || '')) || re.test(String(probed.text || ''))) {
        event = { kind: 'session_expired', url: probed.url || w.url };
      }
    } else if (w.kind === 'network_match') {
      const re = w.pattern ? new RegExp(w.pattern, 'i') : null;
      const sample = JSON.stringify(probed.network || probed.text || '');
      if (re && re.test(sample)) {
        event = { kind: 'network_match', pattern: w.pattern, url: probed.url || w.url };
      }
    }

    if (!event) {
      return { ok: true, triggered: false, reason: 'NO_CHANGE' };
    }

    if (w.lastTriggeredAt && (now - w.lastTriggeredAt) < w.cooldownMs) {
      persistAll();
      return { ok: true, triggered: false, reason: 'COOLDOWN' };
    }

    w.lastTriggeredAt = now;
    w.triggerTimestamps.push(now);
    appendDigest({ id, event: 'triggered', kind: event.kind, url: event.url });
    persistAll();

    let actionResult = null;
    if (typeof onTrigger === 'function') {
      actionResult = await onTrigger(w, event);
    }
    return { ok: true, triggered: true, event, actionResult };
  }

  function stopAll() {
    for (const t of timers.values()) clearInterval(t);
    timers.clear();
  }

  return {
    register,
    list,
    pause,
    resume,
    remove,
    tickOnce,
    stopAll,
  };
}

module.exports = { createEventWatchers };
