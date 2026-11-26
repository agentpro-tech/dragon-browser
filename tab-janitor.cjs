'use strict';
/*
 * Dragon Browser 1.12 · Lane A tab janitor — agents' tabs do not pile up in the person's Chrome.
 *
 * Only tabs that belong to a Dragon session are ever closed: Chrome reports their `sessionId` (they
 * live in the session's own background window and tab group). The person's own tabs have no
 * sessionId and are never touched. A session tab closes when nothing used it for `idleMs` (default
 * 30 minutes: the last Dragon call naming it, Chrome's own lastAccessed, or first sight, whichever
 * is latest), and a session keeps at most `perSession` tabs (default 6): beyond that the least
 * recently used ones go, if idle for 2 minutes. Never closed: the tab the person is looking at
 * (active in a focused window), a tab of a protected session (a phone/emulator session), a tab
 * that is being recorded, a tab used in the last 2 minutes.
 *
 * Bridge-side (no extension change): it reads listTabs and closes with closeTab. Off with
 * DRAGON_TAB_JANITOR=0. Every close is logged with its reason.
 */

const IDLE_MS = Number(process.env.DRAGON_AGENT_TAB_IDLE_MS) || 30 * 60 * 1000;
const PER_SESSION = Number(process.env.DRAGON_AGENT_TABS_PER_SESSION) || 6;
const INTERVAL_MS = Number(process.env.DRAGON_TAB_JANITOR_MS) || 2 * 60 * 1000;
const RECENT_MS = 2 * 60 * 1000;

function createTabJanitor(options) {
  const o = options || {};
  const call = o.call;
  const now = o.now || (() => Date.now());
  const log = o.log || (() => {});
  const idleMs = o.idleMs || IDLE_MS;
  const perSession = o.perSession || PER_SESSION;
  const isProtectedSession = o.isProtectedSession || (() => false);
  const isProtectedTab = o.isProtectedTab || (() => false);
  const touched = new Map();   // tabId -> last Dragon call naming it
  const firstSeen = new Map(); // tabId -> first sweep that saw it
  let running = false;
  let timer = null;

  function touch(tabId) {
    if (!Number.isInteger(tabId) || tabId <= 0) return;
    touched.delete(tabId); touched.set(tabId, now());
    while (touched.size > 5000) touched.delete(touched.keys().next().value);
  }

  function lastUse(t) {
    const a = Number(t.lastAccessed) || 0;
    return Math.max(touched.get(t.tabId) || 0, firstSeen.get(t.tabId) || 0, Math.floor(a));
  }

  // The decision, pure: which session tabs to close, and why.
  function plan(list) {
    const t0 = now();
    const out = [];
    const keep = new Map(); // sessionId -> tabs still open
    const seen = new Set();
    for (const t of Array.isArray(list) ? list : []) {
      if (!t || !Number.isInteger(t.tabId)) continue;
      seen.add(t.tabId);
      if (!firstSeen.has(t.tabId)) firstSeen.set(t.tabId, t0);
      const sid = typeof t.sessionId === 'string' && t.sessionId ? t.sessionId : null;
      if (!sid) continue;                                  // the person's own tab
      if (isProtectedSession(sid) || isProtectedTab(t.tabId)) continue;
      if (t.active && t.windowFocused) continue;           // the person is looking at it
      const idle = t0 - lastUse(t);
      if (idle < RECENT_MS) { (keep.get(sid) || keep.set(sid, []).get(sid)).push(t); continue; }
      if (idle > idleMs) { out.push({ tabId: t.tabId, sessionId: sid, reason: 'idle', idleMs: idle }); continue; }
      (keep.get(sid) || keep.set(sid, []).get(sid)).push(t);
    }
    for (const [sid, list2] of keep) {
      if (list2.length <= perSession) continue;
      const byOld = list2.slice().sort((a, b) => lastUse(a) - lastUse(b));
      let extra = list2.length - perSession;
      for (const t of byOld) {
        if (extra <= 0) break;
        if (t0 - lastUse(t) < RECENT_MS) continue;
        out.push({ tabId: t.tabId, sessionId: sid, reason: 'session-cap', idleMs: t0 - lastUse(t) }); extra -= 1;
      }
    }
    for (const id of [...firstSeen.keys()]) if (!seen.has(id)) { firstSeen.delete(id); touched.delete(id); }
    return out;
  }

  async function sweep() {
    if (running || typeof call !== 'function') return [];
    running = true;
    try {
      let list = [];
      try { list = await call('listTabs', {}, 5000); } catch { return []; }
      const closes = plan(list);
      const done = [];
      for (const c of closes) {
        try {
          const r = await call('closeTab', { tabId: c.tabId, sessionId: c.sessionId, janitor: true }, 5000);
          const ok = !(r && r.ok === false);
          log((ok ? 'closed' : 'refused') + ' tab=' + c.tabId + ' session=' + c.sessionId + ' reason=' + c.reason + ' idleMin=' + Math.round(c.idleMs / 60000) + (ok ? '' : ' code=' + (r && r.code)));
          if (ok) { done.push(c); touched.delete(c.tabId); firstSeen.delete(c.tabId); }
        } catch (e) { log('error tab=' + c.tabId + ' ' + String(e && e.message || e)); }
      }
      return done;
    } finally { running = false; }
  }

  function start() {
    if (String(process.env.DRAGON_TAB_JANITOR || '1') === '0' || timer) return false;
    timer = setInterval(() => { sweep().catch(() => {}); }, o.intervalMs || INTERVAL_MS);
    if (timer.unref) timer.unref();
    return true;
  }
  function stop() { if (timer) { clearInterval(timer); timer = null; } }

  return { touch, plan, sweep, start, stop, _touched: touched };
}

module.exports = { createTabJanitor, IDLE_MS, PER_SESSION };
