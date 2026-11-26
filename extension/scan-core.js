/*
 * Dragon Browser · B1b scan-core — dependency-free UMD.
 *
 * The MV3 service worker loads this with importScripts(); the Node acceptance
 * suite require()s the SAME file. Every export here is PURE: deterministic
 * selection/policy/checkpoint logic with no DOM, no network, no timers. All
 * DOM extraction, navigation, cancellation and RPC dispatch stay in
 * background.js — this module only decides what the observed data means.
 *
 * The frozen public surface (spec §5) is:
 *   DEFAULT_BUDGET, TERMINAL_REASONS, estimateTokens, revisionFor, selectChunks,
 *   parseRobots, robotsAllows, allowlistAllows, isSameOrigin, makeCheckpoint,
 *   validateCheckpoint, discloseFrames.
 */
(function installDragonScanCore(root) {
  'use strict';

  // Caller-owned defaults: 5000 ms / 512 KiB / 8000 estimated tokens (spec §2).
  const DEFAULT_BUDGET = Object.freeze({ timeMs: 5000, bytes: 524288, tokens: 8000 });

  // Canonical terminal vocabulary. taxonomy.cjs carries the byte-identical
  // bridge copy; static acceptance requires exact parity (spec §3).
  const TERMINAL_REASONS = Object.freeze([
    'complete', 'budget-time', 'budget-bytes', 'budget-tokens',
    'cap-pages', 'cap-depth', 'cancelled', 'error',
  ]);

  // ── base64 that works in the worker and in Node, without Buffer assumptions ──
  function b64encode(str) {
    if (typeof Buffer !== 'undefined' && Buffer.from) return Buffer.from(String(str), 'utf8').toString('base64');
    return btoa(unescape(encodeURIComponent(String(str))));
  }
  function b64decode(b) {
    if (typeof Buffer !== 'undefined' && Buffer.from) return Buffer.from(String(b), 'base64').toString('utf8');
    return decodeURIComponent(escape(atob(String(b))));
  }

  // UTF-8-clean-text character count divided by four, rounded up (spec §2). The
  // estimate is always named tokensEst wherever it surfaces.
  function estimateTokens(text) {
    const chars = Array.from(String(text == null ? '' : text)).length;
    return Math.ceil(chars / 4);
  }

  // revision is deterministic from the ordered unique {ref,contentHash} snapshot
  // and response-level only. It is opaque to the caller but decodable by us so a
  // later `since` can be diffed against the prior snapshot without re-reading.
  function revisionFor(snapshot) {
    const norm = (Array.isArray(snapshot) ? snapshot : [])
      .map((p) => [String(p && p.ref), String(p && p.contentHash)]);
    return 'rev1:' + b64encode(JSON.stringify(norm));
  }
  function parseRevision(rev) {
    if (typeof rev !== 'string' || rev.slice(0, 5) !== 'rev1:') return null;
    try {
      const arr = JSON.parse(b64decode(rev.slice(5)));
      const map = new Map();
      for (const pair of arr) map.set(String(pair[0]), String(pair[1]));
      return map;
    } catch (_) { return null; }
  }

  function encodeCursor(nextIndex) { return 'cur:' + Math.max(0, nextIndex | 0); }
  function decodeCursor(cursor) {
    if (typeof cursor !== 'string' || cursor.slice(0, 4) !== 'cur:') return 0;
    const n = Number(cursor.slice(4));
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  }

  // selectChunks — deduplicate by contentHash, apply an opaque revision delta,
  // then walk the three budget axes stopping only at a whole-chunk boundary and
  // reporting exactly which axis stopped it.
  function selectChunks(chunks, opts) {
    opts = opts || {};
    const budget = Object.assign({}, DEFAULT_BUDGET, opts.budget || {});
    const elapsedMs = Number(opts.elapsedMs) || 0;
    const source = Array.isArray(chunks) ? chunks : [];

    // 1. Hash dedupe (before delta/budget). Equal contentHash → first wins.
    const chunksScanned = source.length;
    const unique = [];
    const seenHash = new Set();
    for (const c of source) {
      const hash = String(c && c.contentHash);
      if (seenHash.has(hash)) continue;
      seenHash.add(hash);
      unique.push(c);
    }
    const chunksDeduped = chunksScanned - unique.length;
    const total = unique.length;

    // 2. Response revision from the ordered unique {ref,contentHash} snapshot.
    const revision = revisionFor(unique.map((c) => ({ ref: c.ref, contentHash: c.contentHash })));

    // 3. Delta vs a prior opaque revision: omit unchanged (same ref+hash),
    //    surface changed same-ref chunks as stale, keep genuinely new chunks.
    const prior = opts.since != null ? parseRevision(opts.since) : null;
    let candidates = [];
    for (const c of unique) {
      if (prior && prior.has(String(c.ref))) {
        if (prior.get(String(c.ref)) === String(c.contentHash)) continue; // unchanged → omit
        candidates.push({ chunk: c, stale: true }); // changed same-ref → stale
      } else {
        candidates.push({ chunk: c, stale: false });
      }
    }

    // 4. Optional cursor resume — start after a previously returned prefix.
    const startAt = decodeCursor(opts.cursor);
    if (startAt > 0) candidates = candidates.slice(startAt);

    // 5. Three-axis budget walk. Time is a whole-scan gate; bytes and tokens
    //    accumulate per whole chunk. Never split a chunk to fit.
    const out = [];
    let accBytes = 0, accTokens = 0;
    let terminalReason = 'complete';
    let truncated = false;
    let stoppedAtIndex = candidates.length;

    if (elapsedMs > budget.timeMs) {
      terminalReason = 'budget-time';
      truncated = true;
      stoppedAtIndex = 0;
    } else {
      for (let i = 0; i < candidates.length; i++) {
        const c = candidates[i].chunk;
        const cBytes = Number(c.bytes) || 0;
        const cTokens = Number(c.tokensEst) || 0;
        if (accBytes + cBytes > budget.bytes) { terminalReason = 'budget-bytes'; truncated = true; stoppedAtIndex = i; break; }
        if (accTokens + cTokens > budget.tokens) { terminalReason = 'budget-tokens'; truncated = true; stoppedAtIndex = i; break; }
        accBytes += cBytes; accTokens += cTokens;
        const projected = { i: startAt + out.length, role: c.role, heading: c.heading, text: c.text,
          ref: c.ref, rect: c.rect, bytes: cBytes, tokensEst: cTokens, contentHash: c.contentHash };
        if (candidates[i].stale) projected.stale = true;
        out.push(projected);
      }
    }

    const returned = out.length;
    const telemetry = { chunksScanned, chunksDeduped, bytesOut: accBytes, tokensEst: accTokens };
    const result = { chunks: out, total, returned, truncated, terminalReason, revision, telemetry };
    // Every truncated result carries a resumable cursor (spec §2); a cursor is
    // always a truthy opaque string, even when returned === 0.
    if (truncated) result.cursor = encodeCursor(startAt + stoppedAtIndex);
    return result;
  }

  // ── robots.txt (spec §2: default respect, most specific matching rule) ──────
  function robotsPathToRegExp(pattern) {
    const anchoredEnd = pattern.endsWith('$');
    const body = anchoredEnd ? pattern.slice(0, -1) : pattern;
    let rx = '';
    for (const ch of body) {
      if (ch === '*') rx += '.*';
      else rx += ch.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
    }
    return new RegExp('^' + rx + (anchoredEnd ? '$' : ''));
  }
  function parseRobots(text) {
    const rules = [];
    let applies = false;
    for (const rawLine of String(text || '').split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '').trim();
      if (!line) continue;
      const idx = line.indexOf(':');
      if (idx < 0) continue;
      const field = line.slice(0, idx).trim().toLowerCase();
      const value = line.slice(idx + 1).trim();
      if (field === 'user-agent') {
        applies = value === '*';
      } else if (applies && (field === 'allow' || field === 'disallow')) {
        rules.push({ type: field, path: value });
      }
    }
    return rules;
  }
  function robotsAllows(pathname, rules) {
    const target = String(pathname || '');
    let best = null; // { allow, len }
    for (const rule of Array.isArray(rules) ? rules : []) {
      if (rule.path === '') { // empty Disallow means allow-all; empty Allow is a no-op
        if (rule.type === 'disallow') continue;
        continue;
      }
      let matched;
      try { matched = robotsPathToRegExp(rule.path).test(target); } catch (_) { matched = false; }
      if (!matched) continue;
      const len = rule.path.length;
      if (!best || len > best.len || (len === best.len && rule.type === 'allow')) {
        best = { allow: rule.type === 'allow', len };
      }
    }
    return best ? best.allow : true;
  }

  // ── allowlist + origin — two independent hard fences (spec §2) ──────────────
  function pathAndQuery(url) {
    try { const u = new URL(url); return u.pathname + u.search; } catch (_) { return String(url || ''); }
  }
  function allowlistAllows(url, allowlist) {
    if (!Array.isArray(allowlist) || allowlist.length === 0) return true;
    const pq = pathAndQuery(url);
    return allowlist.some((rx) => { try { return new RegExp(rx).test(pq); } catch (_) { return false; } });
  }
  function isSameOrigin(a, b) {
    try { return new URL(a).origin === new URL(b).origin; } catch (_) { return false; }
  }

  // ── checkpoint — serializable, versioned, cycle-guard preserving (spec §2) ──
  function normFrontier(frontier) {
    return (Array.isArray(frontier) ? frontier : [])
      .map((f) => ({ url: String(f && f.url), depth: Number(f && f.depth) || 0 }));
  }
  function makeCheckpoint(state) {
    state = state || {};
    return {
      v: 1,
      origin: String(state.origin),
      startUrl: String(state.startUrl),
      frontier: normFrontier(state.frontier),
      visited: (Array.isArray(state.visited) ? state.visited : []).map(String),
      pagesDone: (Array.isArray(state.pagesDone) ? state.pagesDone : []).map(String),
    };
  }
  function validateCheckpoint(cp, expectedOrigin) {
    if (!cp || typeof cp !== 'object' || Array.isArray(cp)) throw new Error('checkpoint must be an object');
    if (cp.v !== 1) throw new Error('checkpoint version must be 1');
    if (String(cp.origin) !== String(expectedOrigin)) throw new Error('checkpoint origin mismatch: ' + cp.origin + ' !== ' + expectedOrigin);
    // Internal origin coherence — a checkpoint may not smuggle a foreign origin in any
    // of its URL fields. Every normalized startUrl, frontier, visited and pagesDone URL
    // must belong to the checkpoint origin; otherwise a resume would silently expand
    // authority to whatever origin the caller planted in the frontier.
    const origin = String(cp.origin);
    const coherent = (url) => isSameOrigin(String(url), origin);
    if (cp.startUrl != null && !coherent(cp.startUrl)) throw new Error('checkpoint startUrl origin mismatch: ' + cp.startUrl);
    for (const f of Array.isArray(cp.frontier) ? cp.frontier : []) {
      if (!coherent(f && f.url)) throw new Error('checkpoint frontier origin mismatch: ' + (f && f.url));
    }
    for (const u of Array.isArray(cp.visited) ? cp.visited : []) {
      if (!coherent(u)) throw new Error('checkpoint visited origin mismatch: ' + u);
    }
    for (const u of Array.isArray(cp.pagesDone) ? cp.pagesDone : []) {
      if (!coherent(u)) throw new Error('checkpoint pagesDone origin mismatch: ' + u);
    }
    return makeCheckpoint(cp);
  }

  // ── frame disclosure — cross-origin is a countable limit, never content ─────
  function discloseFrames(frames) {
    const chunks = [];
    let crossOriginFrames = 0;
    for (const f of Array.isArray(frames) ? frames : []) {
      if (f && f.originKind === 'cross') { crossOriginFrames++; continue; } // discard payload entirely
      if (f && Array.isArray(f.chunks)) for (const c of f.chunks) chunks.push(c);
    }
    return { chunks, crossOriginFrames };
  }

  const api = Object.freeze({
    DEFAULT_BUDGET, TERMINAL_REASONS,
    estimateTokens, revisionFor, selectChunks,
    parseRobots, robotsAllows, allowlistAllows, isSameOrigin,
    makeCheckpoint, validateCheckpoint, discloseFrames,
  });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonScanCore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
