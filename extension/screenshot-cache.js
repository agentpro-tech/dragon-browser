// B2 screenshot bytes cache — pure, dependency-free, dual-export (SW importScripts
// + node require). B0 evidence refs are content addresses that do not retain bytes;
// visualDiff needs the actual screenshot, so screenshots captured by THIS runtime
// are cached under their exact B0 ref for the current bridge/extension lifetime.
// Bound: 16 images OR 64 MiB, LRU eviction. An unknown, evicted, or oversized ref
// resolves to a typed EVIDENCE_REF_NOT_FOUND — never a silently captured substitute.
// Extracted verbatim from background.js so the exact bounds are unit-testable in node
// while the service worker uses the same one implementation via importScripts.
(function (root) {
  'use strict';
  const DEFAULT_MAX_ENTRIES = 16;
  const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;

  // Factory: the SW injects DragonContentHash.contentHash (so a cached ref is
  // byte-identical to the B0 evidence ref); unit tests inject the same hash.
  function createShotCache(opts) {
    opts = opts || {};
    const contentHash = opts.contentHash;
    const maxEntries = opts.maxEntries || DEFAULT_MAX_ENTRIES;
    const maxBytes = opts.maxBytes || DEFAULT_MAX_BYTES;
    const cache = new Map(); // ref -> { dataUrl, bytes }
    let totalBytes = 0;

    function refFor(dataUrl) {
      return 'observation:' + contentHash(dataUrl).slice('sha256:'.length);
    }
    // Insert a screenshot dataUrl, LRU-evicting to stay within both bounds. Returns
    // the ref. A lone entry larger than the whole byte bound is never retained (it
    // could never be evicted otherwise) — its later ref lookup fails honestly.
    function put(dataUrl) {
      if (typeof dataUrl !== 'string' || dataUrl.slice(0, 5) !== 'data:') return null;
      const ref = refFor(dataUrl);
      if (cache.has(ref)) { const hit = cache.get(ref); cache.delete(ref); cache.set(ref, hit); return ref; }
      const bytes = dataUrl.length;
      if (bytes > maxBytes) return ref; // exceeds the whole bound alone — never retained
      cache.set(ref, { dataUrl, bytes });
      totalBytes += bytes;
      while (cache.size > 1 && (cache.size > maxEntries || totalBytes > maxBytes)) {
        const oldest = cache.keys().next().value;
        if (oldest === ref) break; // never evict the just-inserted entry
        const evicted = cache.get(oldest);
        cache.delete(oldest);
        totalBytes -= evicted ? evicted.bytes : 0;
      }
      return ref;
    }
    // Resolve a ref to its dataUrl (LRU-touch), or throw typed EVIDENCE_REF_NOT_FOUND.
    function resolve(ref) {
      const hit = cache.get(ref);
      if (!hit) { const e = new Error('screenshot ref not found or evicted: ' + ref); e.code = 'EVIDENCE_REF_NOT_FOUND'; throw e; }
      cache.delete(ref); cache.set(ref, hit); // LRU touch
      return hit.dataUrl;
    }
    return {
      put, resolve, refFor,
      has: (ref) => cache.has(ref),
      get size() { return cache.size; },
      get bytes() { return totalBytes; },
    };
  }

  const api = Object.freeze({ createShotCache, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_BYTES });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonShotCache = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
