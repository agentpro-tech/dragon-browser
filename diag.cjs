(function installDragonDiag(root) {
  'use strict';

  const DEFAULT_BYTES = 64 * 1024;
  const MAX_BYTES = 256 * 1024;

  function entryCursor(entry, index) {
    if (entry && Number.isFinite(Number(entry.cursor))) return Number(entry.cursor);
    if (entry && Number.isFinite(Number(entry.t))) return Number(entry.t);
    return index + 1;
  }

  function sliceSince(entries, since) {
    const source = Array.isArray(entries) ? entries : [];
    const hasSince = since != null && Number.isFinite(Number(since));
    const cursor = source.length ? entryCursor(source[source.length - 1], source.length - 1) : (hasSince ? Number(since) : 0);
    return {
      entries: hasSince ? source.filter((entry, index) => entryCursor(entry, index) > Number(since)) : source.slice(),
      cursor,
    };
  }

  function jsonBytes(value) {
    const json = JSON.stringify(value);
    return typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(json).byteLength : unescape(encodeURIComponent(json)).length;
  }

  function applyByteBudget(entries, maxBytes) {
    const source = Array.isArray(entries) ? entries : [];
    const requested = maxBytes == null ? NaN : Number(maxBytes);
    const budget = Math.min(Number.isFinite(requested) && requested >= 0 ? requested : DEFAULT_BYTES, MAX_BYTES);
    const kept = source.slice();
    let omitted = 0;
    while (kept.length && jsonBytes(kept) > budget) { kept.shift(); omitted++; }
    return { entries: kept, truncated: omitted > 0, omitted };
  }

  const api = Object.freeze({ sliceSince, applyByteBudget });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonDiag = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
