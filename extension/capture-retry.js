// B2 core reliability fix — captureTab stale-detach retry policy. Pure, dependency-free,
// dual-export (SW importScripts + node require) so the retry decision is unit-testable in
// node while the service worker runs this exact one implementation.
//
// Chrome can invalidate a chrome.debugger session during rapid navigations BEFORE
// chrome.debugger.onDetach fires and updates the cached _dbg[tabId].attached flag —
// ensureDbg then trusts the stale cache and the raw Page.captureScreenshot sendCommand
// fails with one of these explicit errors: the two CDP ones, or chrome.debugger's own
// "Debugger is not attached to the tab with id: N." for a session that is gone (another
// path reset the debugger between ensureDbg and the command). Recognizing ONLY these lets
// captureTab self-heal (reset + retry once) without masking arbitrary capture failures
// (timeouts, empty data, unrelated CDP errors) as retriable.
(function (root) {
  'use strict';
  const STALE_DETACH_RE = /Not attached to an active page|No target with given id|Debugger is not attached to the tab/i;

  function isStaleDetachError(message) {
    return typeof message === 'string' && STALE_DETACH_RE.test(message);
  }

  const api = Object.freeze({ isStaleDetachError });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonCaptureRetry = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
