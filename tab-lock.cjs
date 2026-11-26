'use strict';
// 1.9.1 — one action at a time per tab (consult 19/11: Phase A planned a per-tab lock, the code had
// none, so two agents on one tab interleaved their clicks and keys). Calls that drive or change a
// tab queue behind each other; reads do not wait. In memory, per bridge process.

const EXCLUSIVE = new Set([
  'do', 'qaDo', 'navigate', 'goBack', 'goForward', 'reloadTab', 'executeJs',
  'trustedClick', 'trustedType', 'trustedScroll', 'scroll', 'hover', 'pressKey', 'keyChord',
  'contextClick', 'contextMenuSelect', 'drag', 'dragDrop', 'clickSelector', 'clickXY', 'fill',
  'uploadFile', 'pasteClipboard', 'setViewport', 'emulateViewport', 'rotate',
]);

class TabLock {
  constructor() { this.tails = new Map(); this.waiting = new Map(); }
  // fn runs after every earlier exclusive call on the same tab has settled (resolved or not).
  run(tabId, fn) {
    const key = String(tabId);
    const prev = this.tails.get(key) || Promise.resolve();
    this.waiting.set(key, (this.waiting.get(key) || 0) + 1);
    const run = prev.then(() => { this.waiting.set(key, this.waiting.get(key) - 1); return fn(); });
    const tail = run.then(() => {}, () => {});
    this.tails.set(key, tail);
    tail.then(() => { if (this.tails.get(key) === tail) { this.tails.delete(key); this.waiting.delete(key); } });
    return run;
  }
  queued(tabId) { return this.waiting.get(String(tabId)) || 0; }
}

function isExclusive(method, params) {
  return EXCLUSIVE.has(method) && params != null && params.tabId != null;
}

module.exports = { TabLock, isExclusive, EXCLUSIVE };
