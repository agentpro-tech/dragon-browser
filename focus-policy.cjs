'use strict';
// 1.9.1 — the user's mouse, keyboard and front window are not the agent's (consult 19/11).
//
// Phase A (07/2026) gave every session its own background window, yet agents still took the
// screen: RPCs that raise a window or switch the user's tab went through unchecked (showTab
// focuses by default, setActiveTab, positionWindow {focused}, setFocusMode {steal:true} flips
// it for every agent), and the extension raised the user's window when input timed out.
//
// The policy is the operator's, read once at bridge start (DRAGON_FOCUS_POLICY), like the C3
// destructive policy: no RPC can change it.
//   never (default) — nothing Dragon does may bring a window to the front or change the tab the
//                     user is looking at. A tab inside a Dragon session window may still be made
//                     active there (the user is not looking at that window).
//   allow           — 1.9.0 behaviour.

const POLICY = (() => {
  const v = String(process.env.DRAGON_FOCUS_POLICY || 'never').toLowerCase();
  return v === 'allow' ? 'allow' : 'never';
})();

const HINT_SESSION = 'open the page in your own session (dragon_rpc openTab — MCP gives each agent one) and work there; ' +
  'the user\'s windows and front app are off limits while DRAGON_FOCUS_POLICY=never (operator setting).';

function deny(method, why) {
  return { ok: false, code: 'FOCUS_POLICY_NEVER', method, error: why, focusPolicy: 'never', suggestedAction: HINT_SESSION, retryable: false };
}

// What a method needs to know about the tab before it can be judged.
function needsTabLookup(method, p) {
  if (POLICY !== 'never') return false;
  return (method === 'showTab' || method === 'setActiveTab') && p && p.tabId != null;
}

// → null to let the call through, or the refusal to return. ctx.tabInSession: the tab lives in a
// Dragon session window (only asked for by needsTabLookup).
function check(method, p, ctx = {}) {
  if (POLICY !== 'never') return null;
  p = p || {};
  switch (method) {
    case 'setFocusMode':
      if (p.steal === true) return deny(method, 'setFocusMode {steal:true} would raise windows for every agent');
      return null;
    case 'positionWindow':
      if (p.focused === true) return deny(method, 'positionWindow {focused:true} brings a window to the front');
      return null;
    case 'showTab':
      if (p.focus !== false) return deny(method, 'showTab focuses its window by default; pass focus:false (and only for a tab in your session window)');
      if (p.tabId == null) return deny(method, 'showTab without a tabId acts on the user\'s tab');
      if (!ctx.tabInSession) return deny(method, 'showTab would switch the tab the user is looking at');
      return null;
    case 'setActiveTab':
      if (!ctx.tabInSession) return deny(method, 'setActiveTab would switch the tab the user is looking at');
      return null;
    default:
      return null;
  }
}

module.exports = { POLICY, check, needsTabLookup, HINT_SESSION };
