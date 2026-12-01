// Dragon Browser — background service worker
// ─────────────────────────────────────────────────────────────────────────────
// Listens for tabs whose URL contains the Cabinet agent marker
// (`__cab_agent=1`) and groups them into a dedicated "🤖 Cabinet Agent" tab
// group per-window (red). This is Cabinet's answer to Claude-in-Chrome's real
// Chrome Tab Group pill (which the AppleScript-only v1.2 MCP cannot create).
//
// Protocol with cabinet-chrome-mcp.js:
//   - MCP navigates/creates tabs with URL ending `?__cab_agent=1`
//     (or `&__cab_agent=1` if URL already has query).
//   - This background sees the marker via onCreated/onUpdated and groups the tab.
//   - content.js strips the marker from the visible URL via history.replaceState
//     so the user sees clean URLs.

importScripts("redaction.js", "firewall.js");
importScripts("content-hash.js");
importScripts("visual-diff.js"); // B2 pure 8x8 perceptual comparator (DragonVisualDiff)
importScripts("screenshot-cache.js"); // B2 pure bounded screenshot LRU (DragonShotCache)
importScripts("scan-core.js"); // B1b pure selection/policy/checkpoint logic (DragonScanCore)
importScripts("capture-retry.js"); // B2 pure stale-detach retry policy (DragonCaptureRetry)
importScripts("fidelity-core.js"); // B3 opt-in trusted-input schedules (DragonFidelity)
importScripts("challenge-core.js"); // B3 observe-only challenge/checkpoint core (DragonChallenge)
importScripts("challenge-visibility.js"); // 1.8 A1: does a detected marker actually need a person (DragonChallengeVisibility)
importScripts("key-text.js"); // 1.8.1: which character a key types under which modifiers (DragonKeyText)
importScripts("env-core.js", "env-controller.js"); // R1a environment conditions, sensors, frame window (DragonEnv, DragonEnvController)
const checkFirewall = DragonFirewall.checkFirewall;
const CRITICAL_RPC_METHODS = DragonFirewall.CRITICAL_RPC_METHODS;
const DEFAULT_POLICY = DragonFirewall.DEFAULT_POLICY;
const resolvePolicy = DragonFirewall.resolvePolicy;
const classifyModality = DragonFirewall.classifyModality;
const classifyDialogRisk = DragonFirewall.classifyDialogRisk;
const policyRef = DragonFirewall.policyRef;
const policyAuditEvent = DragonFirewall.policyAuditEvent;
const contentHash = DragonContentHash.contentHash;
const REF_SENSITIVE_TEXT_SOURCE = DragonRedaction.REF_SENSITIVE_TEXT_SOURCE;
const MARKER = "__cab_agent=1";
const GROUP_TITLE = "Dragon Browser"; // 1.9.1: no emoji; the brand is the dragon logo, not a keyboard emoji
const GROUP_COLOR = "red"; // tabGroups.ColorEnum: red|orange|yellow|green|blue|pink|purple|cyan|grey

// SEC-B mirror of experience.cjs/W2. The extension is a separate MV3 runtime,
// so response surfaces must classify credential fields before crossing WS.
const SECRET_FIELD_SOURCE = DragonRedaction.SECRET_FIELD_SOURCE;
const SECRET_FIELD_RE = new RegExp(SECRET_FIELD_SOURCE, "i");
// C2: the same field policy also names PII controls. Injected page functions get
// the sources (they cannot see this scope) and rebuild privacyControlKind locally.
const PII_FIELD_SOURCE = DragonRedaction.PII_FIELD_SOURCE;
const PII_CONTROL_TYPES = DragonRedaction.PII_CONTROL_TYPES;
function isSecretField(meta, target) {
  return DragonRedaction.privacyControlKind(meta || {}) === "secret" || SECRET_FIELD_RE.test(String(target || ""));
}
function redactedValue(value) {
  return DragonRedaction.redactedValue(value);
}
function redactFieldResult(result, meta, target) {
  if (!isSecretField(meta, target)) return result;
  const safe = { ...result, redacted: true, fieldType: meta && meta.type || null };
  for (const key of ["value", "beforeValue", "afterClearValue", "finalValue", "requested"])
    if (Object.prototype.hasOwnProperty.call(safe, key)) safe[key] = redactedValue(safe[key]);
  return safe;
}
function redactCapturedUrl(raw, sensitive) {
  sensitive = sensitive || new RegExp(String.raw`password|passwd|passcode|pwd|(?:new|old|current|confirm|confirmation|repeat)[-_\s]*pass(?:word)?\b|\bpass(?!-(?:through|thru))\b|\bsecret\b|(?<![\w-])pin(?![\w-])|[-_\s]pin(?![\w-])|\bpin[-_]?(?:code|number|num)\b|otp|2fa|mfa|verification[-_\s]*code|api[-_\s]*(?:key|token)|authorization|bearer|cookie|session(?:[-_\s]*id)?|credit[-_\s]*card|card[-_\s]*number|cc[-_\s]*number|cvv|cvc|(?:access|refresh|id|auth|csrf|reset)[-_\s]*token\b|(?<!design[-_\s])(?<!css[-_\s])(?<!theme[-_\s])(?<!color[-_\s])(?<!spacing[-_\s])\btoken\b`, "i");
  let value = String(raw || "");
  const decode = (part) => { try { return decodeURIComponent(String(part).replace(/\+/g, " ")); } catch (_) { return String(part); } };
  const authority = value.match(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)([^/?#]*)([\s\S]*)$/);
  if (authority) {
    const at = authority[2].lastIndexOf("@");
    if (at >= 0) value = authority[1] + "[REDACTED]@" + authority[2].slice(at + 1) + authority[3];
  }
  const redactPairs = (part) => String(part).split("&").map((pair) => {
    const equals = pair.indexOf("=");
    if (equals < 0) return pair;
    const name = pair.slice(0, equals);
    return sensitive.test(decode(name)) ? name + "=[REDACTED]" : pair;
  }).join("&");
  const hashAt = value.indexOf("#");
  const beforeHash = hashAt < 0 ? value : value.slice(0, hashAt);
  const fragment = hashAt < 0 ? "" : value.slice(hashAt + 1);
  const queryAt = beforeHash.indexOf("?");
  const safeBase = queryAt < 0 ? beforeHash : beforeHash.slice(0, queryAt + 1) + redactPairs(beforeHash.slice(queryAt + 1));
  if (hashAt < 0) return safeBase;
  const fragmentQueryAt = fragment.indexOf("?");
  const safeFragment = fragmentQueryAt < 0
    ? redactPairs(fragment)
    : fragment.slice(0, fragmentQueryAt + 1) + redactPairs(fragment.slice(fragmentQueryAt + 1));
  return safeBase + "#" + safeFragment;
}

// In-memory cache: windowId -> groupId. Persisted also to chrome.storage.local
// so a service-worker restart doesn't lose the mapping.
let cabinetGroupByWindow = {};

// v1.3.1: tabIds that were born with the marker. Sticky — once we see a tab
// with the marker at creation, it stays in the Cabinet group for its lifetime
// even if the final URL no longer contains the marker (e.g. server-side 302
// redirect stripped the query param before content.js could run).
let agentTabIds = {}; // { [tabId]: true }
// v1.1.5 — most recent captureTab phase trace (for post-mortem via captureTrace RPC)
let lastCaptureTrace = null;

// ── Session model (multi-agent isolation + no-focus-steal) — CASE 2026-07-13 ──
// A "session" = one agent's isolation unit. Its tabs live in a DEDICATED Chrome
// window created focused:false (a background "Dragon window" that never steals the
// user's OS focus) and grouped into its own colored tab group. `sessionId` is
// OPTIONAL on every RPC; omitted → the shared "default" session. Because agent
// tabs live in their OWN window, activating a tab (which CDP trusted input needs)
// is invisible to the user — killing the root-cause focus-steal (the active-tab
// switch inside the user's window, background.js L532 pre-upgrade).
// 1.9.1: one colour per agent session so several agents can be told apart; titled "Dragon · <label>".
const SESSION_GROUP_COLORS = ["blue", "cyan", "purple", "green", "orange", "pink", "yellow", "red"];

// 1.11.3: groups made before 1.9.1 keep their "🐉 <label>" title (Chrome keeps a group's title across
// extension updates), so macOS draws the dragon emoji where the brand is now plain text. Retitle them once
// on load, startup and install: only titles that start with exactly the prefix the old code wrote.
const LEGACY_GROUP_PREFIX = "\u{1F409} ";
function legacyGroupTitle(title) {
  if (typeof title !== "string" || !title.startsWith(LEGACY_GROUP_PREFIX)) return null;
  const rest = title.slice(LEGACY_GROUP_PREFIX.length).trim();
  if (!rest || rest === "Dragon Browser") return GROUP_TITLE;
  return "Dragon \u00b7 " + rest;
}
async function retitleLegacyGroups() {
  let groups = [];
  try { groups = await chrome.tabGroups.query({}); } catch { return 0; }
  let n = 0;
  for (const g of groups) {
    const t = legacyGroupTitle(g && g.title);
    if (t) { try { await chrome.tabGroups.update(g.id, { title: t }); n += 1; } catch {} }
  }
  return n;
}
retitleLegacyGroups();
try { chrome.runtime.onStartup.addListener(() => { retitleLegacyGroups(); }); } catch {}
try { chrome.runtime.onInstalled.addListener(() => { retitleLegacyGroups(); }); } catch {}
let sessions = {};       // sessionId -> { windowId, groupId, color, label, createdAt }
let sessionOfTab = {};   // tabId -> sessionId (which session owns this tab)
let _sessionColorIx = 0;
const DEFAULT_SESSION = "default";
function persistSessions() { try { chrome.storage.local.set({ dragonSessions: sessions, dragonSessionOfTab: sessionOfTab }); } catch {} }

// Phase 0 trusted-control substrate. browserInstanceId is deliberately minted on
// every service-worker boot; persisted bindings therefore fail closed after a
// reconnect while nonce/circuit state survives MV3 worker eviction.
const browserInstanceId = "bi-" + (globalThis.crypto && crypto.randomUUID ? crypto.randomUUID().replace(/-/g, "") : Date.now().toString(36) + Math.random().toString(16).slice(2));
let p0Security = { bindings: {}, circuits: {} };
const p0SecurityReady = chrome.storage.session.get(["dragonP0Security"]).then((data) => {
  const saved = data && data.dragonP0Security;
  // 1.7.1: no circuit breaker. A circuit saved by an older version is dropped so the session works again.
  if (saved && typeof saved === "object") p0Security = { bindings: saved.bindings || {}, circuits: {} };
  ensureDefaultPolicyBinding();
  migrateDefaultBinding171();
}).catch(() => { ensureDefaultPolicyBinding(); });
function ensureDefaultPolicyBinding() {
  const existingDefault = p0Security.bindings[DEFAULT_SESSION];
  if (!existingDefault || !existingDefault.policy) {
    const now = Date.now();
    const policy = storedPolicy(undefined, undefined, now);
    p0Security.bindings[DEFAULT_SESSION] = {
      ...(existingDefault || {}),
      nonce: existingDefault && existingDefault.nonce || p0Nonce(),
      browserInstanceId: existingDefault && existingDefault.browserInstanceId || browserInstanceId,
      createdAt: existingDefault && existingDefault.createdAt || now,
      policy,
      forbidSyntheticDOM: policy.forbidSyntheticDOM,
    };
    persistP0Security();
  }
}
// 1.7.1: the default session no longer forbids page scripts or keeps a policy lock saved by 1.7.0.
function migrateDefaultBinding171() {
  const d = p0Security.bindings[DEFAULT_SESSION];
  if (!d || !d.policy || d.policy171) return;
  d.policy.forbidSyntheticDOM = false; d.forbidSyntheticDOM = false; d.policy.locked = false; d.policy171 = true;
  persistP0Security();
}
// Only a session that asked for strict rules (no page scripts, or one input kind) locks its policy after its
// first input, so an agent cannot loosen it mid-run. Ordinary sessions stay free to change theirs.
function strictPolicy(p) { return !!p && (p.forbidSyntheticDOM === true || (Array.isArray(p.allowedInput) && p.allowedInput.length < 2)); }
function persistP0Security() { try { chrome.storage.session.set({ dragonP0Security: p0Security }); } catch {} }
function p0Nonce() { return "n-" + Math.random().toString(16).slice(2, 10).padEnd(8, "0"); }
function bindingParams(params) {
  params = params || {};
  return params.session && typeof params.session === "object" ? params.session : params;
}
function criticalDoStep(step) {
  return !!step && classifyModality("do", step) !== null;
}
function syntheticRequested(params, step) {
  const value = step || params || {};
  return value.synthetic === true || value.setValue != null || value.dispatchEvent === true || value.scrollTop != null || value.syntheticDragEvent === true ||
    (value.click && typeof value.click === "object" && value.click.synthetic === true) || (value.drag && value.drag.synthetic === true);
}
function firewallCtx(method, params, step, lane) {
  const supplied = bindingParams(params);
  // SECURITY (P2 tab-ownership): a tab's policy is governed by the session that OWNS the tab, never by a
  // caller-declared sessionId — otherwise a fresh loose session could steer another session's still-open
  // (logged-in) tab. Owned tab -> the owner's policy; a tabId with no owner (e.g. orphaned by
  // session.close keepWindow) -> DEFAULT_SESSION (restrictive); only a tab-less call trusts supplied.sessionId.
  const _tabId = params && params.tabId;
  const _tabOwner = _tabId != null ? sessionOfTab[_tabId] : undefined;
  const sessionId = _tabOwner != null ? _tabOwner : (_tabId != null ? DEFAULT_SESSION : (supplied.sessionId || DEFAULT_SESSION));
  const live = p0Security.bindings[sessionId];
  const circuit = p0Security.circuits[sessionId];
  const resolved = resolvePolicy(live, Date.now());
  return { method, step: step || null, lane: lane || "A", session: { sessionId, nonce: supplied.nonce, browserInstanceId: supplied.browserInstanceId, tabId: params && params.tabId, liveNonce: live && live.nonce, liveBrowserInstanceId: browserInstanceId, bindingMatches: !!live, circuitOpen: !!(circuit && circuit.open), circuitActionId: circuit && circuit.actionId, forbidSyntheticDOM: live && live.forbidSyntheticDOM === true, policy: resolved.policy }, inputKind: classifyModality(method, step), policyExpired: resolved.expired, policySource: resolved.source, syntheticRequested: syntheticRequested(params, step), trusted: true };
}
function newActionId() { return "act-" + Date.now().toString(36) + "-" + Math.random().toString(16).slice(2, 14); }
function policyBinding(params) {
  const supplied = bindingParams(params);
  const _tabId = params && params.tabId;
  const _tabOwner = _tabId != null ? sessionOfTab[_tabId] : undefined;
  const sessionId = _tabOwner != null ? _tabOwner : (_tabId != null ? DEFAULT_SESSION : (supplied.sessionId || DEFAULT_SESSION));
  return { sessionId, binding: p0Security.bindings[sessionId] };
}
function policyEventsForAllowed(ctx, method, params, step, actionId) {
  const events = []; const { sessionId, binding } = policyBinding(params); const ts = Date.now();
  if (ctx.policyExpired && binding && !binding.policyExpiredAudited) {
    binding.policyExpiredAudited = true;
    events.push(policyAuditEvent({ kind: "expired", ts, sessionId, actionId, code: "POLICY_EXPIRED", method, inputKind: ctx.inputKind, policy: ctx.session.policy }));
  }
  if ((ctx.inputKind === "pointer" || ctx.inputKind === "key") && binding && binding.policy && binding.policy.locked !== true && strictPolicy(binding.policy)) {
    binding.policy.locked = true;
    events.push(policyAuditEvent({ kind: "lock", ts, sessionId, actionId, code: "POLICY_LOCKED", method, inputKind: ctx.inputKind, policy: ctx.session.policy }));
  }
  if (events.length) persistP0Security();
  return events;
}
function attachPolicyAudit(result, events) {
  if (!events || !events.length || !result || typeof result !== "object") return result;
  result.policyAudit = [...(Array.isArray(result.policyAudit) ? result.policyAudit : []), ...events];
  return result;
}
function storedPolicy(requested, legacyForbidSyntheticDOM, now) {
  let value = requested;
  if (value == null && typeof legacyForbidSyntheticDOM === "boolean") value = { ...DEFAULT_POLICY, forbidSyntheticDOM: legacyForbidSyntheticDOM };
  const effective = resolvePolicy(value == null ? {} : { policy: value }, now).policy;
  return { allowedInput: effective.allowedInput.slice(), requireTrusted: effective.requireTrusted, forbidSyntheticDOM: effective.forbidSyntheticDOM, expiry: effective.expiry, setAt: now, locked: false };
}
function redactedTarget(params, step, method) {
  const p = step || params || {};
  if (p.selector != null || p.clickSelector != null) return { kind: "selector", value: String(p.selector || p.clickSelector || "") };
  if (/type|fill|clear|paste/i.test(String(method || "")) || p.type != null || p.fill != null || p.clear != null) return { kind: "selector", value: "" };
  if (typeof p.click === "string" || p.text != null) return { kind: "text", value: String(p.click || p.text || "") };
  const xy = p.clickXY || (p.click && typeof p.click === "object" ? [p.click.x, p.click.y] : [p.x, p.y]);
  return { kind: "xy", value: xy[0] == null ? "" : String(xy[0]) + "," + String(xy[1]) };
}
function receiptStep(step) {
  if (step && typeof step === "object" && step.fidelity != null) {
    const safe = DragonRedaction.redactReceiptStep(step);
    safe.fidelity = DragonFidelity.normaliseFidelity(step.fidelity);
    return safe;
  }
  return DragonRedaction.redactReceiptStep(step);
}
const DRAGON_BUILD_GIT_SHA = null;
function receiptCorrelation(params) {
  return DragonRedaction.sanitiseCorrelation(params);
}
async function receiptProbe(label, promise, timeoutMs) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => {
    const error = new Error(label + " timed out " + timeoutMs + "ms");
    error.code = "RECEIPT_PROBE_TIMEOUT";
    reject(error);
  }, timeoutMs); })]); }
  finally { clearTimeout(timer); }
}
async function receiptEnv(tabId, method) {
  let viewport = null;
  if (typeof tabId === "number") {
    try {
      const measured = await receiptProbe("receipt viewport probe", chrome.scripting.executeScript({
        target: { tabId },
        func: () => ({ w: window.innerWidth, h: window.innerHeight, dpr: window.devicePixelRatio }),
      }), 1500);
      const value = measured && measured[0] && measured[0].result;
      if (value && [value.w, value.h, value.dpr].every((part) => typeof part === "number" && Number.isFinite(part) && part > 0)) {
        viewport = { w: value.w, h: value.h, dpr: value.dpr };
      }
    } catch {}
  }
  // R1a: the forced environment conditions of the tab ride on every receipt while they are active
  // (and on every env/sensors/frames receipt, so a restore is recorded too).
  const conditions = typeof _envReceiptConditions === "function" ? _envReceiptConditions(tabId, method) : null;
  return { viewport, build: { extVersion: chrome.runtime.getManifest().version, gitSha: DRAGON_BUILD_GIT_SHA }, ...(conditions ? { conditions } : {}) };
}
async function makeReceipt(method, params, step, startedAt, verdict, pass, actionId) {
  const supplied = bindingParams(params); const tabId = params && params.tabId;
  let windowId = null; try { if (typeof tabId === "number") windowId = (await receiptProbe("receipt tab probe", chrome.tabs.get(tabId), 1000)).windowId; } catch {}
  const target = redactedTarget(params, step, method); const value = step && (step.type != null ? step.type : step.fill && step.fill.value);
  const stepKeys = Object.keys(step || {}).join(" ");
  const modality = classifyModality(method, step);
  const inputKind = modality || (/^(env|sensors|frames)\./.test(String(method)) ? "env" : /upload|download/i.test(method + " " + stepKeys) ? "file" : "pointer");
  // R1a: a trusted input dispatched while a frame window is open marks the window at its start.
  if ((modality === "pointer" || modality === "key") && typeof _envAutoMark === "function") _envAutoMark(tabId, startedAt, method === "do" && step ? Object.keys(step)[0] : method);
  const postcondition = /contextClick|contextMenuSelect|dragDrop|trustedScroll|scroll|drag/i.test(method) || /contextClick|rightClick|contextSelect|scroll|drag/i.test(stepKeys) || (/hover/i.test(method + " " + stepKeys) && !!((step && step.expect) || (params && params.expect))) ? "dom-present" : "none";
  const dialog = typeof tabId === "number" && _dialogs[tabId] && _dialogs[tabId].t >= startedAt ? _dialogs[tabId] : null;
  const sessionId = supplied.sessionId || sessionOfTab[tabId] || DEFAULT_SESSION;
  const resolvedPolicy = resolvePolicy(p0Security.bindings[sessionId], Date.now()).policy;
  const correlation = receiptCorrelation(params);
  return { v: 1, actionId: actionId || newActionId(), ts: startedAt, durMs: Math.max(0, Date.now() - startedAt), lane: "A",
    session: { sessionId, nonce: supplied.nonce == null ? null : supplied.nonce, tabId: typeof tabId === "number" ? tabId : 0, windowId: typeof windowId === "number" ? windowId : 0, browserInstanceId },
    action: { method, step: receiptStep(step) }, target: { requested: target, resolved: { chain: "", x: 0, y: 0, w: 0, h: 0 } },
    input: { kind: inputKind, trusted: true, valueSnapshot: redactedValue(value == null ? params && params.text : value) }, postcondition: { checked: postcondition, pass: pass !== false, ...(dialog ? { dialogRisk: dialog.risk } : {}) }, policyRef: policyRef(resolvedPolicy),
    firewall: { hook: "pre-dispatch", verdict: verdict === "deny" ? "deny" : "allow" }, evidenceRef: null,
    ...(correlation ? { correlation } : {}), env: await receiptEnv(tabId, method) };
}
function setDispatchedClickPoint(receipt, result) {
  if (!receipt || result?.clickDispatched !== true || !Number.isFinite(result.x) || !Number.isFinite(result.y)) return;
  const target = result.target || {};
  receipt.target.resolved = { chain: '', x: Math.round(result.x), y: Math.round(result.y),
    w: Number.isFinite(target.w) ? Math.round(target.w) : 0,
    h: Number.isFinite(target.h) ? Math.round(target.h) : 0 };
}
async function firewallDenied(verdict, method, params, step, startedAt) {
  const actionId = verdict.actionId || newActionId(); const sid = bindingParams(params).sessionId || sessionOfTab[params && params.tabId] || DEFAULT_SESSION;
  // 1.7.1: the violating action is refused and audited below; the session is not locked for what comes after.
  const ctx = firewallCtx(method, params, step, "A"); const events = [];
  const { binding } = policyBinding(params);
  if (ctx.policyExpired && binding && !binding.policyExpiredAudited) { binding.policyExpiredAudited = true; events.push(policyAuditEvent({ kind: "expired", ts: Date.now(), sessionId: sid, actionId, code: "POLICY_EXPIRED", method, inputKind: ctx.inputKind, policy: ctx.session.policy })); persistP0Security(); }
  events.push(policyAuditEvent({ kind: "deny", ts: Date.now(), sessionId: sid, actionId, code: verdict.code, method, inputKind: ctx.inputKind, policy: ctx.session.policy }));
  return { ok: false, code: verdict.code, error: verdict.reason, actionId, retryable: false, safeToRetry: false,
    suggestedAction: verdict.safeAlternative || (verdict.code === "CIRCUIT_OPEN" ? "acknowledge circuit" : verdict.code === "SESSION_MISMATCH" ? "use the nonce returned by session.create (session.list never returns nonces), or create a new sessionId" : "use a trusted input primitive"), evidenceRef: null,
    receipt: await makeReceipt(method, params, step, startedAt, "deny", false, actionId), policyAudit: events };
}
async function withReceipt(method, params, fn, step, actionId) {
  const startedAt = Date.now();
  try { const result = await fn(); const receipt = await makeReceipt(method, params, step, startedAt, "allow", !(result && result.ok === false), actionId); setDispatchedClickPoint(receipt, result); return { ...(result && typeof result === "object" ? result : { value: result }), receipt }; }
  catch (error) { throw error; }
}

// ── B2 viewport override tracking (session-owned) ────────────────────────────
// One CDP engine backs emulateViewport, the legacy setViewport/clearViewport
// RPCs, and the do{viewport} step. Every applied override is remembered under its
// owning session so session.close can clear it before the session is deleted —
// even when the window survives (keepWindow:true). Clearing a closed/detached tab
// is a truthful no-op, never a security-binding change.
const _viewportOverrides = {}; // sessionId -> Set<tabId>
// 1.6.11: tabs whose mobile viewport (touch on) was set by the CURRENT debugger session. A detach
// drops every emulation override, so a stale entry (another _dbg object) means "not mobile".
const _mobileTouch = {}; // tabId -> the _dbg session object that applied mobile:true
// 1.9 M1: the full mobile profile last applied to a tab (device, identity, orientation, safe area),
// so rotate can re-apply it turned and results can say which device and engine produced them.
const _mobileProfile = {}; // tabId -> profile params
const _activeViewport = {}; // tabId -> { w, h, dpr, mobile, orientation } (desktop + mobile)
const _safeAreaApplied = {}; // tabId -> { mechanism: 'cdp'|'css-vars' } while a safe-area override is on
const _coarsePointerApplied = {}; // tabId -> true while coarse pointer/hover-none + touch-for-mouse emulation is on
function _viewportOwner(tabId, sessionId) { return sessionId || sessionOfTab[tabId] || DEFAULT_SESSION; }
function trackViewportOverride(sessionId, tabId) {
  if (tabId == null) return;
  (_viewportOverrides[sessionId] || (_viewportOverrides[sessionId] = new Set())).add(tabId);
}
function untrackViewportOverride(tabId) {
  if (tabId == null) return;
  for (const sid in _viewportOverrides) _viewportOverrides[sid].delete(tabId);
  delete _mobileTouch[tabId];
  delete _mobileProfile[tabId];
  delete _activeViewport[tabId];
}
function mobileChromeIdentity(opts) {
  opts = opts || {};
  const model = String(opts.model || "Pixel 9");
  const androidVersion = String(opts.androidVersion || "15");
  const desktopUa = String((globalThis.navigator && globalThis.navigator.userAgent) || "");
  const version = ((desktopUa.match(/(?:Chrome|Chromium)\/([0-9.]+)/) || [])[1]);
  if (!version) {
    const error = new Error("running Chrome version unavailable for mobile identity");
    error.code = "MOBILE_IDENTITY_UNAVAILABLE";
    throw error;
  }
  const major = version.split(".")[0];
  const brands = [
    { brand: "Chromium", version: major },
    { brand: "Google Chrome", version: major },
    { brand: "Not=A?Brand", version: "99" },
  ];
  const fullVersionList = brands.map((entry) => ({
    brand: entry.brand,
    version: entry.brand === "Not=A?Brand" ? "99.0.0.0" : version,
  }));
  return {
    userAgent: "Mozilla/5.0 (Linux; Android " + androidVersion + "; " + model + ") AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + version + " Mobile Safari/537.36",
    platform: "Android",
    userAgentMetadata: {
      brands,
      fullVersionList,
      platform: "Android",
      platformVersion: androidVersion + ".0.0",
      architecture: "arm",
      model,
      mobile: true,
      bitness: "64",
      wow64: false,
    },
  };
}
// 1.9 M1: a device profile names the identity it emulates. None, or chrome-android, keeps the
// 1.8.1 Android Chrome default; safari-ios sets Safari's user agent and platform and sends no
// UA-CH metadata, as Safari sends none. The engine stays Blink either way (fidelity says so).
function viewportIdentity(identity) {
  const kind = identity && identity.kind;
  if (!kind || kind === "chrome-android") return { kind: "chrome-android", override: mobileChromeIdentity(identity || {}) };
  if (kind === "safari-ios") {
    const ua = String(identity.userAgent || "");
    if (!/AppleWebKit/.test(ua)) throw Object.assign(new Error("a safari-ios identity needs its Safari userAgent"), { code: "VIEWPORT_IDENTITY_INVALID" });
    return { kind, override: { userAgent: ua, platform: String(identity.platform || "iPhone") } };
  }
  throw Object.assign(new Error("unknown identity kind: " + kind), { code: "VIEWPORT_IDENTITY_INVALID" });
}
function _screenOrientation(orientation) { return orientation === "landscape" ? { type: "landscapePrimary", angle: 90 } : { type: "portraitPrimary", angle: 0 }; }
// Safe-area insets need a CDP command newer Chromes have; where it is missing the result says
// "unsupported" and nothing is faked in the page (BA-1.9 FR-M1.5).
async function _applySafeArea(tabId, insets) {
  const v = (k) => Math.max(0, Math.round(Number(insets && insets[k]) || 0));
  const want = { top: v("top"), right: v("right"), bottom: v("bottom"), left: v("left") };
  try {
    await _cmd(tabId, "Emulation.setSafeAreaInsetsOverride", { insets: want });
    _safeAreaApplied[tabId] = { mechanism: "cdp" };
    return { applied: true, mechanism: "cdp", ...want };
  } catch (error) {
    // v2.2 fallback: inject CSS custom property envelope when CDP setSafeAreaInsetsOverride is unavailable,
    // reporting honestly that real env(safe-area-inset-*) was NOT applied (applied:false, fallback:'css-vars').
    try {
      if (typeof chrome !== "undefined" && chrome.scripting && typeof chrome.scripting.executeScript === "function") {
        await chrome.scripting.executeScript({
          target: { tabId },
          func: (w) => {
            const root = document.documentElement;
            if (!root) return;
            root.style.setProperty("--dragon-safe-area-top", w.top + "px");
            root.style.setProperty("--dragon-safe-area-right", w.right + "px");
            root.style.setProperty("--dragon-safe-area-bottom", w.bottom + "px");
            root.style.setProperty("--dragon-safe-area-left", w.left + "px");
            root.dataset.dragonSafeArea = "1";
          },
          args: [want],
        });
        _safeAreaApplied[tabId] = { mechanism: "css-vars" };
        return {
          applied: false,
          unsupported: true,
          fallback: "css-vars",
          reason: String((error && error.message) || error).slice(0, 200),
          ...want,
        };
      }
    } catch (_) {}
    return { applied: false, unsupported: true, reason: String((error && error.message) || error).slice(0, 200), ...want };
  }
}
async function _clearSafeArea(tabId) {
  if (!_safeAreaApplied[tabId]) return;
  const prev = _safeAreaApplied[tabId];
  delete _safeAreaApplied[tabId];
  if (prev && (prev.mechanism === "css-vars" || prev.mechanism === "css-vars-fallback")) {
    try {
      if (typeof chrome !== "undefined" && chrome.scripting && typeof chrome.scripting.executeScript === "function") {
        await chrome.scripting.executeScript({
          target: { tabId },
          func: () => {
            const root = document.documentElement;
            if (!root) return;
            root.style.removeProperty("--dragon-safe-area-top");
            root.style.removeProperty("--dragon-safe-area-right");
            root.style.removeProperty("--dragon-safe-area-bottom");
            root.style.removeProperty("--dragon-safe-area-left");
            delete root.dataset.dragonSafeArea;
          },
        });
      }
    } catch (_) {}
    return;
  }
  try { await _cmd(tabId, "Emulation.setSafeAreaInsetsOverride", { insets: {} }); } catch (_) {}
}
// v2.2 true mobile touch fidelity: pointer:coarse + hover:none media features + touch events for mouse.
// Merges with any active env.set media features so dark-mode / reduced-motion overrides are never clobbered.
function _activeEnvMediaForTab(tabId) {
  try {
    const ctl = typeof _envCtl === "object" && _envCtl ? _envCtl[tabId] : null;
    const state = ctl && typeof ctl.snapshot === "function" ? ctl.snapshot() : (ctl && ctl.state);
    const media = state && state.media;
    if (!media) return { media: "", features: [] };
    const features = [];
    const map = { colorScheme: "prefers-color-scheme", reducedMotion: "prefers-reduced-motion", contrast: "prefers-contrast", forcedColors: "forced-colors" };
    for (const [k, name] of Object.entries(map)) {
      if (media[k]) features.push({ name, value: media[k] });
    }
    return { media: media.type || "", features };
  } catch (_) {
    return { media: "", features: [] };
  }
}
async function _applyCoarsePointer(tabId) {
  const result = { applied: false, pointer: "coarse", hover: "none", touchEventsForMouse: false, verifiedMatchMedia: null };
  try {
    await _cmd(tabId, "Emulation.setEmitTouchEventsForMouse", { enabled: true, configuration: "mobile" });
    result.touchEventsForMouse = true;
  } catch (_) {}
  try {
    const base = _activeEnvMediaForTab(tabId);
    const mergedFeatures = [
      ...base.features.filter((f) => !["pointer", "hover", "any-pointer", "any-hover"].includes(f.name)),
      { name: "pointer", value: "coarse" },
      { name: "hover", value: "none" },
      { name: "any-pointer", value: "coarse" },
      { name: "any-hover", value: "none" },
    ];
    await _cmd(tabId, "Emulation.setEmulatedMedia", {
      ...(base.media ? { media: base.media } : {}),
      features: mergedFeatures,
    });
    result.applied = true;
    _coarsePointerApplied[tabId] = true;
    if (typeof chrome !== "undefined" && chrome.scripting && typeof chrome.scripting.executeScript === "function") {
      try {
        const chk = await chrome.scripting.executeScript({
          target: { tabId },
          func: () => ({ coarse: window.matchMedia("(pointer: coarse)").matches, hoverNone: window.matchMedia("(hover: none)").matches }),
        });
        const v = chk && chk[0] && chk[0].result;
        if (v && typeof v.coarse === "boolean") result.verifiedMatchMedia = v;
      } catch (_) {}
    }
  } catch (error) {
    result.reason = String((error && error.message) || error).slice(0, 200);
    if (result.touchEventsForMouse) _coarsePointerApplied[tabId] = true;
  }
  return result;
}
async function _clearCoarsePointer(tabId) {
  if (!_coarsePointerApplied[tabId]) return;
  delete _coarsePointerApplied[tabId];
  try { await _cmd(tabId, "Emulation.setEmitTouchEventsForMouse", { enabled: false }); } catch (_) {}
  const base = _activeEnvMediaForTab(tabId);
  try {
    await _cmd(tabId, "Emulation.setEmulatedMedia", {
      ...(base.media ? { media: base.media } : {}),
      features: base.features,
    });
  } catch (_) {}
}

async function resetViewportEmulation(tabId) {
  await _clearSafeArea(tabId);
  await _clearCoarsePointer(tabId);
  const failures = [];
  for (const [command, params] of [
    ["Emulation.setTouchEmulationEnabled", { enabled: false }],
    ["Emulation.setUserAgentOverride", { userAgent: "" }],
    ["Emulation.clearDeviceMetricsOverride", undefined],
  ]) {
    try { await _cmd(tabId, command, params); }
    catch (error) { failures.push(command + ": " + String((error && error.message) || error)); }
  }
  if (failures.length) {
    const error = new Error("viewport emulation reset failed: " + failures.join("; "));
    error.code = "VIEWPORT_RESET_FAILED";
    throw error;
  }
}
async function applyViewportOverride(tabId, params, opts) {
  opts = opts || {};
  // Normalize both param generations: B2 uses {w,h,dpr}; legacy setViewport /
  // do{viewport} use {width,height,deviceScaleFactor}. Positive finite only.
  const w = Math.round(Number(params.w != null ? params.w : params.width));
  const h = Math.round(Number(params.h != null ? params.h : params.height));
  if (!(Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0)) {
    return { ok: false, code: "BAD_REQUEST", error: "viewport requires positive finite width/height" };
  }
  const dpr = Number(params.dpr != null ? params.dpr : params.deviceScaleFactor) || 0;
  const mobile = !!params.mobile;
  // 1.9 M1: a phone reports the orientation its shape says (1.8.1 left the desktop's
  // landscape-primary on a portrait phone); a device profile can name it explicitly.
  const orientation = mobile ? (params.orientation === "portrait" || params.orientation === "landscape" ? params.orientation : (w > h ? "landscape" : "portrait")) : null;
  // The identity is built inside the try below: a profile that cannot produce one (no running
  // Chrome version, a safari-ios profile without its userAgent) rolls everything back (B2 contract).
  let identity = null;
  await ensureDbg(tabId);
  const hadActiveViewport = !!_activeViewport[tabId];
  try {
    await _clearSafeArea(tabId);
    // Reset any prior device metrics override before re-applying so Chromium does not
    // retain a stale DPR input-transform multiplier across recording navigations.
    if (hadActiveViewport) { try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch (_) {} }
    await _cmd(tabId, "Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: dpr, mobile, ...(mobile ? { screenOrientation: _screenOrientation(orientation) } : {}) });
    if (mobile) await _cmd(tabId, "Emulation.setPageScaleFactor", { pageScaleFactor: 1 });
    await _cmd(tabId, "Emulation.setTouchEmulationEnabled", mobile ? { enabled: true, maxTouchPoints: 5 } : { enabled: false });
    await _cmd(tabId, "Emulation.setUserAgentOverride", mobile ? (identity = viewportIdentity(params.identity)).override : { userAgent: "" });
  } catch (error) {
    let rollbackError = null;
    try { await resetViewportEmulation(tabId); }
    catch (caught) {
      rollbackError = caught;
      error.viewportRollbackError = String((caught && caught.message) || caught);
    }
    untrackViewportOverride(tabId);
    // A failed rollback may have left metrics, touch, or identity active. Keep
    // ownership so clearViewport/session.close can retry instead of orphaning it.
    if (rollbackError) trackViewportOverride(_viewportOwner(tabId, opts.sessionId), tabId);
    throw error;
  }
  trackViewportOverride(_viewportOwner(tabId, opts.sessionId), tabId);
  _activeViewport[tabId] = { w, h, dpr, mobile, orientation };
  if (mobile) _mobileTouch[tabId] = _dbg[tabId]; else delete _mobileTouch[tabId];
  const safeArea = mobile && params.safeArea && typeof params.safeArea === "object" ? await _applySafeArea(tabId, params.safeArea) : null;
  const wantCoarse = mobile && params.coarsePointer !== false && (params.coarsePointer === true || params.pointer === "coarse" || params.touchFidelity === "full" || Boolean(params.device) || Boolean(params.safeArea));
  const coarsePointer = wantCoarse ? await _applyCoarsePointer(tabId) : (await _clearCoarsePointer(tabId), null);
  const viewport = { w, h, width: w, height: h, dpr, deviceScaleFactor: dpr, mobile };
  if (!mobile) { delete _mobileProfile[tabId]; return { ok: true, viewport, applied: viewport }; }
  const profile = { w, h, dpr, orientation, identity: params.identity || null,
    safeAreaByOrientation: params.safeAreaByOrientation || null, safeArea: params.safeArea || null,
    coarsePointer: wantCoarse,
    device: params.device || null, frame: params.frame && typeof params.frame === "object" ? params.frame : null,
    lane: params.lane || "emu", engine: params.engine || "blink-emulated",
    fidelity: params.deviceFidelity || "emulated" };
  _mobileProfile[tabId] = profile;
  const applied = { ...viewport, orientation, identity: identity.kind, userAgent: identity.override.userAgent, safeArea,
    ...(coarsePointer ? { coarsePointer } : {}),
    device: profile.device, lane: profile.lane, engine: profile.engine, fidelity: profile.fidelity };
  return { ok: true, viewport, applied };
}
async function _reapplyActiveViewport(tabId, opts) {
  opts = opts || {};
  const rec = typeof _rec !== "undefined" ? _rec[tabId] : null;
  if (rec && rec.viewportSetByRec) {
    if (opts.clearFirst) { try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch (_) {} }
    await _cmd(tabId, "Emulation.setDeviceMetricsOverride", { width: rec.tw, height: rec.th, deviceScaleFactor: rec.dsf, mobile: rec.mobile });
    return true;
  }
  const v = _activeViewport[tabId];
  if (!v) return false;
  if (opts.clearFirst) { try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch (_) {} }
  await _cmd(tabId, "Emulation.setDeviceMetricsOverride", {
    width: v.w, height: v.h, deviceScaleFactor: v.dpr, mobile: v.mobile,
    ...(v.mobile && v.orientation ? { screenOrientation: _screenOrientation(v.orientation) } : {}),
  });
  if (v.mobile) { try { await _cmd(tabId, "Emulation.setPageScaleFactor", { pageScaleFactor: 1 }); } catch (_) {} }
  return true;
}
// 1.9 M1: turn the phone. Re-applies the tab's own mobile profile with width and height swapped,
// the orientation named, and the safe area of that orientation.
async function rotateViewport(tabId, to, opts) {
  const prof = _mobileProfile[tabId];
  if (!prof || !(_mobileTouch[tabId] && _mobileTouch[tabId] === _dbg[tabId])) return { ok: false, code: "ROTATE_NEEDS_MOBILE_VIEWPORT",
    hint: 'set {device:"iphone-16"} or {viewport:{w,h,mobile:true}} first' };
  const target = to == null || to === true || to === "toggle" ? (prof.orientation === "landscape" ? "portrait" : "landscape") : to;
  if (target !== "portrait" && target !== "landscape") return { ok: false, code: "ROTATE_INVALID", hint: 'rotate is "portrait", "landscape" or "toggle"' };
  const short = Math.min(prof.w, prof.h), long = Math.max(prof.w, prof.h);
  const [w, h] = target === "landscape" ? [long, short] : [short, long];
  const safeArea = prof.safeAreaByOrientation ? prof.safeAreaByOrientation[target] : (target === prof.orientation ? prof.safeArea : null);
  return applyViewportOverride(tabId, { w, h, dpr: prof.dpr, mobile: true, orientation: target, identity: prof.identity, safeArea,
    safeAreaByOrientation: prof.safeAreaByOrientation, coarsePointer: prof.coarsePointer, device: prof.device, frame: prof.frame, lane: prof.lane, engine: prof.engine, deviceFidelity: prof.fidelity }, opts);
}

async function clearViewportOverride(tabId) {
  await ensureDbg(tabId);
  await resetViewportEmulation(tabId);
  untrackViewportOverride(tabId);
  return { ok: true, cleared: true };
}
async function resetSessionViewports(sessionId) {
  const set = _viewportOverrides[sessionId];
  const tabIds = set ? [...set] : [];
  let cleared = 0;
  const failedTabIds = [];
  for (const tabId of tabIds) {
    try { await ensureDbg(tabId); await resetViewportEmulation(tabId); cleared++; }
    catch {
      // A vanished tab cannot retain emulation. A surviving tab with a reset
      // failure stays owned and blocks session.close so a later retry is possible.
      let stillExists = true;
      try { if (globalThis.chrome && chrome.tabs && chrome.tabs.get) await chrome.tabs.get(tabId); }
      catch { stillExists = false; }
      if (stillExists) failedTabIds.push(tabId);
      else cleared++;
    }
  }
  if (failedTabIds.length) {
    _viewportOverrides[sessionId] = new Set(failedTabIds);
    const error = new Error("session viewport reset failed for " + failedTabIds.length + " tab(s)");
    error.code = "VIEWPORT_SESSION_RESET_FAILED";
    error.result = { attempted: tabIds.length, cleared, failed: failedTabIds.length };
    throw error;
  }
  delete _viewportOverrides[sessionId];
  return { attempted: tabIds.length, cleared, failed: 0 };
}

// ── B2 screenshot bytes cache (bounded, deterministic LRU) ───────────────────
// B0 evidence refs are content addresses that do not retain bytes. visualDiff
// needs the actual screenshot, so screenshots captured by THIS runtime are cached
// under their exact B0 ref (observation:<hash>) for the current bridge/extension
// lifetime. Bound: 16 images OR 64 MiB, LRU eviction. An unknown or evicted ref
// fails with a typed EVIDENCE_REF_NOT_FOUND — it never silently captures a
// substitute. The MV3 worker may be suspended and lose the cache; that too fails
// honestly rather than fabricating an image.
// Bounds live in the extracted DragonShotCache module (screenshot-cache.js) so the
// exact 16-entry / 64 MiB LRU behavior is unit-testable in node against the same one
// implementation the service worker runs. contentHash injected so a cached ref is
// byte-identical to the B0 evidence ref.
const _shotCacheInst = DragonShotCache.createShotCache({ contentHash });
function cacheScreenshot(dataUrl) {
  return _shotCacheInst.put(dataUrl);
}
function _b2TypedError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}
async function captureScreenshotDataUrl(tabId, opts) {
  await ensureDbg(tabId);
  const rawMask = opts && typeof opts === "object" ? (opts.maskMode !== undefined ? opts.maskMode : opts.mask) : undefined;
  const maskMode = rawMask === false || rawMask === "off" ? "off" : (rawMask === "secrets" ? "secrets" : "strict");
  if (maskMode === "off") {
    const shotRes = await _cmd(tabId, "Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
    if (!shotRes || typeof shotRes.data !== "string" || !shotRes.data) throw _b2TypedError("IMAGE_DECODE_FAILED", "screenshot capture returned no data");
    return "data:image/png;base64," + shotRes.data;
  }
  const lease = beginRecordingMaskUse(tabId);
  const recHasMask = !!(lease.rec && lease.rec.maskRequired !== false);
  try {
    const privacy = (recHasMask || (typeof _envMaskOwned === "function" && _envMaskOwned(tabId))) ? await attestPrivacyMasks(tabId) : await installPrivacyMasks(tabId, { maskMode });
    if (!privacy.privacyMasked) throw _b2TypedError('C2_MASK_FAILED', 'mask not attested; screenshot refused');
    let shotRes = null, after = null;
    for (let shutter = 1; ; shutter++) {
      const live = await attestPrivacyMasks(tabId, { hold: true });
      if (!live.privacyMasked) throw _b2TypedError('C2_MASK_FAILED', 'mask re-attestation failed (' + (live.maskError || 'unknown') + '); screenshot refused');
      if (recHasMask && (lease.rec.maskNavigating || lease.rec.navigationGeneration !== lease.generation)) throw _b2TypedError('C2_MASK_FAILED', 'recording document changed; screenshot refused');
      shotRes = await _cmd(tabId, "Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
      if (!shotRes || typeof shotRes.data !== "string" || !shotRes.data) throw _b2TypedError("IMAGE_DECODE_FAILED", "screenshot capture returned no data");
      after = await attestPrivacyMasks(tabId, { verifyOnly: true, expect: live });
      const documentChanged = !!(live.documentId && after.documentId !== live.documentId);
      const recordingMoved = !!(recHasMask && (lease.rec.maskNavigating || lease.rec.navigationGeneration !== lease.generation));
      if (after.privacyMasked && !documentChanged && !recordingMoved) break;
      // A control that moved under the shutter (intact mask, same document): another shutter may catch it at rest.
      if (after.maskError === 'mask-moved' && !documentChanged && !recordingMoved && shutter < CAPTURE_MASK_MOVED_SHUTTERS) { await _nap(CAPTURE_MASK_MOVED_NAP_MS); continue; }
      throw _b2TypedError('C2_MASK_FAILED', 'mask or document changed during screenshot; bytes refused');
    }
    // The bytes themselves: every attested box must be mask black in this very image.
    const render = await maskRenderCheck(shotRes.data, "image/png", after.renderGeometry, null);
    if (!render.ok) throw _b2TypedError('C2_MASK_FAILED', 'mask did not render in the captured image (' + render.reason + '); bytes refused');
    return "data:image/png;base64," + shotRes.data;
  } finally {
    lease.release();
    const activeRecMasked = !!(_rec[tabId] && _rec[tabId].maskRequired !== false);
    if (!recHasMask && !activeRecMasked && !(typeof _envMaskOwned === "function" && _envMaskOwned(tabId))) await removePrivacyMasks(tabId);
  }
}
async function resolveScreenshotInput(tabId, input, opts) {
  opts = opts || {};
  if (input == null) {
    if (!opts.captureIfMissing) throw _b2TypedError("BAD_REQUEST", "visualDiff requires a baseline image");
    const shot = await captureScreenshotDataUrl(tabId, opts);
    return { dataUrl: shot, ref: cacheScreenshot(shot) };
  }
  const str = String(input);
  if (str.slice(0, 5) === "data:") return { dataUrl: str, ref: cacheScreenshot(str) };
  return { dataUrl: _shotCacheInst.resolve(str), ref: str }; // throws typed EVIDENCE_REF_NOT_FOUND on miss/evicted

}
async function _decodeImageDataUrl(dataUrl) {
  let bitmap;
  try {
    const blob = await (await fetch(dataUrl)).blob();
    bitmap = await createImageBitmap(blob);
  } catch (e) { throw _b2TypedError("IMAGE_DECODE_FAILED", "could not decode image: " + String((e && e.message) || e)); }
  try {
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const ctx = canvas.getContext("2d");
    ctx.drawImage(bitmap, 0, 0);
    const image = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
    return { width: image.width, height: image.height, data: image.data };
  } finally { if (bitmap && bitmap.close) bitmap.close(); }
}
async function computeVisualDiff(baseline, current, threshold) {
  const baseImg = await _decodeImageDataUrl(baseline.dataUrl);
  const curImg = await _decodeImageDataUrl(current.dataUrl);
  if (baseImg.width !== curImg.width || baseImg.height !== curImg.height) {
    throw _b2TypedError("IMAGE_DIMENSION_MISMATCH", `baseline ${baseImg.width}x${baseImg.height} vs current ${curImg.width}x${curImg.height}`);
  }
  const measured = DragonVisualDiff.compareRgba(baseImg, curImg, { threshold });
  return { diffRatio: measured.diffRatio, regions: measured.regions, inputs: { baseline: baseline.ref, current: current.ref } };
}

// v1.1.6 — MV3 service-worker keep-alive. Without this, Chrome can terminate
// the SW after ~30s of API idle, which silently drops in-flight Promise chains
// (including chrome.debugger.attach and our setTimeout-based withTimeout
// timers). Calling a chrome.* API every 20s keeps the SW alive indefinitely.
// Documented pattern: https://developer.chrome.com/docs/extensions/mv3/service_workers/events/#keep-alive
async function keepAlivePulse() {
  try { await chrome.runtime.getPlatformInfo(); } catch {}
  setTimeout(keepAlivePulse, 20_000);
}
keepAlivePulse();

// Bootstrap cache from storage on SW start.
chrome.storage.local.get(["cabinetGroupByWindow", "agentTabIds", "dragonSessions", "dragonSessionOfTab"]).then((data) => {
  if (data && data.cabinetGroupByWindow && typeof data.cabinetGroupByWindow === "object") {
    cabinetGroupByWindow = data.cabinetGroupByWindow;
  }
  if (data && data.agentTabIds && typeof data.agentTabIds === "object") {
    agentTabIds = data.agentTabIds;
  }
  if (data && data.dragonSessions && typeof data.dragonSessions === "object") {
    sessions = data.dragonSessions;
  }
  if (data && data.dragonSessionOfTab && typeof data.dragonSessionOfTab === "object") {
    sessionOfTab = data.dragonSessionOfTab;
  }
}).catch(() => {});

async function persistCache() {
  try {
    await chrome.storage.local.set({ cabinetGroupByWindow, agentTabIds });
  } catch {}
}

function urlHasMarker(url) {
  return typeof url === "string" && url.indexOf(MARKER) !== -1;
}

async function ensureTabInCabinetGroup(tab) {
  if (!tab || typeof tab.id !== "number" || typeof tab.windowId !== "number") return;
  // If the tab is already in a group and it's the cabinet group for this window,
  // nothing to do.
  const windowId = tab.windowId;

  // Try existing group first.
  let groupId = cabinetGroupByWindow[windowId];
  if (groupId != null) {
    try {
      const existing = await chrome.tabGroups.get(groupId);
      // Group still exists AND belongs to this window.
      if (existing && existing.windowId === windowId) {
        // Already in the group?
        if (tab.groupId === groupId) return;
        try {
          await chrome.tabs.group({ tabIds: [tab.id], groupId });
          return;
        } catch (e) {
          // Fall through to create a new group.
          groupId = null;
        }
      } else {
        groupId = null;
      }
    } catch {
      groupId = null;
    }
  }

  // Create a fresh group containing this tab.
  try {
    const newGroupId = await chrome.tabs.group({ tabIds: [tab.id], createProperties: { windowId } });
    await chrome.tabGroups.update(newGroupId, {
      title: GROUP_TITLE,
      color: GROUP_COLOR,
      collapsed: false,
    });
    cabinetGroupByWindow[windowId] = newGroupId;
    persistCache();
  } catch (e) {
    // Some pages (chrome://, etc.) can't be grouped. Silently ignore.
  }
}

// Primary detection: tab URL updates. Chrome fires onUpdated with URL both for
// initial load and for history.replaceState from the content script. The
// first load has the marker (query/fragment); after content.js strips it,
// subsequent onUpdated calls have no marker — but we remember the tab via
// agentTabIds[] so it stays grouped through redirects.
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  // SESSION tabs stay in their OWN session group — never the shared cabinet group. Without this the
  // cabinet auto-grouper yanks a session tab out of its group on every navigation (CASE 2026-07-13).
  const sid = sessionOfTab[tabId];
  if (sid) {
    const s = sessions[sid];
    if (s && tab && s.groupId != null && tab.groupId !== s.groupId) { try { await _groupTabIntoSession(s, sid, tabId); } catch {} }
    return;
  }
  // Prefer changeInfo.url if present (that's the authoritative new URL).
  const candidateUrl =
    (changeInfo && changeInfo.url) ||
    (tab && tab.url) ||
    (tab && tab.pendingUrl) ||
    "";
  const hasMarker = urlHasMarker(candidateUrl);
  const isTracked = !!agentTabIds[tabId];
  if (!hasMarker && !isTracked) return;
  if (hasMarker && !isTracked) {
    agentTabIds[tabId] = true;
    persistCache();
  }
  await ensureTabInCabinetGroup(tab);
});

// Secondary: catch tabs created with the marker before onUpdated fires.
// v1.3.1: track the tabId in agentTabIds so server-side redirects (which drop
// the marker before content.js runs) don't break tab-group membership.
chrome.tabs.onCreated.addListener(async (tab) => {
  const candidateUrl = (tab && (tab.pendingUrl || tab.url)) || "";
  if (!urlHasMarker(candidateUrl)) return;
  if (typeof tab.id === "number") {
    agentTabIds[tab.id] = true;
    persistCache();
  }
  await ensureTabInCabinetGroup(tab);
});

// Cleanup: when a tab closes, drop it from agent tracking.
chrome.tabs.onRemoved.addListener((tabId) => {
  if (agentTabIds[tabId]) {
    delete agentTabIds[tabId];
    persistCache();
  }
});

// Cleanup: when a window closes, drop its cached group id.
chrome.windows.onRemoved.addListener((windowId) => {
  if (cabinetGroupByWindow[windowId] != null) {
    delete cabinetGroupByWindow[windowId];
    persistCache();
  }
});

// Expose a simple handshake: content.js can ping us to confirm the extension
// is alive. If content.js gets a response, it knows to RELY on the extension
// (and can skip doing anything that only makes sense without it).
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "cabinet:ping") {
    sendResponse({ ok: true, version: chrome.runtime.getManifest().version });
    return false;
  }
  if (msg && msg.type === "cabinet:agent-tab-detected" && sender && sender.tab) {
    // Content script tells us it stripped the marker. Make sure the tab is
    // in the cabinet group (idempotent).
    ensureTabInCabinetGroup(sender.tab).catch(() => {});
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

// ─────────────────────────────────────────────────────────────────────────────
// v1.1.0 — WebSocket bridge to Cabinet Chrome MCP
// ─────────────────────────────────────────────────────────────────────────────
// Direct RPC channel so MCP can call chrome.tabs/chrome.tabGroups/chrome.scripting
// without relying on URL markers + AppleScript. Service worker connects to
// ws://localhost:9231, auto-reconnects if MCP restarts, and dispatches inbound
// {id, method, params} messages to handlers defined below.
//
// This path replaces marker-based tab detection for anything the MCP opens
// via `openTab`. The old marker/content.js path stays as a backward-compat
// fallback for the rare case where the WS bridge is down (stale MCP restart,
// port conflict, etc.) — MCP's navigate tool tries WS first, falls back to AS.

// v1.2 (2026-05-18) — multi-server support: connect to BOTH Cabinet MCP (9231)
// AND Creative Studio bridge (9232). Each maintained independently; either can
// be down without affecting the other. Same JSON-RPC protocol both ways.
// Dragon Browser is the single canonical bridge. (Add legacy ports here only during migration.)
// B4 (2026-08-05): the bridge port list is configurable through storage so the
// signed-artifact harness can seed a token/port via CDP WITHOUT patching any
// extension byte. `dragonRpcPorts` (optional array of ports) overrides the default;
// absent config keeps the historical single 9233 bridge. `refreshWsUrls()` rebuilds
// the URL list and a storage.onChanged listener reconnects on any change.
let WS_URLS = ["ws://localhost:9233"];
const wsConns = {}; // url → {ws, reconnectTimer, backoffMs}

function portsToUrls(ports) {
  const list = Array.isArray(ports) ? ports.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p > 0) : [];
  return list.length ? list.map((p) => "ws://localhost:" + p) : ["ws://localhost:9233"];
}
async function refreshWsUrls() {
  const cfg = await chrome.storage.local.get(["dragonRpcPorts"]).catch(() => ({}));
  WS_URLS = portsToUrls(cfg && cfg.dragonRpcPorts);
  return WS_URLS;
}

// D3 (Team QA public v1): the hello carries the extension's own id and how Chrome installed it ("normal" for the
// Chrome Web Store, "development" for an unpacked build), so a client such as Team QA can require the Store build.
// chrome.management.getSelf needs no permission; where it is unavailable the field is null.
const selfInstallType = (async () => {
  try { const self = await chrome.management.getSelf(); return (self && self.installType) || null; } catch { return null; }
})();

async function wsConnect(url) {
  if (!wsConns[url]) wsConns[url] = { ws: null, reconnectTimer: null, backoffMs: 500 };
  const state = wsConns[url];
  if (state.reconnectTimer) { clearTimeout(state.reconnectTimer); state.reconnectTimer = null; }
  let ws, authToken = "";
  try {
    const auth = await chrome.storage.local.get(["dragonRpcToken"]).catch(() => ({}));
    authToken = auth && auth.dragonRpcToken ? String(auth.dragonRpcToken) : "";
    // Authenticate in the first protocol message. Keeping the bearer out of the
    // request URL avoids URL/log exposure and, more importantly, preserves the
    // server's hello-auth fallback instead of committing the extension to the
    // upgrade-query branch before the WebSocket protocol is established.
    ws = new WebSocket(url);
  } catch (e) {
    wsScheduleReconnect(url);
    return;
  }
  const prevWs = state.ws;
  state.ws = ws;
  if (prevWs && prevWs !== ws) { try { prevWs.close(); } catch {} }
  ws.onopen = async () => {
    state.backoffMs = 500;
    const installType = await selfInstallType;
    try {
      ws.send(
        JSON.stringify({
          type: "hello",
          authToken,
          browserInstanceId,
          id: chrome.runtime.id,
          installType,
          version: chrome.runtime.getManifest().version,
          build: "v1.2-multi-server-2026-05-18",
          server_url: url,
          features: ["debugger-attach-timeout", "hello-on-connect", "detach-fire-and-forget", "capture-trace", "sw-keepalive-pulse", "tabs.get-timeout", "trace-in-errors", "multi-server", "reset-debugger", "screen-recording", "secret-redaction", "download-lifecycle", "recorder-navigation-proof", "qa-dom-identity", "typed-target-misses", "mask-render-check", "extension-identity", DragonKeyText.FEATURE],
        }),
      );
    } catch {}
  };
  ws.onmessage = async (ev) => {
    let msg;
    try { msg = JSON.parse(typeof ev.data === "string" ? ev.data : ""); } catch { return; }
    if (!msg || typeof msg.id !== "number" || !msg.method) return;
    _rpcInFlight++; _lastRpcAt = Date.now();
    try {
      const result = await dispatchRpc(msg.method, msg.params || {});
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({ id: msg.id, result }));
    } catch (e) {
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({ id: msg.id, error: String((e && e.message) || e), code: e && e.code }));
    } finally { _rpcInFlight--; _lastRpcAt = Date.now(); }
  };
  ws.onclose = () => { if (state.ws !== ws) return; state.ws = null; wsScheduleReconnect(url); };
  ws.onerror = () => { try { ws.close(); } catch {} };
}

function wsScheduleReconnect(url) {
  // A bridge that is no longer configured (dragonRpcPorts was reseeded, e.g. an
  // isolated QA bridge replacing the default 9233) is dropped, not retried forever
  // with a token it does not hold.
  if (!WS_URLS.includes(url)) { delete wsConns[url]; return; }
  const state = wsConns[url] || (wsConns[url] = { ws: null, reconnectTimer: null, backoffMs: 500 });
  if (state.reconnectTimer) return;
  state.backoffMs = Math.min(state.backoffMs * 2, 5000);
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = null;
    if (!WS_URLS.includes(url)) { delete wsConns[url]; return; }
    wsConnect(url);
  }, state.backoffMs);
}

// Kick off connections to all configured servers (any down → silent reconnect loop).
// Read the optional storage-configured port list first, then connect.
refreshWsUrls().then(() => { for (const url of WS_URLS) wsConnect(url); }).catch(() => { for (const url of WS_URLS) wsConnect(url); });

// React to a storage-seeded port/token change (artifact-mode bootstrap): rebuild the
// URL list and connect any not-yet-open bridge. Never mutates extension bytes.
try {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local" || (!changes.dragonRpcPorts && !changes.dragonRpcToken)) return;
    refreshWsUrls().then(() => {
      for (const url of Object.keys(wsConns)) {
        if (WS_URLS.includes(url)) continue;
        const st = wsConns[url];
        if (st.reconnectTimer) { clearTimeout(st.reconnectTimer); st.reconnectTimer = null; }
        if (st.ws) { try { st.ws.close(); } catch {} }
        delete wsConns[url];
      }
      for (const url of WS_URLS) {
        const st = wsConns[url];
        if (!st || !st.ws || st.ws.readyState !== 1) { try { wsConnect(url); } catch {} }
      }
    }).catch(() => {});
  });
} catch {}

// ── MV3 hard keepalive + self-healing reconnect (CASE 2026-07-13) ────────────
// The setTimeout pulse (keepAlivePulse) dies with the service worker. chrome.alarms
// SURVIVES SW eviction and WAKES the SW — which re-runs this top-level init →
// wsConnect(), self-healing the bridge link after ANY eviction. Each tick also
// re-checks the WS and reconnects if it dropped. Root-fix for the "SW died and the
// bridge shows extension:null forever" failure seen during the 2026-07-13 upgrade.
try {
  chrome.alarms.create("dragon-keepalive", { periodInMinutes: 0.5 });
  chrome.alarms.onAlarm.addListener((a) => {
    if (!a || a.name !== "dragon-keepalive") return;
    try { chrome.runtime.getPlatformInfo(() => {}); } catch {}
    for (const url of WS_URLS) {
      const st = wsConns[url];
      if (!st || !st.ws || st.ws.readyState !== 1) { try { wsConnect(url); } catch {} }
    }
  });
} catch {}

// Back-compat alias (some legacy code references global `ws`)
Object.defineProperty(globalThis, 'ws', { get: () => (wsConns[WS_URLS[0]] || {}).ws });

// ── screen-recording push channel ───────────────────────────────────────────
// Recording streams frames + action events from the extension UP to the bridge
// (the bridge writes them to disk). Unlike RPC (server→ext request/response),
// these are unsolicited pushes ext→server: {type:"recFrame"|"recEvent", ...}.
function _wsPush(obj) {
  const sock = (wsConns[WS_URLS[0]] || {}).ws;
  if (!sock || sock.readyState !== 1) return { ok: false, code: "REC_PUSH_DISCONNECTED", error: "recording bridge is disconnected" };
  try {
    sock.send(JSON.stringify(obj));
    return { ok: true };
  } catch (error) {
    return { ok: false, code: "REC_PUSH_FAILED", error: String((error && error.message) || error).slice(0, 160) };
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// RPC dispatch — methods the MCP can call on the extension
// ─────────────────────────────────────────────────────────────────────────────

async function ensureCabinetGroupForWindow(windowId) {
  // Reuse existing cached group if still valid.
  let groupId = cabinetGroupByWindow[windowId];
  if (groupId != null) {
    try {
      const g = await chrome.tabGroups.get(groupId);
      if (g && g.windowId === windowId) return groupId;
    } catch {}
    groupId = null;
  }
  return null; // caller creates on first add
}

// ── Session helpers (CASE 2026-07-13) — dedicated background window + group ───
function _allocSessionColor() { const c = SESSION_GROUP_COLORS[_sessionColorIx % SESSION_GROUP_COLORS.length]; _sessionColorIx++; return c; }

// 1.9.1 — a session's tab group is its own: another session may not rename, fill or close it.
function _groupOwner(groupId) { for (const sid in sessions) { if (sessions[sid] && sessions[sid].groupId === groupId) return sid; } return null; }
function _groupRefusal(groupId, params) {
  const owner = _groupOwner(groupId); const caller = (params && params.sessionId) || DEFAULT_SESSION;
  if (owner && owner !== caller) return { ok: false, code: "GROUP_NOT_OWNED", groupId, owner, error: "this tab group belongs to another session", suggestedAction: "pass your own sessionId; a session may change only its own tab group" };
  return null;
}

// 1.9.1 — while Dragon's debugger drives a tab, its favicon is the Dragon logo (replacing the
// default emoji with the extension icon). A <link id="__dragon_favicon"> appended last in
// <head>, kept last while the page changes its head, removed when the debugger detaches. getPageHtml
// leaves it out, so build-identity reads see the page's own markup.
let _brandIconData = null;
async function _brandIconUrl() {
  if (_brandIconData) return _brandIconData;
  const buf = await (await fetch(chrome.runtime.getURL("icons/icon32.png"))).arrayBuffer();
  let bin = ""; const bytes = new Uint8Array(buf); for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  _brandIconData = "data:image/png;base64," + btoa(bin);
  return _brandIconData;
}
function _brandTab(tabId, on) {
  (async () => {
    const href = on ? await _brandIconUrl() : null;
    await chrome.scripting.executeScript({ target: { tabId }, args: [!!on, href], func: (turnOn, iconHref) => {
      const ID = "__dragon_favicon";
      let el = document.getElementById(ID);
      if (!turnOn) { if (el) el.remove(); if (window.__dragonFavObs) { window.__dragonFavObs.disconnect(); window.__dragonFavObs = null; } return true; }
      const head = document.head || document.documentElement; if (!head) return false;
      if (!el) { el = document.createElement("link"); el.id = ID; el.rel = "icon"; el.type = "image/png"; el.setAttribute("sizes", "32x32"); }
      el.href = iconHref; head.appendChild(el);
      if (!window.__dragonFavObs) {
        const o = new MutationObserver(() => { const e = document.getElementById(ID); if (e && e.parentNode && e.parentNode.lastElementChild !== e) e.parentNode.appendChild(e); });
        o.observe(head, { childList: true }); window.__dragonFavObs = o;
      }
      return true;
    } });
  })().catch(() => {}); // chrome://, the Web Store, a closed tab: nothing to brand
}
// A new document in a driven tab gets the logo again.
chrome.tabs.onUpdated.addListener((tabId, info) => { if (info && info.status === "complete" && _dbg[tabId] && _dbg[tabId].attached) _brandTab(tabId, true); });

// 1.9.1 — sessions do not outlive their agent: one whose window is gone is dropped (33 of 42 stored
// sessions were dead on 19/11, the oldest from 21/9), and one of Dragon's own windows unused for
// SESSION_IDLE_MS is closed with its tabs. The shared "default" session and windowMode:"current"
// sessions (the user's own window) are never closed.
const SESSION_IDLE_MS = 2 * 60 * 60 * 1000;
let _sessionSweepAt = 0;
async function _sessionSweep(force) {
  if (!force && Date.now() - _sessionSweepAt < 5 * 60 * 1000) return;
  _sessionSweepAt = Date.now();
  try { await p0SecurityReady; } catch (_) {} // never persist bindings before they are loaded
  let changed = false;
  for (const sid of Object.keys(sessions)) {
    const s = sessions[sid]; if (!s) continue;
    let alive = false; try { await chrome.windows.get(s.windowId); alive = true; } catch {}
    const idle = Date.now() - (s.lastUsed || s.createdAt || 0);
    if (alive && (sid === DEFAULT_SESSION || s.mode === "current" || idle < SESSION_IDLE_MS)) continue;
    if (alive) { try { await chrome.windows.remove(s.windowId); } catch {} }
    delete sessions[sid];
    if (p0Security && p0Security.bindings) { delete p0Security.bindings[sid]; delete p0Security.circuits[sid]; }
    for (const tid in sessionOfTab) if (sessionOfTab[tid] === sid) delete sessionOfTab[tid];
    changed = true;
  }
  if (changed) { persistSessions(); try { persistP0Security(); } catch {} }
}
try { chrome.alarms.onAlarm.addListener((a) => { if (a && a.name === "dragon-keepalive") _sessionSweep(false).catch(() => {}); }); } catch (_) {}
setTimeout(() => { _sessionSweep(true).catch(() => {}); }, 3000);

// Ensure the session exists and owns a LIVE dedicated window. Creates a background
// (focused:false) window on first use so it NEVER steals the user's OS focus.
// windowMode:"current" (opt-in escape hatch) attaches the session to the user's
// front window instead (legacy) — no-steal then relies on focus emulation only.
async function ensureSession(sessionId, opts) {
  opts = opts || {};
  sessionId = sessionId || DEFAULT_SESSION;
  let s = sessions[sessionId];
  if (s && s.windowId != null) {
    try { await chrome.windows.get(s.windowId); return s; }      // window still alive
    catch { delete sessions[sessionId]; s = null; }               // window closed → recreate
  }
  if (opts.windowMode === "current") {
    let win = null;
    try { win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] }); } catch {}
    s = sessions[sessionId] = { windowId: win ? win.id : null, groupId: null, color: _allocSessionColor(), label: sessionId, createdAt: Date.now(), mode: "current" };
    persistSessions();
    return s;
  }
  // Default: a dedicated BACKGROUND window (focused:false = no focus-steal).
  const w = await chrome.windows.create({ focused: false, state: "normal", url: "about:blank" });
  s = sessions[sessionId] = { windowId: w.id, groupId: null, color: _allocSessionColor(), label: sessionId, createdAt: Date.now(), mode: "own", _blankTabId: (w.tabs && w.tabs[0] && w.tabs[0].id) || null };
  persistSessions();
  return s;
}

// Put a tab into the session's tab group (create the group on first tab).
async function _groupTabIntoSession(s, sessionId, tabId) {
  try {
    if (s.groupId != null) { try { await chrome.tabGroups.get(s.groupId); } catch { s.groupId = null; } }
    if (s.groupId == null) {
      const gid = await chrome.tabs.group({ tabIds: [tabId], createProperties: { windowId: s.windowId } });
      await chrome.tabGroups.update(gid, { title: "Dragon · " + (s.label || sessionId), color: s.color, collapsed: false });
      s.groupId = gid;
    } else {
      await chrome.tabs.group({ tabIds: [tabId], groupId: s.groupId });
    }
  } catch (e) { /* chrome:// etc. can't be grouped — ignore */ }
}

// Open a tab inside a session (its dedicated background window + group).
async function openTabInSession(sessionId, url, active, windowMode) {
  sessionId = sessionId || DEFAULT_SESSION;
  const s = await ensureSession(sessionId, { windowMode });
  let tab = null;
  if (s._blankTabId != null) {                                   // reuse the window's initial about:blank tab
    try { tab = await chrome.tabs.get(s._blankTabId); } catch { tab = null; }
    s._blankTabId = null;
  }
  if (!tab) tab = await chrome.tabs.create({ windowId: s.windowId, url: "about:blank", active: active === true });
  s.lastUsed = Date.now();
  sessionOfTab[tab.id] = sessionId;   // mark BEFORE grouping so onUpdated treats it as a session tab (no cabinet-group race)
  agentTabIds[tab.id] = true;
  // Attach and enable Runtime/Network BEFORE navigation so diagnostics capture
  // document-start console, uncaught errors, rejections, and failed requests.
  try { await ensureDbg(tab.id); } catch {}
  if (url) await chrome.tabs.update(tab.id, { url });
  await _groupTabIntoSession(s, sessionId, tab.id);
  persistSessions(); persistCache();
  scheduleBannerInject(tab.id);
  return { tabId: tab.id, windowId: s.windowId, groupId: s.groupId, sessionId, color: s.color };
}
function sessionForTab(tabId) { return sessionOfTab[tabId] || null; }
function _isOwnSessionWindow(tabWindowId) {
  for (const sid in sessions) { const s = sessions[sid]; if (s && s.mode !== "current" && s.windowId === tabWindowId) return sid; }
  return null;
}

// Keep session maps clean as tabs/windows close.
chrome.tabs.onRemoved.addListener((tabId) => {
  if (sessionOfTab[tabId] != null) { delete sessionOfTab[tabId]; delete agentTabIds[tabId]; persistSessions(); }
});
chrome.windows.onRemoved.addListener((windowId) => {
  let changed = false;
  for (const sid in sessions) { if (sessions[sid] && sessions[sid].windowId === windowId) { delete sessions[sid]; changed = true; } }
  if (changed) persistSessions();
});

// Banner injector for WS-opened tabs. On the old marker path, content.js
// self-triggers when it sees `__cab_agent=1` in the URL. On the WS path the
// URL is clean, so background must push the banner in once the tab finishes
// loading. Uses chrome.tabs.sendMessage to let content.js own the DOM work;
// falls back to chrome.scripting.executeScript if the message doesn't reach
// (e.g. restricted URLs without content script access).
function scheduleBannerInject(tabId) {
  let fired = false;
  const fire = () => {
    if (fired) return;
    fired = true;
    chrome.tabs.onUpdated.removeListener(listener);
    clearTimeout(guard);
    // Try message → content.js. If content.js didn't load (chrome://, etc.),
    // sendMessage throws; swallow silently.
    chrome.tabs
      .sendMessage(tabId, { type: "cabinet:inject-banner" })
      .catch(() => {});
  };
  const listener = (updatedTabId, changeInfo) => {
    if (updatedTabId !== tabId) return;
    if (changeInfo.status === "complete") fire();
  };
  chrome.tabs.onUpdated.addListener(listener);
  // Safety net: some sites never report status=complete. Fire after 4s anyway.
  const guard = setTimeout(fire, 4000);
}

// ═══ v3 Phase 1 — Trusted input via chrome.debugger Input domain ════════════
// Real isTrusted mouse/keyboard (beats anti-bot, fires React handlers), human-
// like cursor motion, persistent debugger session (attach once, idle-detach) for speed.
const _dbg = {}; // tabId -> { attached, idleTimer, cursor:{x,y} }
const _rec = {}; // tabId -> { recId, startedAt, seq } — active screen recording
const _envCtl = {}; // tabId -> R1a environment controller (conditions, sensors, frame window)
const _envReapplying = {}; // tabId -> true while a fresh debugger session gets the conditions back
function beginRecordingMaskUse(tabId) {
  const rec = _rec[tabId];
  if (rec && rec.stopped) { const error = new Error('C2_MASK_FAILED: recording is stopping'); error.code = 'C2_MASK_FAILED'; throw error; }
  if (rec) rec.maskUsers = (rec.maskUsers || 0) + 1;
  let released = false;
  return { rec, generation: rec && rec.navigationGeneration,
    release() {
      if (released || !rec) return;
      released = true;
      rec.maskUsers--;
      if (rec.maskUsers === 0) for (const wake of (rec.maskWaiters || []).splice(0)) wake();
    } };
}
const DBG_IDLE_MS = 30000;
const _to = (label, p, ms) => Promise.race([p, new Promise((_, rej) =>
  setTimeout(() => rej(new Error(label + " timed out " + ms + "ms")), ms))]);
const _nap = (ms) => new Promise((r) => setTimeout(r, ms));

// ── Fast-click (Auto-smart) + live cursor overlay ────────────────────────────
// humanMove fires ~26 sequential CDP Input dispatches per click (~400ms measured on a
// cross-screen move; whole click ~655ms on the user's machine 2026-06-29). On the user's OWN
// QA targets (localhost / their app domains) there is no passive bot-detection to defeat, so a
// fast click collapses to move+press+release (~3 dispatches, ~100ms). Public/unknown sites keep
// the human cursor path. Override per call with {fast:true|false} or {human:true}.
const _fastAllow = [
  /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(:|\/|$)/i,
  /^https?:\/\/[^/]*\.?vercel\.app(:|\/|$)/i,
  /^https?:\/\/[^/]*\.?lovable\.(app|dev)(:|\/|$)/i,
  /^https?:\/\/[^/]*\.?agentpro\.tech(:|\/|$)/i,
  /^https?:\/\/[^/]*\.?dragonos\.app(:|\/|$)/i,
  /^https?:\/\/[^/]*\.?ishow\.pro(:|\/|$)/i,
];
let _fastClickOn = true;            // master switch (setFastClick {on})
let _focusPolicyNever = true;        // 1.9.1: operator focus policy from the bridge (setFocusMode {focusPolicy}); never = no window raised
let _noFocusSteal = true;           // Lane A: drive visible-but-unfocused tabs without raising the window (setFocusMode {steal})
const _overlay = {};                // tabId -> bool (live cursor overlay)
function _isFastSafe(url) { try { return _fastAllow.some((re) => re.test(url || "")); } catch (_) { return false; } }
async function _decideFast(tabId, o) {
  o = o || {};
  if (o.fast === true) return true;                       // explicit override on
  if (o.fast === false || o.human === true) return false; // explicit override off
  if (!_fastClickOn) return false;
  try { const t = await _to("tabs.get", chrome.tabs.get(tabId), 1500); return _isFastSafe(t && t.url); }
  catch (_) { return false; }
}
// Live cursor overlay (observability) — pure visual; does NOT change WHERE or WHEN a click lands.
// Installed once per tab (styled pointer + click ripple, MAIN world), then pinged once per click.
async function _overlayInstall(tabId, style, motion) {
  try { await chrome.scripting.executeScript({ target: { tabId }, world: "MAIN", args: [String(style || "arrow"), String(motion || "arc")], func: (STYLE, MOTION) => {
    const AC = "#ff5a3c";
    const ARROW = (c, s) => '<svg width="38" height="38" viewBox="0 0 24 24" style="filter:drop-shadow(0 3px 6px rgba(0,0,0,.5))"><path d="M5 3l14 7-5.5 1.8L11 18z" fill="' + (c || "#fff") + '" stroke="#16181d" stroke-width="' + (s || 1.4) + '" stroke-linejoin="round"/></svg>';
    const IMG = (n, h, hx, hy, mono) => ({ html: '<img src="https://api.iconify.design/' + n + '.svg?height=' + h + (mono ? '&color=%23ffffff' : '') + '" style="filter:drop-shadow(0 2px 5px rgba(0,0,0,.5))">', hot: [hx, hy] });
    const STYLES = {
      arrow:    { html: ARROW(), hot: [7, 5] },
      contrast: { html: ARROW("#fff", 2.4), hot: [7, 5] },
      accent:   { html: ARROW(AC), hot: [7, 5] },
      dot:      { html: '<span style="display:block;width:20px;height:20px;border-radius:50%;background:' + AC + ';box-shadow:0 0 0 4px rgba(255,255,255,.3),0 2px 6px rgba(0,0,0,.4)"></span>', hot: [10, 10] },
      ring:     { html: '<span style="display:block;width:26px;height:26px;border-radius:50%;border:3px solid ' + AC + ';box-shadow:0 0 0 1px rgba(0,0,0,.35)"></span>', hot: [13, 13] },
      glow:     { html: '<span style="position:relative;display:block"><span style="position:absolute;left:9px;top:7px;width:70px;height:70px;transform:translate(-50%,-50%);background:radial-gradient(circle,' + AC + '99,transparent 62%);filter:blur(3px)"></span>' + ARROW() + '</span>', hot: [7, 5] },
      comet:    { html: '<span style="position:relative;display:block"><span style="position:absolute;left:2px;top:15px;width:60px;height:6px;transform:translate(-92%,-10%) rotate(40deg);background:linear-gradient(90deg,transparent,' + AC + 'cc);border-radius:6px;filter:blur(1px)"></span>' + ARROW() + '</span>', hot: [7, 5] },
      crosshair:{ html: '<svg width="40" height="40" viewBox="0 0 34 34" style="filter:drop-shadow(0 1px 3px rgba(0,0,0,.5))"><circle cx="17" cy="17" r="12" fill="none" stroke="#fff" stroke-width="1.6" opacity=".7"/><line x1="17" y1="2" x2="17" y2="11" stroke="#fff" stroke-width="2.2"/><line x1="17" y1="23" x2="17" y2="32" stroke="#fff" stroke-width="2.2"/><line x1="2" y1="17" x2="11" y2="17" stroke="#fff" stroke-width="2.2"/><line x1="23" y1="17" x2="32" y2="17" stroke="#fff" stroke-width="2.2"/><circle cx="17" cy="17" r="2.5" fill="' + AC + '"/></svg>', hot: [20, 20] },
      loupe:    { html: '<svg width="42" height="42" viewBox="0 0 34 34" style="filter:drop-shadow(0 2px 5px rgba(0,0,0,.5))"><circle cx="14" cy="14" r="11" fill="rgba(255,255,255,.14)" stroke="#fff" stroke-width="2.6"/><line x1="22" y1="22" x2="31" y2="31" stroke="#fff" stroke-width="3.6" stroke-linecap="round"/></svg>', hot: [17, 17] },
      "link-hand":     IMG("fa6-solid/hand-pointer", 40, 13, 3, true),
      "pointing-hand": IMG("ph/hand-pointing-fill", 46, 15, 3, true),
      tap:             IMG("mdi/gesture-tap", 44, 15, 7, true),
      "emoji-up":      IMG("fluent-emoji-flat/backhand-index-pointing-up", 48, 23, 4, false),
      "emoji-wave":    IMG("fluent-emoji-flat/waving-hand", 48, 23, 23, false),
    };
    const pick = (s) => STYLES[s] || STYLES.arrow;
    if (window.__dragonCursor) { if (window.__dragonSetStyle) window.__dragonSetStyle(STYLE); if (window.__dragonSetMotion) window.__dragonSetMotion(MOTION); return; }
    const mk = (css) => { const e = document.createElement("div"); e.style.cssText = css; return e; };
    const dot = mk("position:fixed;left:0;top:0;z-index:2147483647;pointer-events:none;will-change:transform;transform:translate(-200px,-200px)");
    dot.id = "__dragon_cursor";
    const rip = mk("position:fixed;left:0;top:0;width:12px;height:12px;border-radius:50%;z-index:2147483646;pointer-events:none;background:rgba(255,86,54,.5);opacity:0;transform:translate(-200px,-200px) scale(0)");
    rip.id = "__dragon_ripple";
    let cur = pick(STYLE), hotX = cur.hot[0], hotY = cur.hot[1];
    dot.innerHTML = cur.html;
    window.__dragonSetStyle = (s) => { cur = pick(s); hotX = cur.hot[0]; hotY = cur.hot[1]; dot.innerHTML = cur.html; };
    // ── non-linear cursor motion (rAF, baked into the recorded frames) ────────
    // Instead of a straight CSS-transition tween, glide along a curve: 'arc' (bezier bow),
    // 'swoop' (ease-back overshoot then settle), 'wander' (S-curve meander), or 'linear'.
    let motion = MOTION || "arc", curX = -300, curY = -300, animId = 0;
    window.__dragonSetMotion = (m) => { motion = m || "arc"; };
    const easeIO = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);
    const easeBack = (t) => { const c = 2.2, c3 = c + 1; return 1 + c3 * Math.pow(t - 1, 3) + c * Math.pow(t - 1, 2); };
    const setT = (px, py) => { dot.style.transform = "translate(" + (px - hotX) + "px," + (py - hotY) + "px)"; };
    const glideTo = (tx, ty) => {
      const sx = curX, sy = curY, dx = tx - sx, dy = ty - sy, dist = Math.hypot(dx, dy);
      curX = tx; curY = ty;
      if (sx < -150 || dist < 3) { setT(tx, ty); return; }               // first placement / no move → snap
      const dur = motion === "spiral" ? Math.min(560, 240 + dist * 0.42) : Math.min(420, 150 + dist * 0.32);
      const ux = -dy / dist, uy = dx / dist, h = Math.min(130, dist * 0.22); // perpendicular + bow height
      const t0 = performance.now(), id = ++animId, mode = motion;
      const step = (now) => {
        if (id !== animId) return;                                        // superseded by a newer move
        const p = Math.min(1, (now - t0) / dur); let px, py;
        if (mode === "arc") { const e = easeIO(p), cx = sx + dx / 2 + ux * h, cy = sy + dy / 2 + uy * h, u = 1 - e; px = u * u * sx + 2 * u * e * cx + e * e * tx; py = u * u * sy + 2 * u * e * cy + e * e * ty; }
        else if (mode === "swoop") { const e = easeBack(p); px = sx + dx * e; py = sy + dy * e; }
        else if (mode === "wander") { const e = easeIO(p), h2 = h * 0.9, c1x = sx + dx * 0.33 + ux * h2, c1y = sy + dy * 0.33 + uy * h2, c2x = sx + dx * 0.66 - ux * h2, c2y = sy + dy * 0.66 - uy * h2, u = 1 - e; px = u * u * u * sx + 3 * u * u * e * c1x + 3 * u * e * e * c2x + e * e * e * tx; py = u * u * u * sy + 3 * u * u * e * c1y + 3 * u * e * e * c2y + e * e * e * ty; }
        else if (mode === "spiral") { const e = easeIO(p), R0 = dist, a0 = Math.atan2(sy - ty, sx - tx), ang = a0 + 1.7 * 2 * Math.PI * e, r = R0 * (1 - e); px = tx + r * Math.cos(ang); py = ty + r * Math.sin(ang); } // tornado: spin around the target, radius → 0
        else { const e = easeIO(p); px = sx + dx * e; py = sy + dy * e; }  // linear (eased)
        setT(px, py);
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    };
    const mount = () => { try { document.body.appendChild(dot); document.body.appendChild(rip); curX = Math.round(innerWidth * 0.5); curY = Math.round(innerHeight * 0.62); setT(curX, curY); } catch (_) {} };
    if (document.body) mount(); else addEventListener("DOMContentLoaded", mount);
    window.__dragonCursor = (x, y, click) => {
      glideTo(x, y);
      if (click) {
        rip.style.transition = "none"; rip.style.opacity = "1";
        rip.style.transform = "translate(" + (x - 6) + "px," + (y - 6) + "px) scale(0)";
        requestAnimationFrame(() => { rip.style.transition = "transform .42s ease-out,opacity .42s ease-out";
          rip.style.transform = "translate(" + (x - 6) + "px," + (y - 6) + "px) scale(4.2)"; rip.style.opacity = "0"; });
      }
    };
  } }); } catch (_) {}
}
async function _overlayPing(tabId, x, y, click) {
  try { await chrome.scripting.executeScript({ target: { tabId }, world: "MAIN",
    func: (x, y, c) => { if (window.__dragonCursor) window.__dragonCursor(x, y, c); }, args: [x, y, click !== false] }); } catch (_) {}
}

// One debugger reset at a time per tab. A recorder frame that met a stale session resets the
// debugger while the mask restore of the next document may be using it, and a second reset
// racing the first could detach the session the first had just attached. Concurrent resets share
// the one in flight, and ensureDbg waits for it rather than attaching beside it.
const _dbgResets = new Map(); // tabId -> the reset in flight
const _dbgAttaching = new Map(); // tabId -> the attach in flight
async function ensureDbg(tabId) {
  const resetting = _dbgResets.get(tabId);
  if (resetting) { try { await resetting; } catch (_) {} }
  return _ensureDbgSession(tabId);
}
function _ensureDbgSession(tabId) {
  if (typeof sessionOfTab !== "undefined" && typeof sessions !== "undefined") { const sid = sessionOfTab[tabId]; if (sid && sessions[sid]) sessions[sid].lastUsed = Date.now(); } // 1.9.1 session lease
  const s = _dbg[tabId];
  if (s && s.attached) { _bumpDbg(tabId); return Promise.resolve(s); }
  // Callers that find no session share one attach: a second attach beside the first would fail
  // "already attached" and detach the session the first had just made.
  const attaching = _dbgAttaching.get(tabId);
  if (attaching) return attaching;
  const tracked = _attachDbg(tabId).finally(() => { if (_dbgAttaching.get(tabId) === tracked) _dbgAttaching.delete(tabId); });
  _dbgAttaching.set(tabId, tracked);
  return tracked;
}
async function _attachDbg(tabId) {
  let s;
  try {
    await _to("debugger.attach", chrome.debugger.attach({ tabId }, "1.3"), 4000);
  } catch (e) {
    // A previous service-worker generation can leave a debugger attached to this
    // tab: the _dbg cache keeps the session attached after a click, then the worker
    // is evicted before its idle timer detaches. The restarted worker has an empty
    // _dbg, but Chrome still holds the orphaned attachment (same extension client),
    // so a fresh attach fails "Another debugger is already attached". Reclaim it —
    // detach the stale session then attach cleanly — so self-heal after eviction
    // (alarm/event wake) survives a debugger that was cached-attached at eviction.
    if (/already attached/i.test(String((e && e.message) || e))) {
      try { await _to("debugger.detach", chrome.debugger.detach({ tabId }), 3000); } catch {}
      await _to("debugger.attach", chrome.debugger.attach({ tabId }, "1.3"), 4000);
    } else {
      throw e;
    }
  }
  s = _dbg[tabId] = { attached: true, idleTimer: null, cursor: { x: 8, y: 8 } };
  _setupDbgEvents();
  if (typeof _brandTab === "function") _brandTab(tabId, true); // 1.9.1: the tab an agent drives shows the Dragon logo as its favicon
  // v3 Phase 3 — capture console / errors / network on this session (observability).
  try { await Promise.all([
    _cmd(tabId, "Runtime.enable"), _cmd(tabId, "Log.enable"),
    _cmd(tabId, "Network.enable", { maxTotalBufferSize: 1000000, maxResourceBufferSize: 500000 }),
    _cmd(tabId, "Accessibility.enable"), _cmd(tabId, "DOM.enable"),
    // Page domain → capture native JS dialogs (Page.javascriptDialogOpening). Without this a
    // window.confirm/alert/prompt is invisible to the DOM AND blocks the renderer → executeJs/
    // screenshot hang ("tab wedged"). (CASE 2026-07-14 Phase C)
    _cmd(tabId, "Page.enable"),
    // Make this tab behave as focused for the renderer even when its window is NOT the OS-frontmost
    // window. This lets trusted input land on a visible-but-unfocused tab (e.g. Chrome on a second
    // monitor while you work elsewhere) WITHOUT raising the window → no focus-steal. (CASE 2026-06-29)
    _cmd(tabId, "Emulation.setFocusEmulationEnabled", { enabled: true }),
  ]); } catch {}
  // 1.6.11: a re-attach drops page scripts added through CDP; permission emulation comes back.
  if (_permEmu[tabId]) { try { await _reapplyPermissionEmulation(tabId); } catch (_) {} }
  await _reapplyActiveViewport(tabId, { clearFirst: true });
  // R1a: a new debugger session starts from Chrome's defaults; a case still running gets its
  // conditions and sensors back (raw commands: this attach is still in flight).
  if (typeof _envReattached === "function") await _envReattached(tabId);
  _bumpDbg(tabId);
  return s;
}
function _bumpDbg(tabId) {
  const s = _dbg[tabId]; if (!s) return;
  clearTimeout(s.idleTimer);
  if (_rec[tabId]) return;
  // R1a: forced conditions live in this debugger session; an idle detach would drop them silently.
  if (typeof _envKeepsDebugger === "function" && _envKeepsDebugger(tabId)) return;
  s.idleTimer = setTimeout(() => {
    if (s.attached && !_rec[tabId]) { chrome.debugger.detach({ tabId }).catch(() => {}); s.attached = false; if (typeof _brandTab === "function") _brandTab(tabId, false); }
  }, DBG_IDLE_MS);
}
chrome.debugger.onDetach.addListener((src, reason) => { if (src && _dbg[src.tabId]) { _dbg[src.tabId].attached = false; if (typeof _brandTab === "function") _brandTab(src.tabId, false); } if (src && typeof _envDetached === "function") _envDetached(src.tabId, reason); });

// ── v3 Phase 3: per-tab console + network capture (via debugger domains) ─────
const _logs = {}; // tabId → [{type, text, t, ...}]
const _net = {};  // tabId → [{t, method?, url, status?, type, failed?, errorText?}]
const _pageErrors = {}; // tabId → uncaught exceptions and unhandled rejections only
const _networkLastNew = {}; // tabId → timestamp of the last non-persistent request start
const _dialogs = {}; // tabId → last terminal {message,type,risk,action,t}; native dialogs are handled immediately and never remain actionable.
const _dialogPolicy = {}; // tabId → {accept,promptText} — ONE-SHOT policy for the NEXT dialog. Set via {dialog:{accept}} BEFORE the click that triggers a confirm; applied the instant it opens (beats Chrome's background-tab dialog suppression, where a live handle() would race and miss).
const _dragInterceptWaiters = {}; // tabId → {finish}; one experimental CDP drag probe per tab
const _downloadWaiters = {}; // tabId → one bounded chrome.downloads lifecycle waiter
const _downloadWaitersById = {}; // chrome.downloads id → assigned tab waiter
const _reqMeta = {}; // tabId:requestId → request metadata (request ids are target-local)
let _lastDiagCursor = 0;
const _nextDiagCursor = () => (_lastDiagCursor = Math.max(_lastDiagCursor + 1, Date.now() * 1000));
const _pushCap = (m, tabId, ev) => { (m[tabId] = m[tabId] || []).push({ ...ev, cursor: ev.cursor || _nextDiagCursor() }); if (m[tabId].length > 200) m[tabId].shift(); };
let _dbgEventsBound = false;

function _downloadBasename(filename) {
  const parts = String(filename || "").replace(/\\/g, "/").split("/");
  return parts[parts.length - 1] || "";
}

function _claimDownloadWaiter(item) {
  const candidates = Object.values(_downloadWaiters)
    .filter((waiter) => waiter && waiter.pending && waiter.downloadId == null)
    .sort((a, b) => a.armedAt - b.armedAt);
  if (!candidates.length) return null;
  // DownloadItem does not expose its initiating tab in current Chrome. When a
  // future build supplies tabId, prefer it; otherwise downloads are paired with
  // the oldest armed waiter. A waiter is always installed before its trusted
  // trigger, so unrelated downloads outside an active arm are ignored.
  const waiter = item && item.tabId != null
    ? candidates.find((candidate) => candidate.tabId === item.tabId) || candidates[0]
    : candidates[0];
  waiter.downloadId = item.id;
  _downloadWaitersById[item.id] = waiter;
  return waiter;
}

// MV3 event listeners are registered at service-worker startup so a download
// event can wake the worker. The extension observes identity/state only; the
// Node bridge reads the completed absolute filename and owns copying, hashing,
// containment, artifact handles, and receipts.
chrome.downloads.onCreated.addListener((item) => {
  const waiter = _claimDownloadWaiter(item || {});
  if (waiter && typeof waiter.onCreated === "function") waiter.onCreated(item || {});
});
chrome.downloads.onChanged.addListener((delta) => {
  const waiter = delta && _downloadWaitersById[delta.id];
  if (waiter && typeof waiter.onChanged === "function") waiter.onChanged(delta);
});

function _setupDbgEvents() {
  if (_dbgEventsBound) return; _dbgEventsBound = true;
  chrome.debugger.onEvent.addListener((src, method, params) => {
    const tabId = src && src.tabId; if (tabId == null) return;
    try {
      // R1a: request rules, sensor batches, the out-of-page stream and the frame window's
      // screencast belong to the tab's environment controller (it never takes Page.fileChooserOpened).
      const envCtl = typeof _envCtl !== "undefined" ? _envCtl[tabId] : null;
      if (envCtl && envCtl.onEvent(method, params)) return;
      if (method === "Page.fileChooserOpened") {
        _noteFileChooser(tabId, params);
      } else if (method === "Input.dragIntercepted") {
        const waiter = _dragInterceptWaiters[tabId];
        if (waiter) waiter.finish(params && params.data);
      } else if (method === "Page.javascriptDialogOpening") {
        // AUTO-HANDLE every native dialog the instant it opens → it NEVER blocks the renderer (no
        // wedge; the trusted click that triggered it returns normally). Action priority:
        //   one-shot {dialog} policy  >  alert = accept  >  confirm/prompt/beforeunload = DISMISS (safe).
        const type = params.type || "alert";
        const message = params.message || "";
        const risk = classifyDialogRisk(type, message);
        const pol = _dialogPolicy[tabId]; let accept = false, promptText;
        if (pol) { accept = pol.accept !== false; promptText = pol.promptText; delete _dialogPolicy[tabId]; }
        else if (type === "alert") accept = true;
        else accept = false; // confirm/prompt/beforeunload default = dismiss
        try { chrome.debugger.sendCommand({ tabId }, "Page.handleJavaScriptDialog", { accept, ...(promptText != null ? { promptText } : {}) }); } catch {}
        _dialogs[tabId] = { message, type, risk, action: accept ? "accepted" : "dismissed", terminal: true, t: Date.now(),
          ...(accept && risk === "destructive" ? { audit: { kind: "destructive-dialog-accept", risk, t: Date.now() } } : {}) };
      } else if (method === "Runtime.consoleAPICalled") {
        const text = (params.args || []).map((a) => a.value ?? a.description ?? a.unserializableValue ?? "").join(" ");
        _pushCap(_logs, tabId, { type: params.type || "log", text: String(text).slice(0, 300), t: Date.now() });
      } else if (method === "Runtime.exceptionThrown") {
        const d = params.exceptionDetails || {};
        const text = String((d.exception && (d.exception.description || d.exception.value)) || d.text || "exception").slice(0, 300);
        _pushCap(_pageErrors, tabId, { type: /uncaught\s*\(in promise\)|promise/i.test(text) ? "unhandledrejection" : "uncaught", text, t: Date.now(), line: d.lineNumber });
      } else if (method === "Log.entryAdded") {
        const e = params.entry || {};
        if (e.level === "error" || e.level === "warning") _pushCap(_logs, tabId, { type: e.level, text: String(e.text || "").slice(0, 300), t: Date.now(), url: redactCapturedUrl(e.url, SECRET_FIELD_RE) });
      } else if (method === "Network.requestWillBeSent") {
        const rq = params.request || {};
        const key = tabId + ":" + params.requestId;
        const type = String(params.type || "");
        const persistent = type === "EventSource" || type === "WebSocket";
        _reqMeta[key] = { method: rq.method, url: redactCapturedUrl(rq.url, SECRET_FIELD_RE).slice(0, 200), type, persistent, startedAt: Date.now() };
        if (!persistent) _networkLastNew[tabId] = Date.now();
        const k = Object.keys(_reqMeta); if (k.length > 400) delete _reqMeta[k[0]];
      } else if (method === "Network.responseReceived") {
        const r = params.response || {};
        const key = tabId + ":" + params.requestId;
        const meta = _reqMeta[key] || {};
        _pushCap(_net, tabId, { t: Date.now(), method: meta.method, url: redactCapturedUrl(r.url, SECRET_FIELD_RE).slice(0, 200), status: r.status, type: params.type || meta.type });
        if (_reqMeta[key]) _reqMeta[key].responded = true;
      } else if (method === "Network.loadingFailed") {
        const key = tabId + ":" + params.requestId;
        const meta = _reqMeta[key] || {};
        _pushCap(_net, tabId, { t: Date.now(), failed: true, method: meta.method, url: meta.url, type: params.type, errorText: params.errorText, canceled: params.canceled });
        delete _reqMeta[key];
      } else if (method === "Network.loadingFinished") {
        delete _reqMeta[tabId + ":" + params.requestId];
      } else if (method === "Network.webSocketCreated") {
        // WebSockets are deliberately absent from _networkLastNew: a live socket is
        // persistent traffic, not work that can keep waitForNetworkIdle pending.
      } else if (method === "Page.screencastFrame") {
        // ACK first (must, or Chrome stops sending frames), then stream the frame
        // up to the bridge to write to disk. params.data = base64 JPEG (no prefix).
        try { chrome.debugger.sendCommand({ tabId }, "Page.screencastFrameAck", { sessionId: params.sessionId }); } catch {}
        const r = _rec[tabId];
        // meta = CSS viewport dims (innerWidth/Height), NOT the retina screencast metadata — the
        // post compositor normalises click coords (CSS px) by this. (CASE 2026-07-14 Phase E)
        // C2: an unsolicited screencast frame is re-attested exactly like a grabbed one, and is
        // dropped when an attestation is already in flight — the min-fps heartbeat (which attests
        // per frame too) still guarantees the floor, so no unverified byte is ever pushed.
        if (r && !r.stopped && !r.attestBusy) {
          r.attestBusy = true;
          const data = params.data;
          attestPrivacyMasks(tabId).then((live) => {
            r.attestBusy = false;
            if (_rec[tabId] !== r || r.stopped) return;
            if (!live.privacyMasked) { recordPrivacyMaskFailure(r, live.maskError); return; }
            _wsPush({ type: "recFrame", recId: r.recId, seq: r.seq, t: Date.now() - r.startedAt,
              data, privacyMasked: true,
              ...(r.seq === 0 ? { maskedRects: live.maskedRects } : {}),
              meta: r.seq === 0 ? { deviceWidth: r.vw, deviceHeight: r.vh } : undefined });
            r.seq++; r.lastFrameAt = Date.now();
          }, () => { r.attestBusy = false; });
        }
      }
    } catch {}
  });
}
async function _cmd(tabId, m, p) { return _to(m, chrome.debugger.sendCommand({ tabId }, m, p || {}), 5000); }
// P1 (2026-06-27 CASE): a wedged chrome.debugger session makes Input.* time out (trusted
// mouse/key dead) while executeScript still works — the exact failure that looked like
// "trustedClick just hangs / times out". Auto-recover: force-detach + drop our stale
// attached state + reattach the tab ONCE, then retry. Callers self-heal instead of bubbling
// a confusing timeout. (Manual equivalent = the resetDebugger RPC; this automates it inline.)
function _resetTab(tabId) {
  const inflight = _dbgResets.get(tabId);
  if (inflight) return inflight;
  const reset = (async () => {
    const attaching = _dbgAttaching.get(tabId); // never detach under an attach still in flight
    if (attaching) { try { await attaching; } catch (_) {} }
    try { await _to("debugger.detach", chrome.debugger.detach({ tabId }), 3000); }
    catch (e) { if (!/not attached/i.test(String((e && e.message) || e))) { try { chrome.debugger.detach({ tabId }).catch(() => {}); } catch {} } }
    if (_dbg[tabId]) { try { clearTimeout(_dbg[tabId].idleTimer); } catch {} delete _dbg[tabId]; }
    await _nap(150);
    await _ensureDbgSession(tabId);
  })();
  const tracked = reset.finally(() => { if (_dbgResets.get(tabId) === tracked) _dbgResets.delete(tabId); });
  _dbgResets.set(tabId, tracked);
  return tracked;
}
async function _cmdRetry(tabId, m, p) {
  try { return await _cmd(tabId, m, p); }
  catch (e) {
    if (!/timed out/i.test(String((e && e.message) || e))) throw e; // only self-heal on timeout (= wedged session)
    await _resetTab(tabId);
    // A wedged Input.* on a fully occluded/minimized window won't recover from reattach alone (the
    // renderer compositor isn't ticking). NO-STEAL policy (2026-07-13): never raise the user's window.
    // Instead un-minimize the tab's window WITHOUT focusing it, then retry once.
    if (/^Input\./.test(m)) {
      try {
        const t = await chrome.tabs.get(tabId);
        if (t) {
          if (_isOwnSessionWindow(t.windowId)) await _nudgeVisibleNoFocus(t.windowId); // background session window: never raise (no-steal)
          else if (!_focusPolicyNever) await _foreground(tabId, { forceWindow: true }); // 1.9.1: never raise the user's window under focusPolicy never                        // the USER's own tab the agent is driving → foreground it automatically (no manual steal:true needed)
        }
      } catch (_) {}
    }
    try { return await _cmd(tabId, m, p); } // retry once on a fresh session
    catch (e2) {
      // Still wedged → window genuinely occluded (behind a maximized window). Surface a DISTINCT error
      // so the bridge transparently re-routes this op to Lane B (anti-occlusion, no focus-steal)
      // instead of raising the window. This is the hybrid no-steal fallback (CASE 2026-07-13).
      if (/^Input\./.test(m) && /timed out/i.test(String((e2 && e2.message) || e2))) {
        const occ = new Error("DRAGON_OCCLUDED: trusted input timed out — the session's background Dragon window is fully occluded/compositor-paused (" + m + "). NO focus was stolen. Last resort: bring that window into view (it's a background window on this profile), or rerun the op on Lane B ({lane:'B'}).");
        occ.code = "DRAGON_OCCLUDED"; throw occ;
      }
      throw e2;
    }
  }
}
// CDP Input.dispatchMouseEvent/KeyEvent HANGS (→ 5s timeout) when the target tab's
// window is not focused / not the active tab (renderer compositor doesn't tick for an
// occluded/background view, so the input is never acknowledged). executeScript + captureTab
// still work because they don't need the renderer to process input. Fix: make the tab the
// active tab AND focus its window before any trusted input. (Root cause found 2026-06-19.)
async function _foreground(tabId, opts) {
  opts = opts || {};
  try {
    const t = await _to("tabs.get", chrome.tabs.get(tabId), 2000);
    if (!t) return;
    const ownWin = _isOwnSessionWindow(t.windowId);   // tab lives in a dedicated background Dragon window?
    // Activate the tab WITHIN its window so a sibling tab doesn't occlude it. WHEN is this safe?
    //   • own Dragon window  → the user isn't looking at it → activation is INVISIBLE → always safe.
    //   • user's window + no-steal (default) → switching the active tab IS the focus-steal → DON'T.
    //   • legacy steal mode / opts.allowActivate → activate regardless.
    // (Root-cause fix 2026-07-13: pre-upgrade this always activated → the user's visible tab jumped.)
    if (t.active !== true && (ownWin || opts.allowActivate || _noFocusSteal === false)) {
      await chrome.tabs.update(tabId, { active: true });
    }
    // Raise the WINDOW to the OS front ONLY in legacy steal mode / forced. Default no-steal NEVER
    // raises — a background/unfocused window takes trusted input via Emulation.setFocusEmulationEnabled
    // (set in ensureDbg) without stealing focus (empirically verified 2026-07-13: click lands, frontmost
    // app unchanged). Occluded-compositor edge is handled by _cmdRetry (nudge → Lane-B fallback).
    if ((opts.forceWindow || _noFocusSteal === false) && t.windowId != null) {
      const w = await _to("win.get", chrome.windows.get(t.windowId), 1500).catch(() => null);
      if (!w || w.focused !== true) { await chrome.windows.update(t.windowId, { focused: true }); await _nap(70); }
    }
  } catch (_) {}
}
// Un-minimize / nudge a window visible WITHOUT focusing it (focused:false = no steal), so its
// compositor ticks and CDP Input can land. Cannot un-occlude a window hidden behind a maximized
// user window → in that case the caller (bridge) falls back to Lane B. (CASE 2026-07-13)
async function _nudgeVisibleNoFocus(windowId) {
  try {
    const w = await chrome.windows.get(windowId);
    if (w && w.state === "minimized") await chrome.windows.update(windowId, { state: "normal", focused: false });
  } catch (_) {}
}
// Native JS dialog handling (Phase C) — read + accept/dismiss confirm/alert/prompt. A native dialog
// blocks the renderer, so executeJs/reads short-circuit with __nativeDialog instead of hanging.
function _pendingDialog(tabId) { return _dialogs[tabId] || null; }
async function armDialog(tabId, accept, promptText) {
  // Native dialogs are auto-handled the instant they open, so this ARMS a one-shot policy for the
  // NEXT dialog on this tab. Put {dialog:{accept:true}} BEFORE the click that opens the confirm.
  _dialogPolicy[tabId] = { accept: accept !== false, promptText: promptText != null ? String(promptText) : undefined };
  return { ok: true, armed: true, accept: accept !== false, lastDialog: _dialogs[tabId] || null, risk: _dialogs[tabId] && _dialogs[tabId].risk,
    note: "armed one-shot policy for the NEXT native dialog on this tab. Unarmed default: alert = OK; confirm/prompt/beforeunload = Cancel." };
}
async function handleDialog(tabId) {
  const lastDialog = _dialogs[tabId] || null;
  return { ok: false, code: "NO_DIALOG", risk: lastDialog && lastDialog.risk, lastDialog };
}
async function _mouse(tabId, type, x, y, o) {
  o = o || {};
  await _cmdRetry(tabId, "Input.dispatchMouseEvent", { type, x: Math.round(x), y: Math.round(y),
    button: o.button || "none", buttons: o.buttons || 0, clickCount: o.clickCount || 0,
    modifiers: Number(o.modifiers) || 0 });
  const s = _dbg[tabId]; if (s) { s.cursor = { x, y }; if (type === "mousePressed") s.lastPress = { x, y, at: Date.now() }; }
  // action track: ground-truth cursor path + click timing for the post compositor
  const r = _rec[tabId];
  if (r) _wsPush({ type: "recEvent", recId: r.recId, ev: { t: Date.now() - r.startedAt,
    kind: type === "mousePressed" ? "down" : type === "mouseReleased" ? "up" : "move",
    x: Math.round(x), y: Math.round(y) } });
}
const _ease = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

// B3 FIDELITY START
// This block is entered only when callers supplied `fidelity`. Every mutation
// remains a trusted CDP Input.dispatchMouseEvent / Input.dispatchKeyEvent /
// Input.insertText command; the literal no-fidelity branches below are intact.
function _normaliseFidelity(value) {
  return value == null ? null : DragonFidelity.normaliseFidelity(value);
}
async function _fidelityMove(tabId, x, y, spec) {
  const state = await ensureDbg(tabId);
  const from = state.cursor || { x, y: Math.max(0, y - 100) };
  const distance = Math.hypot(x - from.x, y - from.y);
  const count = Math.max(3, Math.min(Math.round(distance / 22) + 3, 26));
  const schedule = DragonFidelity.makeSchedule(spec, count);
  for (const point of schedule) {
    const arc = spec.trajectory === "arc" ? Math.sin(Math.PI * point.t) * Math.min(24, distance * 0.08) : 0;
    await _mouse(tabId, "mouseMoved",
      from.x + (x - from.x) * point.t + point.jitterX,
      from.y + (y - from.y) * point.t + point.jitterY - arc);
    if (point.delayMs) await _nap(point.delayMs);
  }
}
async function _fidelityWheel(tabId, payload, spec) {
  const cadence = spec && spec.wheelCadence;
  if (!cadence) return _cmdRetry(tabId, "Input.dispatchMouseEvent", payload);
  const steps = cadence.steps;
  for (let index = 0; index < steps; index++) {
    await _cmdRetry(tabId, "Input.dispatchMouseEvent", {
      ...payload,
      deltaX: payload.deltaX / steps,
      deltaY: payload.deltaY / steps,
    });
    if (index + 1 < steps && cadence.stepMs) await _nap(cadence.stepMs);
  }
}
async function _fidelityInsertText(tabId, text, spec, modifiers) {
  const cadence = spec && spec.typingCadence;
  if (!cadence) return _cmdRetry(tabId, "Input.insertText", { text: String(text) });
  const schedule = DragonFidelity.makeSchedule(spec, Math.max(1, String(text).length));
  for (let index = 0; index < String(text).length; index++) {
    const character = String(text)[index];
    await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", text: modifiers ? undefined : character, key: character, modifiers: modifiers || undefined });
    await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", key: character, modifiers: modifiers || undefined });
    if (schedule[index] && schedule[index].delayMs) await _nap(schedule[index].delayMs);
  }
}
// B3 FIDELITY END

async function humanMove(tabId, x, y, o) {
  o = o || {}; const s = await ensureDbg(tabId);
  const from = s.cursor || { x, y: Math.max(0, y - 100) };
  const dist = Math.hypot(x - from.x, y - from.y);
  const steps = Math.max(3, Math.min(Math.round(dist / 22) + 3, 26));
  for (let i = 1; i <= steps; i++) {
    const t = _ease(i / steps), j = i < steps ? (Math.random() - 0.5) * 1.5 : 0;
    await _mouse(tabId, "mouseMoved", from.x + (x - from.x) * t + j, from.y + (y - from.y) * t + j);
    await _nap(o.slow ? 8 + Math.random() * 12 : 2 + Math.random() * 4);
  }
}
async function _pointOf(tabId, selector, nth) {
  const inj = await chrome.scripting.executeScript({ target: { tabId },
    func: (sel, n) => { const els = document.querySelectorAll(sel); const el = els[n || 0];
      if (!el) return { ok: false, matched: els.length };
      el.scrollIntoView({ block: "center", inline: "center" });
      const r = el.getBoundingClientRect();
      return { ok: r.width > 0 && r.height > 0, matched: els.length, x: r.left + r.width / 2, y: r.top + r.height / 2 }; },
    args: [String(selector), Number(nth) || 0] });
  return (inj && inj[0] && inj[0].result) || { ok: false };
}
// Multi-click (1.6.11). A double or triple click is the browser's own sequence: press/release
// pairs whose clickCount climbs 1, 2(, 3), so the page gets click detail=1, click detail=2 and
// dblclick (detail=3 for a triple). Two separate single clicks never make a dblclick: Chrome takes
// the count from the event, not from the timing, so the count has to be asked for.
async function _tapXY(tabId, x, y, clickCount, o) {
  await _foreground(tabId);
  const hold = Math.min(Math.max(Number(o && o.hold) || 0, 0), 3000);
  const point = { x: Math.round(x), y: Math.round(y), id: 0, radiusX: 1, radiusY: 1, force: 1 };
  const r = _rec[tabId];
  for (let n = 1; n <= clickCount; n++) {
    if (n > 1) await _nap(90 + Math.random() * 40);
    let touching = false;
    try {
      await _cmdRetry(tabId, "Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [point] });
      touching = true;
      if (r) _wsPush({ type: "recEvent", recId: r.recId, ev: { t: Date.now() - r.startedAt, kind: "down", x: point.x, y: point.y } });
      await _nap(hold || (35 + Math.random() * 45));
      await _cmdRetry(tabId, "Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
      touching = false;
      if (r) _wsPush({ type: "recEvent", recId: r.recId, ev: { t: Date.now() - r.startedAt, kind: "up", x: point.x, y: point.y } });
    } finally {
      if (touching) { try { await _cmdRetry(tabId, "Input.dispatchTouchEvent", { type: "touchCancel", touchPoints: [] }); } catch (_) {} }
    }
  }
  const dbg = _dbg[tabId]; if (dbg) { dbg.cursor = { x, y }; dbg.lastPress = { x, y, at: Date.now() }; }
  _bumpDbg(tabId);
  return { ok: true, x: point.x, y: point.y, trusted: true, input: "touch", button: "left",
    ...(clickCount > 1 ? { clickCount } : {}), ...(hold ? { hold } : {}) };
}

function _clickCountOf(o) {
  const raw = o && o.clickCount;
  if (raw == null) return 1;
  // a number, or its digits as a string; true/false/"two" are refused, never coerced
  const n = typeof raw === "number" ? raw : typeof raw === "string" && /^\s*\d+\s*$/.test(raw) ? Number(raw) : NaN;
  return Number.isInteger(n) && n >= 1 && n <= 3 ? n : null;
}

async function trustedClickXY(tabId, x, y, o) {
  o = o || {};
  const clickCount = _clickCountOf(o);
  if (clickCount == null) return { ok: false, code: "CLICK_COUNT_INVALID", clickCount: o.clickCount,
    hint: "clickCount is 1 (default), 2 (double-click) or 3 (triple-click)" };
  await ensureDbg(tabId);
  const fidelity = _normaliseFidelity(o.fidelity);
    // 1.6.11: middle is a real middle click (auxclick); any other name is refused instead of
  // silently becoming a left click.
  const _BUTTON_BITS = { left: 1, right: 2, middle: 4 };
  const button = o.button == null || o.button === "" ? "left"
    : typeof o.button === "number" ? ({ 0: "left", 1: "middle", 2: "right" })[o.button] || String(o.button) : String(o.button);
  if (!_BUTTON_BITS[button]) return { ok: false, code: "CLICK_BUTTON_INVALID", button: o.button,
    hint: "button is left (default), right or middle" };
  const modifiers = _modifierMask(o.modifiers);
  const downButtons = _BUTTON_BITS[button];
  // 1.6.11: in a mobile viewport a left click is a real tap — touch events and the browser's own
  // click, as the emulated phone is used (it was mouse events before). input:"mouse" keeps the
  // mouse path; input:"touch" outside a mobile viewport is refused (touch is off on desktop).
  if (o.input != null && o.input !== "touch" && o.input !== "mouse") return { ok: false, code: "CLICK_INPUT_INVALID", input: o.input,
    hint: 'input is "touch" or "mouse"' };
  const mobileTouch = !!_mobileTouch[tabId] && _mobileTouch[tabId] === _dbg[tabId];
  if (o.input === "touch" && !mobileTouch) return { ok: false, code: "TOUCH_NEEDS_MOBILE_VIEWPORT",
    hint: "set {viewport:{w,h,mobile:true}} first; a desktop page has touch turned off" };
  if (button === "left" && o.input !== "mouse" && mobileTouch) return _tapXY(tabId, x, y, clickCount, o);
  const fast = await _decideFast(tabId, o);
  await _foreground(tabId);
  // Cinematic recording: when a recording is active AND the cursor overlay is on, glide the VISIBLE
  // cursor onto the target first (CSS-animated) and let the capture frames catch it arriving on the
  // element, then click. The overlay is a DOM node in page space → always pixel-synced with the live
  // layout (no post-reconstruction, no aspect/scale drift, no desync when the page re-lays-out).
  if (_rec[tabId] && _overlay[tabId] && o.glide !== false) {
    await _overlayPing(tabId, x, y, false);
    await _nap(o.glideMs || 590);
  }
    // Each press/release pair carries its own clickCount (1, 2, 3): the page sees exactly the
  // sequence a person's double or triple click makes. clickCount 1 is the unchanged single click.
  if (fidelity) {
    await _fidelityMove(tabId, x, y, fidelity);
    if (fidelity.dwellMs) await _nap(fidelity.dwellMs);
    for (let n = 1; n <= clickCount; n++) {
      if (n > 1) await _nap(60 + Math.random() * 40);
      await _mouse(tabId, "mousePressed", x, y, { button, buttons: downButtons, clickCount: n, modifiers });
      await _mouse(tabId, "mouseReleased", x, y, { button, buttons: 0, clickCount: n, modifiers });
    }
  } else if (fast) {
    // collapsed path: position + press + release (3 CDP dispatches, no eased 26-step humanMove)
    await _mouse(tabId, "mouseMoved", x, y, { modifiers });
    for (let n = 1; n <= clickCount; n++) {
      await _mouse(tabId, "mousePressed", x, y, { button, buttons: downButtons, clickCount: n, modifiers });
      await _mouse(tabId, "mouseReleased", x, y, { button, buttons: 0, clickCount: n, modifiers });
    }
  } else {
    await humanMove(tabId, x, y, o);
    await _nap(20 + Math.random() * 40);
    for (let n = 1; n <= clickCount; n++) {
      if (n > 1) await _nap(60 + Math.random() * 50);
      await _mouse(tabId, "mousePressed", x, y, { button, buttons: downButtons, clickCount: n, modifiers });
      await _nap(25 + Math.random() * 55);
      await _mouse(tabId, "mouseReleased", x, y, { button, buttons: 0, clickCount: n, modifiers });
    }
  }
  if (_overlay[tabId]) await _overlayPing(tabId, x, y, true);
  _bumpDbg(tabId);
  return { ok: true, x: Math.round(x), y: Math.round(y), trusted: true, fast, button, modifiers, ...(clickCount > 1 ? { clickCount } : {}) };
}
async function trustedClickSelector(tabId, selector, nth, o) {
  await ensureDbg(tabId);
  const p = await _pointOf(tabId, selector, nth);
  // A typed, retryable miss — not INTERNAL: a selector that matches nothing (yet) or
  // only zero-size boxes is the page's state, not a Dragon bug.
  if (!p.ok) return (p.matched || 0) > 0
    ? { ok: false, matched: p.matched, code: "CLICK_TARGET_NOT_VISIBLE",
      hint: "selector matched " + p.matched + " element(s) but the target has no visible box; wait for it to render or open its container first" }
    : { ok: false, matched: 0, code: "CLICK_TARGET_NOT_FOUND",
      hint: "selector matched nothing; re-perceive the page or {waitFor:{selector}} before clicking" };
  await _nap(120);
  return trustedClickXY(tabId, p.x, p.y, o);
}
const _KEYMAP = {
  Enter: { code: "Enter", vk: 13 }, Tab: { code: "Tab", vk: 9 }, Escape: { code: "Escape", vk: 27 },
  Backspace: { code: "Backspace", vk: 8 }, Delete: { code: "Delete", vk: 46 },
  ArrowDown: { code: "ArrowDown", vk: 40 }, ArrowUp: { code: "ArrowUp", vk: 38 },
  ArrowRight: { code: "ArrowRight", vk: 39 }, ArrowLeft: { code: "ArrowLeft", vk: 37 },
  // 1.6.11: these were typed as their own names ("F2", "End") or failed INTERNAL (Home, PageUp,
  // PageDown, Insert); F2 is how a data grid opens a cell editor.
  Home: { code: "Home", vk: 36 }, End: { code: "End", vk: 35 }, PageUp: { code: "PageUp", vk: 33 },
  PageDown: { code: "PageDown", vk: 34 }, Insert: { code: "Insert", vk: 45 },
  F1: { code: "F1", vk: 112 }, F2: { code: "F2", vk: 113 }, F3: { code: "F3", vk: 114 }, F4: { code: "F4", vk: 115 },
  F5: { code: "F5", vk: 116 }, F6: { code: "F6", vk: 117 }, F7: { code: "F7", vk: 118 }, F8: { code: "F8", vk: 119 },
  F9: { code: "F9", vk: 120 }, F10: { code: "F10", vk: 121 }, F11: { code: "F11", vk: 122 }, F12: { code: "F12", vk: 123 },
};
// Spellings people use for the same keys; "Space" is the space bar (key " ", code Space).
const _KEY_ALIASES = Object.freeze({ Esc: "Escape", Return: "Enter", Space: " ", Spacebar: " ", Del: "Delete",
  Up: "ArrowUp", Down: "ArrowDown", Left: "ArrowLeft", Right: "ArrowRight" });
function _canonicalKey(keyName) {
  const k = String(keyName == null ? "" : keyName);
  return Object.prototype.hasOwnProperty.call(_KEY_ALIASES, k) ? _KEY_ALIASES[k] : k;
}
// A multi-character name Dragon does not know is refused, never typed as text.
function _isUnknownNamedKey(keyName) {
  const k = String(keyName == null ? "" : keyName);
  if (!k) return true;
  if (Array.from(k).length === 1) return false;
  return !_KEYMAP[k] && !["Alt", "Ctrl", "Control", "Meta", "Shift"].includes(k);
}
// CDP modifier bitmask: Alt=1, Control=2, Meta=4, Shift=8. Resolve once per
// service-worker lifetime so every select-all path agrees on the platform.
const _PLATFORM_NAME = String(
  (typeof navigator !== "undefined" && navigator.userAgentData && navigator.userAgentData.platform) ||
  (typeof navigator !== "undefined" && navigator.platform) || ""
).toLowerCase();
const _SELECT_ALL_MODIFIER = /mac|darwin/.test(_PLATFORM_NAME) ? 4 : 2;
const _MODIFIER_BITS = Object.freeze({ Alt: 1, Ctrl: 2, Control: 2, Meta: 4, Shift: 8 });
const _MOD_ALIAS = "Mod";
function _modifierNames(value) {
  if (value == null || value === false) return [];
  if (typeof value === "number") return Object.entries({ Alt: 1, Ctrl: 2, Meta: 4, Shift: 8 }).filter(([, bit]) => value & bit).map(([name]) => name);
  const values = Array.isArray(value) ? value : String(value).split(/[+,]/);
  return values.map((raw) => {
    const token = String(raw).trim();
    if (token.toLowerCase() === _MOD_ALIAS.toLowerCase()) return _SELECT_ALL_MODIFIER === 4 ? "Meta" : "Ctrl";
    if (/^(control|ctrl)$/i.test(token)) return "Ctrl";
    if (/^(command|cmd|meta)$/i.test(token)) return "Meta";
    if (/^(option|alt)$/i.test(token)) return "Alt";
    if (/^shift$/i.test(token)) return "Shift";
    return token;
  }).filter(Boolean);
}
function _modifierMask(value) {
  if (typeof value === "number" && Number.isFinite(value)) return Math.max(0, Math.round(value));
  return _modifierNames(value).reduce((mask, name) => mask | (_MODIFIER_BITS[name] || 0), 0);
}

// Browser-runtime mirror of taxonomy.cjs#CHORD_BLACKLIST. Keep normalized
// matching here because an MV3 package cannot require the bridge's CommonJS file.
const _BLOCKED_CHORD_MAIN = Object.freeze(new Set(["Q", "W", "N", "T"]));
function _parseChord(chordSpec) {
  const raw = Array.isArray(chordSpec && chordSpec.keys) ? chordSpec.keys : String(chordSpec && chordSpec.chord || "").split("+");
  const tokens = raw.map((v) => String(v).trim()).filter(Boolean);
  const modifiers = [], mains = [];
  for (const token of tokens) {
    const resolved = _modifierNames(token)[0];
    if (_MODIFIER_BITS[resolved]) modifiers.push(resolved); else mains.push(token.length === 1 ? token.toUpperCase() : token);
  }
  if (mains.length !== 1) return { ok: false, code: "BAD_REQUEST", error: "chord requires modifiers and exactly one main key" };
  const main = mains[0], normalized = [...modifiers, main].join("+");
  const blocked = modifiers.some((m) => m === "Ctrl" || m === "Meta") && _BLOCKED_CHORD_MAIN.has(String(main).toUpperCase());
  return { ok: true, modifiers, main, normalized, blocked };
}
function _keyDescriptor(keyName, modifiers) {
  const modifier = { Alt: { code: "AltLeft", vk: 18 }, Ctrl: { code: "ControlLeft", vk: 17 }, Meta: { code: "MetaLeft", vk: 91 }, Shift: { code: "ShiftLeft", vk: 16 } }[keyName];
  const mapped = modifier || _KEYMAP[keyName]; let base;
  if (mapped) base = { code: mapped.code, key: keyName === "Ctrl" ? "Control" : keyName, windowsVirtualKeyCode: mapped.vk, nativeVirtualKeyCode: mapped.vk };
    else if (/^[a-zA-Z]$/.test(keyName)) { const up = keyName.toUpperCase(); base = { code: "Key" + up, key: keyName, windowsVirtualKeyCode: up.charCodeAt(0), nativeVirtualKeyCode: up.charCodeAt(0) }; }
  else if (/^[0-9]$/.test(keyName)) base = { code: "Digit" + keyName, key: keyName, windowsVirtualKeyCode: 48 + Number(keyName), nativeVirtualKeyCode: 48 + Number(keyName) };
  else if (keyName === " ") base = { code: "Space", key: " ", windowsVirtualKeyCode: 32, nativeVirtualKeyCode: 32 };
  else base = { key: keyName, code: keyName };
  if (modifiers) base.modifiers = modifiers;
  return base;
}

async function withModifiers(tabId, mods, fn) {
  const names = [...new Set(_modifierNames(mods))], held = []; let mask = 0;
  try {
    for (const name of names) { mask |= _MODIFIER_BITS[name] || 0; held.push(name);
      await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "rawKeyDown", ..._keyDescriptor(name, mask) }); }
    return await fn(mask);
  } finally {
    for (let i = held.length - 1; i >= 0; i--) { const name = held[i]; mask &= ~(_MODIFIER_BITS[name] || 0);
      try { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ..._keyDescriptor(name, mask) }); } catch (_) {} }
  }
}

async function trustedChord(tabId, chordSpec) {
  const parsed = _parseChord(chordSpec || {});
  // CHORD_BLACKLISTED must be decided before ensureDbg/foreground and before the
  // first dispatchKeyEvent/_cmdRetry call: a deny sends zero keys.
    if (!parsed.ok) return parsed;
  if (_isUnknownNamedKey(_canonicalKey(parsed.main))) return { ok: false, code: "KEY_UNKNOWN", key: parsed.main,
    hint: "the chord's main key is not a key name Dragon knows; see {key} in help" };
  parsed.main = _canonicalKey(parsed.main);
  if (parsed.blocked) return { ok: false, code: "CHORD_BLACKLISTED", retryable: false, safeToRetry: true,
    suggestedAction: "use the dedicated closeTab or navigation RPC instead", chord: parsed.normalized };
  await ensureDbg(tabId); await _foreground(tabId);
  await withModifiers(tabId, parsed.modifiers, async (mask) => {
    const main = _keyDescriptor(parsed.main, mask); let mainMayBeDown = false;
    // 1.8.1: the main key types its character when it makes one (Enter, Shift+Enter, Alt+Enter, Space), so the
    // browser's own action for it runs: implicit form submission, a new line. A letter or digit in a chord types nothing.
    const text = DragonKeyText.keyText(parsed.main, mask, { shortcut: true });
    try {
      mainMayBeDown = true;
      await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", ...main, ...(text === undefined ? {} : { text }) });
    } finally {
      if (mainMayBeDown) try { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...main }); } catch (_) {}
    }
  });
  _bumpDbg(tabId);
  return { ok: true, chord: parsed.normalized, platform: _PLATFORM_NAME || "unknown", modifiers: _modifierMask(parsed.modifiers), trusted: true };
}
async function trustedKey(tabId, keyName, modifiers) {
  const key = _canonicalKey(keyName);
  if (_isUnknownNamedKey(key)) return { ok: false, code: "KEY_UNKNOWN", key: keyName,
    hint: "named keys: Enter Tab Escape Backspace Delete Insert Home End PageUp PageDown ArrowUp/Down/Left/Right F1-F12 Space; text goes through {type}" };
  await ensureDbg(tabId); await _foreground(tabId);
  await withModifiers(tabId, modifiers, async (mask) => {
    const base = _keyDescriptor(key, mask);
    // 1.8.1: the key down carries the character the key types (a lone character with no modifier, as before; Enter
    // as "\r", also under Shift or Alt), so the browser runs its own action for it: Enter submits the form, Shift+Enter
    // adds a line. Without text Chrome sends no keypress and only the page's keydown listeners ran.
    const text = DragonKeyText.keyText(key, mask);
    try { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", ...base, ...(text === undefined ? {} : { text }) }); }
    finally { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...base }); }
  });
  const r = _rec[tabId];
  // C2 — a printable keystroke IS the typed text, so the recording keeps only the
  // navigation keys verbatim; everything else is redacted before it leaves the page.
  const recordedKey = DragonRedaction.redactRecordingKey(keyName);
  if (r) _wsPush({ type: "recEvent", recId: r.recId, ev: { t: Date.now() - r.startedAt, kind: "key",
    key: recordedKey, ...(recordedKey === keyName ? {} : { redacted: true }) } });
  return { ok: true, key: keyName };
}

const _CONTEXT_MENU_SELECTOR = '[role="menu"],[role="listbox"],[data-radix-menu-content],.context-menu,[data-context-menu]';
const _CONTEXT_ITEM_SELECTOR = '[role="menuitem"],[role="menuitemradio"],[role="menuitemcheckbox"],[role="option"],[cmdk-item],[data-menu-item]';

async function _resolvePointerTarget(tabId, spec) {
  spec = spec || {};
  const target = spec.target && typeof spec.target === "object" ? { ...spec, ...spec.target } : spec;
  if (target.text != null) {
    const found = await _findByText(tabId, target.text, { exact: target.exact });
    if (!found.ok) return { ok: false, matched: found.matched || 0, code: "TARGET_NOT_FOUND" };
    if (found.disabled) return { ok: false, disabled: true, code: "TARGET_DISABLED", matched: found.matched };
    if (found.covered) return { ok: false, covered: true, coveredBy: found.coveredBy, code: "TARGET_COVERED" };
    return { ok: true, x: found.x, y: found.y, resolved: { kind: "text", value: String(target.text) } };
  }
  if (target.selector != null) {
    const point = await _pointOf(tabId, target.selector, target.nth);
    if (!point.ok) return { ok: false, matched: point.matched || 0, code: "TARGET_NOT_FOUND" };
    const inspected = await chrome.scripting.executeScript({ target: { tabId }, func: (selector, nth, x, y) => {
      let el = null; try { el = document.querySelectorAll(selector)[nth || 0]; } catch (_) {}
      if (!el) return { ok: false, code: "TARGET_NOT_FOUND" };
      const disabled = !!(el.disabled || el.getAttribute("aria-disabled") === "true" || el.closest('[disabled],[aria-disabled="true"]') || getComputedStyle(el).pointerEvents === "none");
      const top = document.elementFromPoint(x, y);
      const exposed = !!(top && (top === el || el.contains(top) || top.contains(el)));
      return { ok: !disabled && exposed, disabled, covered: !exposed,
        coveredBy: top ? top.tagName.toLowerCase() + (top.id ? "#" + top.id : "") : null,
        inCrossOriginFrame: el.tagName === "IFRAME" && (() => { try { return !el.contentDocument; } catch (_) { return true; } })() };
    }, args: [String(target.selector), Number(target.nth) || 0, point.x, point.y] });
    const status = inspected && inspected[0] && inspected[0].result;
    if (!status || !status.ok) return { ...(status || { ok: false }), code: status && status.disabled ? "TARGET_DISABLED" : "TARGET_COVERED" };
    return { ok: true, x: point.x, y: point.y, inCrossOriginFrame: !!status.inCrossOriginFrame,
      resolved: { kind: "selector", value: String(target.selector), nth: Number(target.nth) || 0 } };
  }
  const xy = Array.isArray(target.xy) ? target.xy : [target.x, target.y];
  if (!Number.isFinite(Number(xy[0])) || !Number.isFinite(Number(xy[1]))) return { ok: false, code: "TARGET_NOT_FOUND", error: "target requires selector, text, or x,y" };
  const x = Number(xy[0]), y = Number(xy[1]);
  const inspected = await chrome.scripting.executeScript({ target: { tabId }, func: (px, py) => {
    const el = document.elementFromPoint(px, py); if (!el) return { ok: false };
    let inCrossOriginFrame = false;
    if (el.tagName === "IFRAME") { try { inCrossOriginFrame = !el.contentDocument; } catch (_) { inCrossOriginFrame = true; } }
    return { ok: true, inCrossOriginFrame };
  }, args: [x, y] });
  const status = inspected && inspected[0] && inspected[0].result;
  if (!status || !status.ok) return { ok: false, code: "TARGET_NOT_FOUND" };
  return { ok: true, x, y, inCrossOriginFrame: !!status.inCrossOriginFrame, resolved: { kind: "xy", value: Math.round(x) + "," + Math.round(y) } };
}

async function _contextBaseline(tabId) {
  const injected = await chrome.scripting.executeScript({ target: { tabId }, func: (menuSelector) => {
    const collect = (root, selector, out) => {
      try { for (const el of root.querySelectorAll(selector)) out.push(el); } catch (_) {}
      try { for (const el of root.querySelectorAll("*")) if (el.shadowRoot) collect(el.shadowRoot, selector, out); } catch (_) {}
      try { for (const frame of root.querySelectorAll("iframe,frame")) if (frame.contentDocument) collect(frame.contentDocument, selector, out); } catch (_) {}
      return out;
    };
    const visible = (el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.display !== "none" && cs.visibility !== "hidden" && cs.opacity !== "0"; };
    const previous = globalThis.__dragonP1ContextState;
    if (previous && previous.listener) try { document.removeEventListener("contextmenu", previous.listener, true); } catch (_) {}
    const nodes = collect(document, menuSelector, []), visibleBefore = new WeakMap();
    for (const node of nodes) visibleBefore.set(node, visible(node));
    const state = { baseline: new Set(nodes), visibleBefore, fired: false, preventDefaulted: null, currentMenu: null };
    state.listener = (event) => { state.fired = true; queueMicrotask(() => { state.preventDefaulted = !!event.defaultPrevented; }); };
    document.addEventListener("contextmenu", state.listener, true);
    globalThis.__dragonP1ContextState = state;
    return { count: nodes.length, visible: nodes.filter(visible).length };
  }, args: [_CONTEXT_MENU_SELECTOR] });
  return (injected && injected[0] && injected[0].result) || { count: 0, visible: 0 };
}

async function _contextProbe(tabId) {
  const injected = await chrome.scripting.executeScript({ target: { tabId }, func: (menuSelector, itemSelector) => {
    const collect = (root, selector, out) => {
      try { for (const el of root.querySelectorAll(selector)) out.push(el); } catch (_) {}
      try { for (const el of root.querySelectorAll("*")) if (el.shadowRoot) collect(el.shadowRoot, selector, out); } catch (_) {}
      try { for (const frame of root.querySelectorAll("iframe,frame")) if (frame.contentDocument) collect(frame.contentDocument, selector, out); } catch (_) {}
      return out;
    };
    const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
    const visible = (el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.display !== "none" && cs.visibility !== "hidden" && cs.opacity !== "0"; };
    const exposedPoint = (target) => {
      const r = target.getBoundingClientRect();
      const points = [[.5,.5],[.5,.28],[.5,.72],[.22,.5],[.78,.5]];
      const root = target.getRootNode(), view = target.ownerDocument.defaultView;
      let ox = 0, oy = 0, cursor = view;
      try { while (cursor && cursor !== cursor.parent) { const frame = cursor.frameElement, fr = frame.getBoundingClientRect(); ox += fr.left; oy += fr.top; cursor = cursor.parent; } } catch (_) {}
      for (const [fx, fy] of points) {
        const x = r.left + r.width * fx, y = r.top + r.height * fy;
        if (x < 0 || y < 0 || x > view.innerWidth || y > view.innerHeight) continue;
        let top = root && typeof root.elementFromPoint === "function" ? root.elementFromPoint(x, y) : target.ownerDocument.elementFromPoint(x, y);
        if (top && (top === target || target.contains(top) || top.contains(target))) return { x: Math.round(x + ox), y: Math.round(y + oy), exposed: true };
        const host = root && root.host; top = document.elementFromPoint(x, y);
        if (host && top && (top === host || host.contains(top))) return { x: Math.round(x + ox), y: Math.round(y + oy), exposed: true };
      }
      return { x: Math.round(r.left + r.width / 2 + ox), y: Math.round(r.top + r.height / 2 + oy), exposed: false };
    };
    const state = globalThis.__dragonP1ContextState || { baseline: new Set(), visibleBefore: new WeakMap(), fired: false, preventDefaulted: null };
    const candidates = collect(document, menuSelector, []).filter(visible).filter((el) => !state.baseline.has(el) || state.visibleBefore.get(el) !== true);
    const menu = candidates[candidates.length - 1];
    if (!menu) return { ok: false, evidence: { contextmenuFired: !!state.fired, preventDefaulted: state.preventDefaulted } };
    state.currentMenu = menu;
    const r = menu.getBoundingClientRect(), cs = getComputedStyle(menu);
    let ox = 0, oy = 0, cursor = menu.ownerDocument.defaultView;
    try { while (cursor && cursor !== cursor.parent) { const frame = cursor.frameElement, fr = frame.getBoundingClientRect(); ox += fr.left; oy += fr.top; cursor = cursor.parent; } } catch (_) {}
    const sides = []; if (r.top + oy < 0) sides.push("top"); if (r.bottom + oy > innerHeight) sides.push("bottom"); if (r.left + ox < 0) sides.push("left"); if (r.right + ox > innerWidth) sides.push("right");
    let container = null, parent = menu.parentElement;
    while (parent && parent !== document.documentElement) {
      const ps = getComputedStyle(parent), pr = parent.getBoundingClientRect();
      if (/(auto|scroll|hidden|clip)/.test(ps.overflow + ps.overflowX + ps.overflowY) && (r.left < pr.left || r.right > pr.right || r.top < pr.top || r.bottom > pr.bottom)) {
        container = parent.tagName.toLowerCase() + (parent.id ? "#" + parent.id : ""); break;
      }
      parent = parent.parentElement;
    }
    const itemNodes = collect(menu, itemSelector, []).filter(visible).slice(0, 32);
    const items = itemNodes.map((el) => ({ text: norm(el.textContent).slice(0, 40), role: el.getAttribute("role") || null,
      disabled: !!(el.disabled || el.getAttribute("aria-disabled") === "true" || el.hasAttribute("disabled") || getComputedStyle(el).pointerEvents === "none"),
      hasSubmenu: el.getAttribute("aria-haspopup") === "true" || el.getAttribute("aria-haspopup") === "menu" || el.hasAttribute("data-submenu") }));
    const first = itemNodes[0] ? exposedPoint(itemNodes[0]) : { x: 0, y: 0, exposed: false };
    return { ok: true, menu: { geometry: { x: Math.round(r.left + ox), y: Math.round(r.top + oy), w: Math.round(r.width), h: Math.round(r.height) },
      clipping: { viewport: sides.length ? sides.join("+") : "none", container }, zIndex: Number.parseInt(cs.zIndex, 10) || 0,
      itemCount: itemNodes.length, items, hitTarget: { firstItem: first } } };
  }, args: [_CONTEXT_MENU_SELECTOR, _CONTEXT_ITEM_SELECTOR] });
  return (injected && injected[0] && injected[0].result) || { ok: false, evidence: { contextmenuFired: false, preventDefaulted: null } };
}

async function trustedContextClick(tabId, spec) {
  spec = spec || {};
  const target = await _resolvePointerTarget(tabId, spec);
  if (!target.ok) return target;
  await _contextBaseline(tabId);
  const clicked = await trustedClickXY(tabId, target.x, target.y, { ...spec, button: "right" });
  if (!clicked.ok) return clicked;
  const deadline = Date.now() + Math.min(Math.max(Number(spec.timeoutMs) || 2000, 100), 2000);
  let probe = null;
  while (Date.now() < deadline) { probe = await _contextProbe(tabId); if (probe.ok) break; await _nap(60); }
  if (!probe || !probe.ok) {
    if (target.inCrossOriginFrame) return { ok: false, code: "CONTEXT_MENU_IN_FRAME", context: "none", evidence: probe && probe.evidence || { contextmenuFired: false, preventDefaulted: null } };
    return { ok: false, code: "CONTEXT_NO_MENU", context: "none", evidence: probe && probe.evidence || { contextmenuFired: false, preventDefaulted: null } };
  }
  return { ok: true, context: "open", menu: probe.menu, target: { x: Math.round(target.x), y: Math.round(target.y), resolved: target.resolved }, trusted: true };
}

async function _contextSelectProbe(tabId, item, preferRoot) {
  const injected = await chrome.scripting.executeScript({ target: { tabId }, func: (menuSelector, itemSelector, wanted, rootFirst) => {
    const state = globalThis.__dragonP1ContextState || {};
    const norm = (s) => String(s || "").replace(/\s+/g, " ").trim();
    const visible = (el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.display !== "none" && cs.visibility !== "hidden" && cs.opacity !== "0"; };
    const collect = (root, selector, out) => { try { for (const el of root.querySelectorAll(selector)) out.push(el); } catch (_) {}
      try { for (const el of root.querySelectorAll("*")) if (el.shadowRoot) collect(el.shadowRoot, selector, out); } catch (_) {}
      try { for (const frame of root.querySelectorAll("iframe,frame")) if (frame.contentDocument) collect(frame.contentDocument, selector, out); } catch (_) {}
      return out; };
    const menus = collect(document, menuSelector, []).filter(visible);
    if (state.currentMenu && visible(state.currentMenu) && !menus.includes(state.currentMenu)) menus.unshift(state.currentMenu);
    menus.sort((a, b) => rootFirst ? (a === state.currentMenu ? -1 : b === state.currentMenu ? 1 : 0) : (a === state.currentMenu ? 1 : b === state.currentMenu ? -1 : 0));
    const seen = [];
    for (const menu of menus) {
      let pool = [];
      if (wanted && wanted.selector) { try { pool = [...menu.querySelectorAll(String(wanted.selector))]; } catch (_) {} }
      else pool = [...menu.querySelectorAll(itemSelector)];
      pool = pool.filter(visible); seen.push(...pool.map((el) => norm(el.textContent).slice(0, 40)));
      let match = null;
      if (wanted && wanted.selector) match = pool[Number(wanted.nth) || 0];
      else {
        const want = norm(wanted && wanted.text).toLowerCase();
        match = pool.find((el) => wanted && wanted.exact ? norm(el.textContent).toLowerCase() === want : norm(el.textContent).toLowerCase().includes(want));
      }
      if (!match) continue;
      const r = match.getBoundingClientRect(), localX = r.left + r.width / 2, localY = r.top + r.height / 2;
      const top = match.ownerDocument.elementFromPoint(localX, localY); let ox = 0, oy = 0, cursor = match.ownerDocument.defaultView;
      try { while (cursor && cursor !== cursor.parent) { const frame = cursor.frameElement, fr = frame.getBoundingClientRect(); ox += fr.left; oy += fr.top; cursor = cursor.parent; } } catch (_) {}
      return { ok: true, text: norm(match.textContent).slice(0, 40), x: Math.round(localX + ox), y: Math.round(localY + oy),
        disabled: !!(match.disabled || match.getAttribute("aria-disabled") === "true" || match.hasAttribute("disabled") || getComputedStyle(match).pointerEvents === "none"),
        exposed: !!(top && (top === match || match.contains(top) || top.contains(match))), hasSubmenu: !!match.getAttribute("aria-haspopup"), items: seen,
        rootOpen: !!(state.currentMenu && state.currentMenu.isConnected && visible(state.currentMenu)) };
    }
    return { ok: false, matched: 0, items: seen, rootOpen: !!(state.currentMenu && state.currentMenu.isConnected && visible(state.currentMenu)) };
  }, args: [_CONTEXT_MENU_SELECTOR, _CONTEXT_ITEM_SELECTOR, item || {}, !!preferRoot] });
  return (injected && injected[0] && injected[0].result) || { ok: false, matched: 0, items: [] };
}

async function trustedContextMenuSelect(tabId, spec) {
  spec = spec || {};
  if (spec.open) {
    const opened = await trustedContextClick(tabId, spec.open);
    if (!opened.ok) return opened;
  }
  if (Array.isArray(spec.path) && spec.path.length > 3) return { ok: false, code: "MENU_ITEM_NOT_FOUND", matched: 0, items: [], hint: "context submenu path is capped at 3 levels" };
  let path = Array.isArray(spec.path) ? spec.path.map((item) => typeof item === "object" ? item : { text: item, exact: true }) : [];
  if (!path.length && spec.item != null) path = [typeof spec.item === "object" ? spec.item : { text: spec.item }];
  if (!path.length) return { ok: false, code: "MENU_ITEM_NOT_FOUND", matched: 0, items: [], hint: "contextMenuSelect needs item or path" };
  let last = null;
  for (let depth = 0; depth < path.length; depth++) {
    const deadline = Date.now() + Math.min(Math.max(Number(spec.timeoutMs) || 2000, 200), 2000);
    last = null;
    while (Date.now() < deadline) { last = await _contextSelectProbe(tabId, path[depth], depth === 0); if (last.ok) break; await _nap(70); }
    if (!last || !last.ok) return { ok: false, code: "MENU_ITEM_NOT_FOUND", matched: last && last.matched || 0, items: last && last.items || [] };
    if (last.disabled) return { ok: false, disabled: true, item: last.text, items: last.items };
    if (!last.exposed) return { ok: false, covered: true, item: last.text, items: last.items };
    if (depth < path.length - 1) {
      await humanMove(tabId, last.x, last.y, {}); await _nap(250);
    } else {
      await trustedClickXY(tabId, last.x, last.y, { fast: true });
    }
  }
  const closeDeadline = Date.now() + 1000; let after = last;
  while (Date.now() < closeDeadline) { after = await _contextSelectProbe(tabId, path[path.length - 1], false); if (!after.rootOpen) break; await _nap(50); }
  return { ok: true, picked: last.text, path: path.map((part) => part.text || part.selector), menuClosed: !after.rootOpen };
}

async function trustedHover(tabId, spec) {
  spec = spec || {};
  const fidelity = _normaliseFidelity(spec.fidelity);
  const target = await _resolvePointerTarget(tabId, spec);
  if (!target.ok) return target;
  await ensureDbg(tabId); await _foreground(tabId);
  if (fidelity) await _fidelityMove(tabId, target.x, target.y, fidelity);
  else await humanMove(tabId, target.x, target.y, { slow: !!spec.slow });
  const dwellMs = fidelity && fidelity.dwellMs != null ? fidelity.dwellMs
    : Math.max(0, Math.min(Math.round(Number(spec.dwellMs) || 250), 5000));
  if (dwellMs) await _nap(dwellMs);
  let expected = true;
  if (spec.expect) {
    expected = false; const deadline = Date.now() + Math.min(Math.max(Number(spec.timeoutMs) || 2000, 100), 5000);
    while (Date.now() < deadline) { if (await _exists(tabId, spec.expect)) { expected = true; break; } await _nap(60); }
  }
  _bumpDbg(tabId);
  return { ok: expected, hovered: { x: Math.round(target.x), y: Math.round(target.y), resolved: target.resolved }, dwellMs,
    expected: spec.expect ? expected : undefined, trusted: true };
}

async function _editableValue(tabId, selector, nth) {
  const injected = await chrome.scripting.executeScript({ target: { tabId },
    func: (sel, n) => {
      const el = sel ? document.querySelectorAll(sel)[n || 0] : document.activeElement;
      if (!el) return { found: false, value: null };
      const hasValue = "value" in el;
      const editable = hasValue || !!el.isContentEditable;
      const value = hasValue ? el.value : (el.isContentEditable ? String(el.textContent || "").replace(/\s+/g, " ").trim() : null);
      return { found: true, editable, value: value == null ? null : String(value), tag: el.tagName,
        selectIndex: el.tagName === "SELECT" ? [...document.querySelectorAll("select")].indexOf(el) : -1,
        selectedLabel: el.tagName === "SELECT" && el.options && el.options[el.selectedIndex]
          ? String(el.options[el.selectedIndex].label || el.options[el.selectedIndex].text).replace(/\s+/g, " ").trim() : null,
        isContentEditable: !!el.isContentEditable, activeElementAfter: document.activeElement && (document.activeElement.id || document.activeElement.tagName || null),
        type: String(el.type || el.tagName || "").toLowerCase(), name: el.name || el.getAttribute("name") || "",
        id: el.id || "", autocomplete: el.autocomplete || el.getAttribute("autocomplete") || "",
        lang: (el.closest && el.closest("[lang]") && el.closest("[lang]").getAttribute("lang")) || "",
        // The field's own wording (labels, aria text, placeholder, an input-group's text): the
        // number verifier reads a currency marker from it, nothing else leaves the worker.
        context: (() => {
          const parts = [];
          try { for (const label of (el.labels || [])) parts.push(label.textContent || ""); } catch {}
          for (const attr of ["aria-label", "placeholder", "title"]) { const v = el.getAttribute && el.getAttribute(attr); if (v) parts.push(v); }
          for (const attr of ["aria-labelledby", "aria-describedby"]) {
            for (const id of String((el.getAttribute && el.getAttribute(attr)) || "").split(/\s+/).filter(Boolean)) {
              const node = document.getElementById(id); if (node) parts.push(node.textContent || "");
            }
          }
          const parent = el.parentElement;
          if (parent && parent.children.length <= 4) parts.push(parent.textContent || "");
          return parts.join(" ").replace(/\s+/g, " ").trim().slice(0, 300);
        })() };
    },
    args: [selector ? String(selector) : null, Number(nth) || 0] });
  return (injected && injected[0] && injected[0].result) || { found: false, value: null };
}

async function _editingCommand(tabId, keyName, command) {
  const k = _KEYMAP[keyName]; let base;
  if (k) base = { key: keyName, code: k.code, windowsVirtualKeyCode: k.vk, nativeVirtualKeyCode: k.vk };
  else if (/^[a-zA-Z]$/.test(keyName)) { const up = keyName.toUpperCase();
    base = { key: keyName, code: "Key" + up, windowsVirtualKeyCode: up.charCodeAt(0), nativeVirtualKeyCode: up.charCodeAt(0) }; }
  else base = { key: keyName, code: keyName };
  try {
    await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "rawKeyDown", ...base, commands: [command] });
  } finally {
    await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...base });
  }
}

// Clear through trusted editing input only. Page JS is used for focus geometry
// and readback, never to assign value/textContent.
async function trustedClear(tabId, o) {
  o = o || {}; await ensureDbg(tabId); await _foreground(tabId);
  return withModifiers(tabId, [], () => _trustedClearBody(tabId, o));
}
async function _trustedClearBody(tabId, o) {
  o = o || {}; await ensureDbg(tabId); await _foreground(tabId);
  const before = await _editableValue(tabId, o.selector, o.nth);
  if (!before.found || !before.editable) return redactFieldResult({ ok: false, code: "CLEAR_TARGET_NOT_FOUND",
    beforeValue: before.value, afterClearValue: before.value, finalValue: before.value, strategyUsed: null }, before, o.selector);
  if (o.selector) {
    const p = await _pointOf(tabId, o.selector, o.nth);
    if (!p.ok) return redactFieldResult({ ok: false, code: "CLEAR_TARGET_NOT_VISIBLE", beforeValue: before.value,
      afterClearValue: before.value, finalValue: before.value, strategyUsed: null }, before, o.selector);
    await trustedClickXY(tabId, p.x, p.y, o); await _nap(40);
    await _ensureFieldFocus(tabId, o.selector, o.nth);
  }

  await trustedKey(tabId, "a", _SELECT_ALL_MODIFIER);
  await trustedKey(tabId, "Backspace");
  await _nap(40);
  let after = await _editableValue(tabId, o.selector, o.nth);
  if (after.value === "") return redactFieldResult({ ok: true, beforeValue: before.value, afterClearValue: after.value,
    finalValue: after.value, activeElementAfter: after.activeElementAfter, strategyUsed: "select-all-delete" }, before, o.selector);

  // Blink editing commands are a second, independent strategy for controls
  // that consume or remap the ordinary select-all/backspace key sequence.
  await _editingCommand(tabId, "a", "SelectAll");
  await _editingCommand(tabId, "Backspace", "DeleteBackward");
  await _nap(40);
  after = await _editableValue(tabId, o.selector, o.nth);
  if (after.value === "") return redactFieldResult({ ok: true, beforeValue: before.value, afterClearValue: after.value,
    finalValue: after.value, activeElementAfter: after.activeElementAfter, strategyUsed: "editing-command" }, before, o.selector);
  return redactFieldResult({ ok: false, code: "CLEAR_FAILED", beforeValue: before.value,
    afterClearValue: after.value, finalValue: after.value,
    strategyUsed: "select-all-delete>editing-command" }, before, o.selector);
}

// A plain number the page re-renders with locale grouping ("50000" -> "50.000",
// "216000" -> "216,000 ₫", "1000" -> "1.000,00") still holds the requested number.
// Compared as digit strings, never as doubles: the integer digits must be identical
// (leading zeros included) and the fraction identical up to trailing zeros. The field
// may group the integer part with one separator in strict 3-digit groups and may mark
// a decimal with the other separator. Anything else (truncation, extra digits) fails.
// One "." or "," before exactly three digits is ambiguous on its face: "50.000" is fifty
// thousand in vi/de and fifty in en (a 3-decimal amount, a weight in kg). It verifies
// only on evidence that confirms the reading the request needs:
// - a whole-number request never takes the decimal reading ("50" against "50.000" may
//   be 1000x off); its grouping reading needs a currency marker in the value or in the
//   field's own label, placeholder, description or input-group text (every marker here
//   has at most two minor digits), or the field's declared language grouping with it;
// - a fractional request takes the decimal reading only when the field's declared
//   language confirms it, and never next to a currency marker.
// Template defaults leave lang="en" on pages that format vi-style, so a language that
// merely disagrees decides nothing: without confirming evidence the result is
// "ambiguous" (TYPE_VERIFY_AMBIGUOUS), never a silent pass.
// Returns "equivalent", "ambiguous" or null.
const NUMBER_CURRENCY_CONTEXT = /[₫$€£¥]|(?:^|[^\p{L}])(?:VND|VNĐ|USD|EUR|đ|đồng)(?:$|[^\p{L}])/iu;
function _localeNumberSeparators(lang) {
  const tag = String(lang || "").trim();
  if (!tag) return null;
  try {
    const parts = new Intl.NumberFormat(tag).formatToParts(1234567.5);
    const group = (parts.find((part) => part.type === "group") || {}).value || null;
    const decimal = (parts.find((part) => part.type === "decimal") || {}).value || null;
    return { group, decimal };
  } catch { return null; }
}
function _formattedNumberEquivalent(requested, actual, field) {
  const want = /^(-?)(\d+)(?:\.(\d+))?$/.exec(String(requested == null ? "" : requested).trim());
  if (!want) return null;
  const shown = String(actual == null ? "" : actual).replace(/[  ]/g, " ").trim();
  const text = shown.replace(/^(?:[₫$€£¥]|VND|USD|EUR|đ)\s*/i, "").replace(/\s*(?:[₫$€£¥]|VND|USD|EUR|đ)$/i, "").trim();
  const currency = text !== shown || !!(field && field.context && NUMBER_CURRENCY_CONTEXT.test(String(field.context)));
  const got = /^(-?)(\d{1,3}(?:([.,' ])\d{3})*|\d+)(?:([.,])(\d+))?$/.exec(text);
  if (!got) return null;
  const [, sign, intRaw, group, decimal, fracRaw] = got;
  if (group && intRaw.split(group).slice(1).some((part) => part.length !== 3)) return null;
  if (group && decimal && group === decimal) return null;
  const trimZeros = (digits) => digits.replace(/0+$/, "");
  const same = (intDigits, fracDigits) => sign === want[1] && intDigits === want[2] && trimZeros(fracDigits) === trimZeros(want[3] || "");
  const segments = group ? intRaw.split(group) : [intRaw];
  // Ambiguous only as "d.ddd" / "dd,ddd" / "ddd.ddd": one "." or "," before exactly three
  // digits and nothing after. Two separators, a repeated group, or a space/apostrophe
  // group decide the reading by structure.
  const lone = segments.length === 2 && !decimal && (group === "." || group === ",");
  if (!lone) return same(segments.join(""), fracRaw || "") ? "equivalent" : null;
  const asGrouping = same(segments[0] + segments[1], ""), asDecimal = same(segments[0], segments[1]);
  if (!asGrouping && !asDecimal) return null;
  const separators = _localeNumberSeparators(field && field.lang);
  if (!want[3]) {
    if (!asGrouping) return "ambiguous";
    if (currency) return "equivalent";
    return separators && group === separators.group && group !== separators.decimal ? "equivalent" : "ambiguous";
  }
  if (currency) return null;
  return separators && group === separators.decimal && group !== separators.group ? "equivalent" : "ambiguous";
}

async function trustedType(tabId, text, o) {
  o = o || {}; await ensureDbg(tabId); await _foreground(tabId);
  const fidelity = _normaliseFidelity(o.fidelity);
  let before = await _editableValue(tabId, o.selector, o.nth);
  // 1.6.11: {click} then {type} without a selector — the click sometimes left focus on <body>
  // (headless, and while recording). The editable element under that click, if it was Dragon's
  // last press in the past 10 s, is focused through CDP before Dragon gives up.
  if (!o.selector && before.found !== false && !before.editable && (await _focusUnderLastPress(tabId)))
    before = await _editableValue(tabId, o.selector, o.nth);
  if (!before.found || !before.editable) return redactFieldResult({ ok: false, code: "TYPE_TARGET_NOT_FOUND",
    beforeValue: before.value, afterClearValue: before.value, finalValue: before.value,
    ...(o.selector ? { hint: "no editable element matches the selector" }
      : { focused: before.tag || null, hint: "no selector, and the focused element (" + (before.tag || "none") + ") is not editable: pass the field's selector, or click into the field first" }) }, before, o.selector);
    let clearResult = null;
  const nativeSelect = before.tag === "SELECT";
  if (o.clear && !nativeSelect) {
    clearResult = await trustedClear(tabId, o);
    if (!clearResult.ok) return clearResult;
  } else if (o.selector && nativeSelect) {
    // A native <select> is focused through CDP, never clicked: a click opens the OS menu (1.6.11).
    const focus = await _focusNativeSelect(tabId, before.selectIndex);
    if (!focus.ok) return { ok: false, code: "TYPE_TARGET_NOT_FOUND", cause: focus.cause,
      hint: "could not focus the native <select>; make it visible and enabled" };
  } else if (o.selector) {
    const p = await _pointOf(tabId, o.selector, o.nth);
    if (!p.ok) return { ok: false, code: "TYPE_TARGET_NOT_FOUND", matched: p.matched || 0 };
    await trustedClickXY(tabId, p.x, p.y, o); await _nap(80);
    await _ensureFieldFocus(tabId, o.selector, o.nth);
  }
    const afterClear = await _editableValue(tabId, o.selector, o.nth);
  if (nativeSelect) {
    // A native <select> moves only on keystrokes (insertText never reaches it), and its typeahead
    // buffer must have reset (>1 s) so this text is not appended to a previous step's (1.6.11).
    const since = Date.now() - (_nativeSelectTypedAt.get(tabId) || 0);
    if (since < NATIVE_TYPEAHEAD_RESET_MS) await _nap(NATIVE_TYPEAHEAD_RESET_MS - since);
  }
  await withModifiers(tabId, o.modifiers, async (mask) => {
    if (o.keystroke || nativeSelect) {
      for (const ch of String(text)) {
        try {
          await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", text: mask ? undefined : ch, key: ch, modifiers: mask || undefined });
        } finally {
          await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", key: ch, modifiers: mask || undefined });
        }
        await _nap(o.slow ? 35 + Math.random() * 55 : 5 + Math.random() * 9);
      }
    } else if (fidelity) { await _fidelityInsertText(tabId, text, fidelity, mask); }
    else { await _cmdRetry(tabId, "Input.insertText", { text: String(text) }); }
  });
    if (nativeSelect) _nativeSelectTypedAt.set(tabId, Date.now());
  await _nap(40);
  const final = await _editableValue(tabId, o.selector, o.nth);
  const requested = final.isContentEditable ? String(text).replace(/\s+/g, " ").trim() : String(text);
  const exact = !!(final.found && final.editable && final.value === requested);
  // A numeric field that re-renders the typed number with grouping holds the request;
  // a re-render that only one locale reading supports is reported, not passed.
  const formatted = !exact && !!(final.found && final.editable) && !final.isContentEditable
    ? _formattedNumberEquivalent(requested, final.value, { lang: final.lang, context: final.context }) : null;
    // A native <select> holds an option value, not the typed text: typeahead worked when the selected
  // option's label begins with what was typed (1.6.11; this was a false TYPE_VERIFY_FAILED).
  const typedLabel = String(text).replace(/\s+/g, " ").trim().toLowerCase();
  const selectTypeahead = !exact && !!(final.found && final.tag === "SELECT") && !!typedLabel
    && String(final.selectedLabel || "").toLowerCase().startsWith(typedLabel);
  const ok = exact || formatted === "equivalent" || selectTypeahead;
  _bumpDbg(tabId);
  const typedResult = redactFieldResult({ ok, ...(ok ? {} : { code: formatted === "ambiguous" ? "TYPE_VERIFY_AMBIGUOUS" : "TYPE_VERIFY_FAILED" }),
    ...(selectTypeahead ? { verify: "select-typeahead", selectedText: final.selectedLabel } : formatted === "equivalent" ? { verify: "formatted-number" } : formatted === "ambiguous" ? { verify: "formatted-number-ambiguous" } : {}), beforeValue: before.value,
    afterClearValue: afterClear.value, finalValue: final.value, requested, activeElementAfter: final.activeElementAfter,
    clear: clearResult || undefined }, final.found ? final : before, o.selector);
  if (fidelity && fidelity.pastePolicy && fidelity.pastePolicy.enabled) {
    for (const key of ["beforeValue", "afterClearValue", "finalValue", "requested"])
      if (Object.prototype.hasOwnProperty.call(typedResult, key)) typedResult[key] = redactedValue(typedResult[key]);
    if (typedResult.clear && typeof typedResult.clear === "object") {
      typedResult.clear = { ...typedResult.clear };
      for (const key of ["beforeValue", "afterClearValue", "finalValue", "requested"])
        if (Object.prototype.hasOwnProperty.call(typedResult.clear, key)) typedResult.clear[key] = redactedValue(typedResult.clear[key]);
    }
  }
  return typedResult;
}

// Probe scroll state without mutating it. The only mutation in trustedScroll is
// the CDP mouseWheel event below, so nested scrollers receive a real user-like
// input at a point inside their clipped box.
async function _scrollProbe(tabId, spec) {
  const injected = await chrome.scripting.executeScript({ target: { tabId },
    func: (containerSpec, targetSpec, axis) => {
      const norm = (v) => String(v == null ? "" : v).replace(/\s+/g, " ").trim();
      const bySelector = (s) => { try { return document.querySelector(String(s)); } catch (_) { return null; } };
      const byText = (s) => {
        const want = norm(s).toLowerCase(); if (!want) return null;
        let best = null, bestScore = Infinity;
        for (const el of document.querySelectorAll("body *")) {
          const txt = norm(el.innerText || el.textContent).toLowerCase();
          if (!txt || !txt.includes(want)) continue;
          const r = el.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) continue;
          const score = (txt === want ? 0 : 100000) + txt.length;
          if (score < bestScore) { best = el; bestScore = score; }
        }
        return best;
      };
      const resolveTarget = (v) => {
        if (v == null) return null;
        if (typeof v === "object") return v.selector ? bySelector(v.selector) : byText(v.text);
        return bySelector(v) || byText(v);
      };
      let container = null;
      if (containerSpec != null && typeof containerSpec === "object" && Array.isArray(containerSpec.point)) {
        // The nearest box under the point that scrolls on this axis; none = the page.
        let el = document.elementFromPoint(containerSpec.point[0], containerSpec.point[1]);
        while (el && el !== document.body && el !== document.documentElement) {
          const cs = getComputedStyle(el); const overflow = axis === "x" ? cs.overflowX : cs.overflowY;
          const scrolls = axis === "x" ? el.scrollWidth > el.clientWidth : el.scrollHeight > el.clientHeight;
          if (scrolls && /(auto|scroll|overlay)/.test(overflow)) { container = el; break; }
          el = el.parentElement;
        }
      } else if (containerSpec != null) {
        const selector = typeof containerSpec === "object" ? containerSpec.selector : containerSpec;
        container = bySelector(selector);
        if (!container) return { ok: false, code: "SCROLL_CONTAINER_NOT_FOUND" };
      }
      const root = !container || container === document.body || container === document.documentElement || container === document.scrollingElement;
      const scroller = root ? (document.scrollingElement || document.documentElement) : container;
      const raw = root ? { left: 0, top: 0, right: innerWidth, bottom: innerHeight } : container.getBoundingClientRect();
      const clip = { left: Math.max(0, raw.left), top: Math.max(0, raw.top),
        right: Math.min(innerWidth, raw.right), bottom: Math.min(innerHeight, raw.bottom) };
      if (!(clip.right > clip.left && clip.bottom > clip.top)) return { ok: false, code: "SCROLL_CONTAINER_NOT_VISIBLE" };
      const offset = Math.round(Number(axis === "x" ? scroller.scrollLeft : scroller.scrollTop) || 0);
      const maxOffset = Math.max(0, Math.round((Number(axis === "x" ? scroller.scrollWidth : scroller.scrollHeight) || 0) - (Number(axis === "x" ? scroller.clientWidth : scroller.clientHeight) || 0)));
      const target = resolveTarget(targetSpec); let targetVisible = false, direction = 1;
      if (target) {
        const tr = target.getBoundingClientRect();
        targetVisible = tr.right > clip.left && tr.left < clip.right && tr.bottom > clip.top && tr.top < clip.bottom;
        if (!targetVisible) direction = axis === "x" ? (tr.right <= clip.left ? -1 : 1) : (tr.bottom <= clip.top ? -1 : 1);
      }
      // Pick a point that really belongs to the scroller, avoiding sticky/fixed
      // headers that cover its geometric center. This is read-only hit-testing.
      let px = Math.round((clip.left + clip.right) / 2), py = Math.round((clip.top + clip.bottom) / 2);
      const fractions = [[.5,.5],[.5,.72],[.5,.84],[.25,.65],[.75,.65],[.25,.84],[.75,.84]];
      for (const [fx, fy] of fractions) {
        const x = Math.round(clip.left + (clip.right - clip.left) * fx), y = Math.round(clip.top + (clip.bottom - clip.top) * fy);
        const hit = document.elementFromPoint(x, y);
        if (root || (hit && (hit === container || container.contains(hit)))) { px = x; py = y; break; }
      }
      return { ok: true, offset, maxOffset, atStart: offset <= 0, atEnd: offset >= maxOffset,
        x: px, y: py,
        viewportSize: Math.max(1, Math.round(axis === "x" ? clip.right - clip.left : clip.bottom - clip.top)), targetFound: !!target,
        targetVisible, direction };
    }, args: [spec.container == null ? (spec.selector == null ? null : { selector: spec.selector }) : spec.container, spec.toTarget == null ? null : spec.toTarget, spec.axis === "x" ? "x" : "y"] });
  return (injected && injected[0] && injected[0].result) || { ok: false, code: "SCROLL_PROBE_FAILED" };
}

// Wheel-shaped scroll requests are read as one axis and its delta: {deltaY: 300}, {deltaX: -200} or
// {delta: {x, y}} with one of them non-zero, and a point {x, y} picks the box under it that scrolls on that
// axis. Before, all of these were SCROLL_INVALID (four times in the 2026-10-27/28 canary).
function _normaliseScrollSpec(spec) {
  const s = { ...(spec || {}) };
  const num = (v) => (v != null && Number.isFinite(Number(v)) ? Number(v) : 0);
  let shaped = false, dx = 0, dy = 0;
  if (s.delta != null && typeof s.delta === "object") { shaped = true; dx = num(s.delta.x); dy = num(s.delta.y); }
  else if (s.delta == null && (s.deltaX != null || s.deltaY != null)) { shaped = true; dx = num(s.deltaX); dy = num(s.deltaY); }
  if (shaped) {
    if (dx && dy) return { ...s, delta: undefined, invalid: "scroll one axis per call: a delta along axis \"x\" or \"y\"" };
    if (dx) { s.axis = "x"; s.delta = dx; } else { s.axis = dy ? "y" : s.axis; s.delta = dy || undefined; }
  }
  if (s.container == null && s.selector == null && Number.isFinite(Number(s.x)) && Number.isFinite(Number(s.y)) && s.x !== "" && s.y !== "")
    s.container = { point: [Number(s.x), Number(s.y)] };
  return s;
}

async function trustedScroll(tabId, spec) {
  spec = _normaliseScrollSpec(spec);
  const fidelity = _normaliseFidelity(spec.fidelity);
  const axis = spec.axis === "x" ? "x" : "y";
  const probeFields = axis === "x" ? ["scrollLeft", "scrollWidth", "clientWidth"] : ["scrollTop", "scrollHeight", "clientHeight"];
  const hasDelta = Number.isFinite(Number(spec.delta)) && Number(spec.delta) !== 0;
  const hasTarget = spec.toTarget != null;
  const hasBoundary = spec.to === "start" || spec.to === "end";
  if (spec.invalid || [hasDelta, hasTarget, hasBoundary].filter(Boolean).length !== 1) return { ok: false, code: "SCROLL_INVALID",
    error: spec.invalid || "scroll requires exactly one of delta, toTarget, or to:start|end",
    hint: "delta is a number along axis \"x\"|\"y\" (deltaX / deltaY are read too); toTarget is a selector or text to bring into view; to is \"start\"|\"end\". For a scrolling box pass container (CSS) or a point x,y inside it" };
  const budget = Math.max(1, Math.min(Math.round(Number(spec.budget) || 12), 100));
  await ensureDbg(tabId); await _foreground(tabId);
  // 1.9 M1 (FR-M1.7): a phone is scrolled by a finger. input:"wheel" keeps the mouse wheel.
  const touchScroll = spec.input !== "wheel" && !!_mobileTouch[tabId] && _mobileTouch[tabId] === _dbg[tabId];
  let state = await _scrollProbe(tabId, spec);
  if (!state.ok) return state;
  const beforeOffset = state.offset; let stepsUsed = 0, noProgress = 0, reachedBoundary = false;
  let correction = null, corrections = 0; // touch only: make up the finger's slop (see below)
  while (stepsUsed < budget && !(hasTarget && state.targetVisible)) {
    const requestedDirection = /^(up|left)$/i.test(String(spec.direction || "")) ? -1 : 1;
    const direction = hasBoundary ? (spec.to === "start" ? -1 : 1) : hasTarget && state.targetFound ? state.direction : (hasDelta ? Math.sign(Number(spec.delta)) : requestedDirection);
    if ((direction < 0 && state.atStart) || (direction > 0 && state.atEnd)) { reachedBoundary = true; break; }
    const amount = correction != null ? correction : hasDelta ? Math.abs(Number(spec.delta))
      : hasBoundary ? Math.max(state.viewportSize, direction > 0 ? state.maxOffset - state.offset : state.offset)
      : hasTarget && !state.targetFound ? Math.max(state.viewportSize, Math.ceil(state.maxOffset / budget))
      : Math.max(120, Math.min(720, Math.round(state.viewportSize * 0.75)));
    const wheelDelta = direction * amount;
    const previousOffset = state.offset;
    const wheelPayload = { type: "mouseWheel", x: state.x, y: state.y,
      deltaX: axis === "x" ? wheelDelta : 0, deltaY: axis === "y" ? wheelDelta : 0 };
    if (touchScroll) await _touchScrollStep(tabId, state, axis, wheelDelta);
    else if (fidelity) await _fidelityWheel(tabId, wheelPayload, fidelity);
    else await _cmdRetry(tabId, "Input.dispatchMouseEvent", wheelPayload);
    stepsUsed++; await _nap(80);
    state = await _scrollProbe(tabId, spec);
    if (!state.ok) return { ...state, beforeOffset, afterOffset: previousOffset, stepsUsed };
    // A touch scroll can still be settling when first probed; read until the offset holds still,
    // so a slop correction is never computed from a moving page.
    if (touchScroll) for (let k = 0; k < 6; k++) { await _nap(60); const again = await _scrollProbe(tabId, spec); if (!again.ok || again.offset === state.offset) break; state = again; }
    noProgress = state.offset === previousOffset ? noProgress + 1 : 0;
    if (noProgress >= 2) { reachedBoundary = true; break; }
    if (!hasTarget && !hasBoundary && state.offset !== previousOffset) {
      // A finger loses the touch slop before the page moves. Make up the shortfall (at most twice),
      // with the slop measured from the drag just made rather than assumed.
      const want = Math.abs(Number(spec.delta)), got = Math.abs(state.offset - beforeOffset), moved = Math.abs(state.offset - previousOffset);
      if (touchScroll && hasDelta && want - got > 2 && corrections < 2 && !(direction > 0 ? state.atEnd : state.atStart)) {
        corrections++; correction = (want - got) + Math.max(0, amount - moved); continue;
      }
      break;
    }
  }
  if (!reachedBoundary) {
    const direction = hasBoundary ? (spec.to === "start" ? -1 : 1) : hasTarget && state.targetFound ? state.direction : (hasDelta ? Math.sign(Number(spec.delta)) : 1);
    reachedBoundary = !state.targetVisible && ((direction < 0 && state.atStart) || (direction > 0 && state.atEnd));
  }
  _bumpDbg(tabId);
  return { ok: true, axis, probeFields, beforeOffset, afterOffset: state.offset, reachedBoundary,
    targetVisible: !!state.targetVisible, stepsUsed, input: touchScroll ? "touch" : "wheel" };
}

// One finger drag that scrolls `delta` px along `axis` at the probe point. The finger moves the
// opposite way the content scrolls, stays inside the scrolled box (chunks no longer than 60% of
// it), and is lifted without a fling so the distance is the one asked for.
async function _touchScrollStep(tabId, state, axis, delta) {
  const box = Math.max(80, Number(state.viewportSize) || 600);
  const chunkMax = Math.max(40, Math.floor(box * 0.6));
  let left = Math.abs(Math.round(delta)); const sign = Math.sign(delta) || 1;
  while (left > 0) {
    const chunk = Math.min(left, chunkMax); left -= chunk;
    const finger = -sign * chunk; // finger travel
    const x0 = Math.round(state.x - (axis === "x" ? finger / 2 : 0)), y0 = Math.round(state.y - (axis === "y" ? finger / 2 : 0));
    // Input.synthesizeScrollGesture checks positions against the real window, not the emulated
    // phone ("Position out of bounds" on a 390x844 phone in a smaller window), so the finger is
    // sent as touch events, which use the emulated phone's CSS pixels.
    const moves = 8; const pts = [];
    for (let i = 0; i <= moves; i++) pts.push({ x: x0 + (axis === "x" ? finger * i / moves : 0), y: y0 + (axis === "y" ? finger * i / moves : 0) });
    const events = [{ touch: "start", x: pts[0].x, y: pts[0].y }];
    for (let i = 1; i < pts.length; i++) events.push({ wait: 16 }, { touch: "move", x: pts[i].x, y: pts[i].y });
    events.push({ wait: 120 }, { touch: "end" });
    const r = await trustedRaw(tabId, events);
    if (r && r.ok === false) throw Object.assign(new Error("touch scroll failed: " + (r.code || r.error)), { code: r.code });
  }
}

async function _resolveDropPoint(tabId, endpoint, resolveDragSource) {
  const explicitPoint = endpoint && typeof endpoint === "object" &&
    Number.isFinite(Number(endpoint.x)) && Number.isFinite(Number(endpoint.y))
    ? { x: Math.round(Number(endpoint.x)), y: Math.round(Number(endpoint.y)) } : null;
  const injected = await chrome.scripting.executeScript({ target: { tabId },
    func: (spec, point, resolveSource) => {
      const norm = (v) => String(v == null ? "" : v).replace(/\s+/g, " ").trim();
      const isDraggable = (candidate) => !!(candidate &&
        ((typeof candidate.closest === "function" && candidate.closest('[draggable="true"]')) || candidate.draggable === true));
      let el = point ? document.elementFromPoint(point.x, point.y) : null;
      if (point) return { ok: true, x: point.x, y: point.y, draggable: isDraggable(el),
        box: { left: point.x, top: point.y, width: 0, height: 0 } };
      const selector = spec && typeof spec === "object" ? spec.selector : spec;
      const text = spec && typeof spec === "object" ? spec.text : spec;
      if (selector) { try { el = document.querySelector(String(selector)); } catch (_) {} }
      if (!el && text) {
        const want = norm(text).toLowerCase(); let score = Infinity;
        for (const candidate of document.querySelectorAll("body *")) {
          const value = norm(candidate.innerText || candidate.textContent).toLowerCase();
          if (!value || !value.includes(want)) continue;
          const r = candidate.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) continue;
          const next = (value === want ? 0 : 100000) + value.length;
          if (next < score || (next === score && el && el.contains(candidate))) { el = candidate; score = next; }
        }
      }
      if (!el) return { ok: false, code: "DRAG_TARGET_NOT_FOUND" };
      if (resolveSource && el.draggable !== true) {
        const ancestor = typeof el.closest === "function" ? el.closest('[draggable="true"]') : null;
        if (ancestor) el = ancestor;
      }
      const r = el.getBoundingClientRect();
      const x = Math.round(r.left + r.width / 2), y = Math.round(r.top + r.height / 2);
      if (!(r.width > 0 && r.height > 0 && x >= 0 && y >= 0 && x <= innerWidth && y <= innerHeight))
        return { ok: false, code: "DRAG_TARGET_NOT_VISIBLE" };
      return { ok: true, x, y, draggable: isDraggable(el), box: { left: Math.round(r.left), top: Math.round(r.top),
        width: Math.round(r.width), height: Math.round(r.height) } };
    }, args: [endpoint, explicitPoint, resolveDragSource === true] });
  return (injected && injected[0] && injected[0].result) || { ok: false, code: "DRAG_TARGET_NOT_FOUND" };
}

function _dragCapabilityMissing(e) {
  return /method .*not found|was not found|wasn't found|unsupported|not implemented|chrome\.debugger api unavailable/i
    .test(String((e && e.message) || e));
}

function _armDragData(tabId, timeoutMs) {
  const previous = _dragInterceptWaiters[tabId]; if (previous) previous.finish(null);
  let settled = false, timer = null;
  const promise = new Promise((resolve) => {
    const finish = (data) => {
      if (settled) return; settled = true; if (timer) clearTimeout(timer);
      if (_dragInterceptWaiters[tabId] && _dragInterceptWaiters[tabId].finish === finish) delete _dragInterceptWaiters[tabId];
      resolve(data || null);
    };
    _dragInterceptWaiters[tabId] = { finish };
    timer = setTimeout(() => finish(null), timeoutMs);
  });
  return promise;
}

function _dropPath(from, to, steps, path) {
  const dx = to.x - from.x, dy = to.y - from.y, distance = Math.max(1, Math.hypot(dx, dy));
  const normal = { x: -dy / distance, y: dx / distance };
  const bend = path === "arc" ? Math.min(120, distance * 0.18) : 0;
  const points = [];
  for (let i = 1; i <= steps; i++) { const raw = i / steps, t = _ease(raw), arc = Math.sin(Math.PI * raw) * bend;
    points.push({ x: from.x + dx * t + normal.x * arc, y: from.y + dy * t + normal.y * arc }); }
  return points;
}

async function trustedDrag(tabId, o) {
  o = o || {};
  const prepared = await prepare(); if (prepared.result) return prepared.result;
  const { from, to, steps, hold, path, points, geometry, beforeDom } = prepared;
  await ensureDbg(tabId); await _foreground(tabId);

  // Ask the page which drag idiom it uses before arming interception.
  const html5Source = from.draggable === true;
  let interceptCleanupArmed = false, interceptAvailable = false;
  let nativeDragStarted = false, dropDispatched = false;
  let buttonMayBeDown = false, current = { x: from.x, y: from.y };
  try {
    if (html5Source) {
      interceptCleanupArmed = true;
      try {
        await _cmdRetry(tabId, "Input.setInterceptDrags", { enabled: true });
        interceptAvailable = true;
      } catch (e) {
        if (!_dragCapabilityMissing(e)) throw e;
      }
    }

    await _mouse(tabId, "mouseMoved", from.x, from.y);
    buttonMayBeDown = true;
    await _mouse(tabId, "mousePressed", from.x, from.y, { button: "left", buttons: 1, clickCount: 1 });
    if (hold) await _nap(hold);

    // Pointer boards skip interception; only declared HTML5 sources pay this wait.
    const dragData = interceptAvailable ? _armDragData(tabId, 650) : null;
    const warmup = interceptAvailable ? Math.min(3, points.length) : 0;
    for (let i = 0; i < warmup; i++) { current = points[i];
      await _mouse(tabId, "mouseMoved", current.x, current.y, { button: "left", buttons: 1 });
      await _nap(8); }
    const data = dragData ? await dragData : null;
    if (data) {
      nativeDragStarted = true;
      await _cmdRetry(tabId, "Input.dispatchDragEvent", { type: "dragEnter", x: current.x, y: current.y, data });
      for (let i = warmup; i < points.length; i++) { current = points[i];
        await _cmdRetry(tabId, "Input.dispatchDragEvent", { type: "dragOver", x: current.x, y: current.y, data });
        await _nap(4 + Math.random() * 8); }
      await _cmdRetry(tabId, "Input.dispatchDragEvent", { type: "drop", x: to.x, y: to.y, data });
      dropDispatched = true;
      try { await _mouse(tabId, "mouseReleased", to.x, to.y, { button: "left", buttons: 0, clickCount: 1 }); } catch (_) {}
      buttonMayBeDown = false;
      await _nap(80);
      const afterDom = await readback(o.from, o.to);
      const domChanged = JSON.stringify({ source: beforeDom.source, target: beforeDom.target }) !== JSON.stringify({ source: afterDom.source, target: afterDom.target });
      _bumpDbg(tabId);
      return { ok: true, trusted: true, method: "cdp-drag", nativeDragStarted, dropDispatched,
        from: { x: from.x, y: from.y, box: from.box }, to: { x: to.x, y: to.y, box: to.box }, geometry,
        witness: afterDom.witness, postcondition: { domChanged } };
    }

    for (let i = warmup; i < points.length; i++) { current = points[i];
      await _mouse(tabId, "mouseMoved", current.x, current.y, { button: "left", buttons: 1 });
      await _nap(4 + Math.random() * 8); }
    await _mouse(tabId, "mouseReleased", to.x, to.y, { button: "left", buttons: 0, clickCount: 1 });
    buttonMayBeDown = false; await _nap(60);
    const afterDom = await readback(o.from, o.to);
    const domChanged = JSON.stringify({ source: beforeDom.source, target: beforeDom.target }) !== JSON.stringify({ source: afterDom.source, target: afterDom.target });
    _bumpDbg(tabId);
    const result = { trusted: true, method: "mouse-sequence", nativeDragStarted, dropDispatched,
      from: { x: from.x, y: from.y, box: from.box }, to: { x: to.x, y: to.y, box: to.box }, geometry,
      witness: afterDom.witness, postcondition: { domChanged } };
    if (html5Source) return { ok: false, code: "HTML5_DND_NOT_STARTED",
      error: "The page declared an HTML5 draggable source, but no native drag started.", ...result };
    return { ok: true, ...result };
  } catch (e) {
    if (_dragCapabilityMissing(e)) return { ok: false, code: "DRAG_UNSUPPORTED" };
    throw e;
  } finally {
    const waiter = _dragInterceptWaiters[tabId]; if (waiter) waiter.finish(null);
    if (buttonMayBeDown) { try { await _mouse(tabId, "mouseReleased", current.x, current.y,
      { button: "left", buttons: 0, clickCount: 1 }); } catch (_) {} }
    if (interceptCleanupArmed) {
      try { await _cmdRetry(tabId, "Input.cancelDragging"); } catch (_) {}
      try { await _cmdRetry(tabId, "Input.setInterceptDrags", { enabled: false }); } catch (_) {}
    }
  }
  // Keep evidence helpers local: the frozen W1/W8 VM probes extract trustedDrag
  // with its original dependency set and inject only the trusted transports.
  async function prepare() {
    if (!chrome.debugger || !chrome.debugger.sendCommand) return { result: { ok: false, code: "DRAG_UNSUPPORTED" } };
    if (o.from == null || o.to == null) return { result: { ok: false, code: "DRAG_INVALID", error: "drag requires from and to" } };
    if (o.path != null && !["linear", "arc"].includes(o.path)) return { result: { ok: false, code: "DRAG_INVALID", error: "path must be linear or arc" } };
    const from = await _resolveDropPoint(tabId, o.from, true); if (!from.ok) return { result: { ...from, endpoint: "from" } };
    const to = await _resolveDropPoint(tabId, o.to, false); if (!to.ok) return { result: { ...to, endpoint: "to" } };
    const steps = Math.max(2, Math.min(Math.round(Number(o.steps) || 12), 60));
    const requestedHold = Number(o.hold);
    const hold = Math.max(0, Math.min(Math.round(Number.isFinite(requestedHold) ? requestedHold : 120), 5000));
    const path = o.path || "arc", points = _dropPath(from, to, steps, path);
    const geometry = { from: { x: from.x, y: from.y, resolved: resolvedEndpoint(o.from) },
      to: { x: to.x, y: to.y, resolved: resolvedEndpoint(o.to) }, path, steps };
    const beforeDom = await readback(o.from, o.to);
    return { from, to, steps, hold, path, points, geometry, beforeDom };
  }
  function resolvedEndpoint(endpoint) {
    if (endpoint && typeof endpoint === "object" && endpoint.selector != null) return { kind: "selector", value: String(endpoint.selector) };
    if (endpoint && typeof endpoint === "object" && endpoint.text != null) return { kind: "text", value: String(endpoint.text) };
    if (endpoint && typeof endpoint === "object" && Number.isFinite(Number(endpoint.x)) && Number.isFinite(Number(endpoint.y))) return { kind: "xy", value: Math.round(Number(endpoint.x)) + "," + Math.round(Number(endpoint.y)) };
    return { kind: "text", value: String(endpoint == null ? "" : endpoint) };
  }
  async function readback(fromSpec, toSpec) {
    const injected = await chrome.scripting.executeScript({ target: { tabId }, func: (source, target) => {
      const resolve = (spec) => {
        if (spec && typeof spec === "object" && spec.selector) { try { return document.querySelector(String(spec.selector)); } catch (_) { return null; } }
        if (spec && typeof spec === "object" && Number.isFinite(Number(spec.x)) && Number.isFinite(Number(spec.y))) return document.elementFromPoint(Number(spec.x), Number(spec.y));
        const wanted = String(spec && typeof spec === "object" ? spec.text : spec || "").replace(/\s+/g, " ").trim().toLowerCase();
        return [...document.querySelectorAll("body *")].find((el) => String(el.innerText || "").replace(/\s+/g, " ").trim().toLowerCase() === wanted) || null;
      };
      const describe = (el) => { if (!el) return null; const parent = el.parentElement; const r = el.getBoundingClientRect(); return {
        tag: el.tagName, id: el.id || null, index: parent ? [...parent.children].indexOf(el) : -1,
        rect: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) },
        parentOrder: parent ? [...parent.children].map((child) => child.id || child.getAttribute("data-index") || child.tagName).slice(0, 80) : [] }; };
      let witness = null; try { witness = globalThis.__dragonWitness && globalThis.__dragonWitness.snapshot ? globalThis.__dragonWitness.snapshot() : null; } catch (_) {}
      return { source: describe(resolve(source)), target: describe(resolve(target)), witness };
    }, args: [fromSpec, toSpec] });
    return (injected && injected[0] && injected[0].result) || { source: null, target: null, witness: null };
  }
}

// ── Obstacle inspector + smart dismiss (trusted) ────────────────────────────
async function detectObstacles(tabId) {
  const inj = await chrome.scripting.executeScript({ target: { tabId },
    func: () => {
      const seen = new Set(), out = [];
      const btnInfo = (root) => [...root.querySelectorAll('button,[role=button],a[role=button]')]
        .map((b) => { const r = b.getBoundingClientRect();
          return { label: ((b.innerText || b.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim()).slice(0, 40),
            x: r.left + r.width / 2, y: r.top + r.height / 2, vis: r.width > 0 && r.height > 0 }; })
        .filter((b) => b.label && b.vis).slice(0, 10);
      const closeOf = (root) => { const c = root.querySelector('[aria-label="Close" i],[aria-label="close" i],.common-modal-close,button[class*="close" i]');
        if (!c) return null; const r = (c.closest('button,[role=button]') || c).getBoundingClientRect();
        return r.width > 0 ? { label: 'close(X)', x: r.left + r.width / 2, y: r.top + r.height / 2 } : null; };
      const add = (el, type) => { if (!el || seen.has(el)) return; seen.add(el); const r = el.getBoundingClientRect();
        out.push({ type, text: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 220),
          buttons: btnInfo(el), closeX: closeOf(el), area: Math.round(r.width * r.height), z: getComputedStyle(el).zIndex }); };
      document.querySelectorAll('[role=dialog],[aria-modal="true"]').forEach((e) => {
        const cs = getComputedStyle(e); if (e.offsetParent !== null || cs.position === 'fixed') add(e, 'modal'); });
      document.querySelectorAll('#react-joyride-portal,.react-joyride__overlay,.react-joyride__spotlight,.shepherd-element,.introjs-tooltip,.driver-popover').forEach((e) => add(e, 'tour'));
      document.querySelectorAll('[id*=cookie i],[class*=cookie i],[id*=consent i],[class*=consent i],[aria-label*=cookie i]').forEach((e) => {
        const r = e.getBoundingClientRect(), cs = getComputedStyle(e);
        if (r.width > 220 && r.height > 36 && (cs.position === 'fixed' || cs.position === 'sticky')) add(e, 'cookie'); });
      const cx = innerWidth / 2, cy = innerHeight / 2; let p = document.elementFromPoint(cx, cy);
      while (p && p !== document.body) { const cs = getComputedStyle(p), r = p.getBoundingClientRect();
        if ((cs.position === 'fixed' || cs.position === 'absolute') && r.width > innerWidth * 0.55 && r.height > innerHeight * 0.4) { add(p, 'overlay'); break; } p = p.parentElement; }
      return { obstacles: out, centerTag: (document.elementFromPoint(cx, cy) || {}).tagName || null };
    } });
  return (inj && inj[0] && inj[0].result) || { obstacles: [] };
}
const _DISMISS_PREF = {
  cookie: [/^(accept|accept all|agree|allow all|got it|ok)$/i, /accept|agree|allow|got it/i],
  tour: [/skip|got it|no thanks|dismiss|close|done/i, /next|finish/i],
  modal: [/got it|no thanks|maybe later|cancel|dismiss|close|not now|^ok$/i],
  overlay: [/close|dismiss|got it|ok/i],
};
async function dismissObstacle(tabId, o) {
  o = o || {}; const det = await detectObstacles(tabId);
  if (!det.obstacles || !det.obstacles.length) return { ok: true, dismissed: 0, note: 'no obstacle' };
  const ob = det.obstacles[0];
  const prefs = o.prefer ? [new RegExp(o.prefer, 'i')] : (_DISMISS_PREF[ob.type] || _DISMISS_PREF.modal);
  let target = null;
  for (const re of prefs) { target = (ob.buttons || []).find((b) => re.test(b.label)); if (target) break; }
  if (!target) target = ob.closeX;
  if (target) { await trustedClickXY(tabId, target.x, target.y, {}); return { ok: true, dismissed: 1, type: ob.type, clicked: target.label }; }
  await trustedKey(tabId, "Escape");
  return { ok: true, dismissed: 1, type: ob.type, clicked: 'Escape' };
}

// ═══ v3 Phase 2 — Vision: a11y snapshot, set-of-marks, element-at-point ══════
const _INTERACTIVE_SEL = 'a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=checkbox],[role=radio],[role=tab],[role=menuitem],[role=menuitemradio],[role=switch],[role=option],[contenteditable="true"],[onclick],summary,details:not(:has(> summary)),[tabindex]:not([tabindex="-1"]),label[for]';
const PAGE_INTEL_CDP_BUDGET_MS = 1500;
const PAGE_INTEL_CDP_NODE_BUDGET = 5000;

function _axValue(value) { return value && Object.prototype.hasOwnProperty.call(value, "value") ? value.value : null; }
async function pageIntelCdp(tabId) {
  const startedAt = Date.now();
  const budgetError = (kind, detail) => {
    const error = new Error("Page Intel CDP budget exceeded: " + detail);
    error.code = "PAGE_INTEL_CDP_BUDGET";
    error.budgetKind = kind;
    return error;
  };
  const bounded = async (promise, stage) => {
    const remaining = PAGE_INTEL_CDP_BUDGET_MS - (Date.now() - startedAt);
    if (remaining <= 0) throw budgetError("time", stage);
    let timer;
    try {
      return await Promise.race([
        promise,
        new Promise((_, reject) => { timer = setTimeout(() => reject(budgetError("time", stage)), remaining); }),
      ]);
    } finally { clearTimeout(timer); }
  };
  await bounded(ensureDbg(tabId), "debugger-attach");
  const tree = await bounded(_cmd(tabId, "Accessibility.getFullAXTree"), "ax-tree");
  const treeNodes = tree && tree.nodes || [];
  if (treeNodes.length > PAGE_INTEL_CDP_NODE_BUDGET)
    throw budgetError("nodes", "ax-tree:" + treeNodes.length);
  const dom = await bounded(_cmd(tabId, "DOM.getDocument", { depth: -1, pierce: true }), "dom-tree");
  let shadowClosed = 0, domNodes = 0;
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    domNodes++;
    if (treeNodes.length + domNodes > PAGE_INTEL_CDP_NODE_BUDGET)
      throw budgetError("nodes", "combined-tree:" + (treeNodes.length + domNodes));
    for (const root of node.shadowRoots || []) {
      if (root.shadowRootType === "closed") shadowClosed++;
      walk(root);
    }
    for (const child of node.children || []) walk(child);
    if (node.contentDocument) walk(node.contentDocument);
  };
  walk(dom && dom.root);
  const liveNodes = treeNodes.filter((node) => node && !node.ignored);
  const ax = liveNodes.map((node) => {
    const state = {};
    for (const prop of node.properties || []) {
      if (["disabled", "checked", "selected", "expanded", "pressed", "focusable", "focused", "required", "readonly"].includes(prop.name))
        state[prop.name] = _axValue(prop.value);
    }
    return { role: String(_axValue(node.role) || ""), name: String(_axValue(node.name) || ""), state };
  });
  return { ax, shadowClosed, nodeCount: treeNodes.length + domNodes, elapsedMs: Date.now() - startedAt };
}

const PAGE_INTEL_SHADOW_BUDGET_MS = 1500;
// DOM-only closed-shadow count: walks DOM.getDocument's shadowRoots metadata.
// This is not AX enrichment — no Accessibility.getFullAXTree call here.
async function pageIntelShadowClosed(tabId) {
  const startedAt = Date.now();
  try {
    await ensureDbg(tabId);
    const remaining = PAGE_INTEL_SHADOW_BUDGET_MS - (Date.now() - startedAt);
    if (remaining <= 0) return null;
    const dom = await Promise.race([
      _cmd(tabId, "DOM.getDocument", { depth: -1, pierce: true }),
      new Promise((_, reject) => setTimeout(() => reject(new Error("Page Intel shadow budget exceeded")), remaining)),
    ]);
    let shadowClosed = 0;
    const walk = (node) => {
      if (!node || typeof node !== "object") return;
      for (const root of node.shadowRoots || []) {
        if (root.shadowRootType === "closed") shadowClosed++;
        walk(root);
      }
      for (const child of node.children || []) walk(child);
      if (node.contentDocument) walk(node.contentDocument);
    };
    walk(dom && dom.root);
    return shadowClosed;
  } catch (_) {
    return null;
  }
}

async function pageSnapshot(tabId, opts) {
  // Additive Page Intel return: {count,elements,total,truncated,omitted,cursor,scope,source}.
  opts = opts || {};
  const max = Math.max(0, Math.min(Number(opts.max) || 120, 20000));
  const viewport = opts.viewport === "document" ? "document" : "visible";
  const frames = opts.frames === "none" || opts.frames === false ? "top" : "same-origin";
  const shadow = opts.shadow !== false;
  const inj = await chrome.scripting.executeScript({ target: { tabId },
    func: (sel, limit, sensitiveSource, refSensitiveSource, viewportMode, frameMode, includeShadow, piiSource, piiTypes) => {
      const sensitive = new RegExp(sensitiveSource, "i");
      const refSensitive = new RegExp(refSensitiveSource, "gi");
      const piiField = new RegExp(piiSource, "i");
      // Mirror of DragonRedaction.privacyControlKind — see installPrivacyMasks.
      const privacyControlKind = (el) => {
        const type = String(el.type || "").toLowerCase();
        const declared = [el.name, el.id, el.autocomplete].filter(Boolean).join(" ");
        if (type === "password" || sensitive.test(declared)) return "secret";
        if (piiTypes.indexOf(type) >= 0 || piiField.test(declared)) return "pii";
        return null;
      };
      const isFormControl = (el) => el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT";
      const found = [], seen = new Set(); let crossOriginFrames = 0, sameOriginFrames = 0, canvasRegions = 0;
      const viewportClip = { left: 0, top: 0, right: innerWidth, bottom: innerHeight };
      const dataAnchorCache = new WeakMap(), tokenCache = new WeakMap(), contentCache = new WeakMap(), siblingGroupCache = new WeakMap();
      const hasLayout = (el, rect, style) => el.getClientRects().length > 0 && rect.width > 1 && rect.height > 1 &&
        style.visibility !== 'hidden' && style.display !== 'none';
      const redactRefText = (value) => String(value == null ? '' : value)
        .replace(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)[^/?#@]+@/, '$1[REDACTED]@')
        .replace(refSensitive, '$1$2[REDACTED]')
        .replace(/(?:\d[ -]?){13,19}/g, '[REDACTED]')
        .replace(/[A-Za-z0-9+/_=-]{32,}/g, '[REDACTED]');
      const safeAttribute = (value) => redactRefText(value).replace(/\s+/g, ' ').trim().slice(0, 96);
      const dataAnchors = (el) => {
        if (!el || !el.attributes) return [];
        if (!dataAnchorCache.has(el)) dataAnchorCache.set(el, [...el.attributes]
          .filter((attr) => attr.name.startsWith('data-'))
          .sort((a, b) => a.name.localeCompare(b.name))
          .map((attr) => [attr.name, safeAttribute(attr.value)]));
        return dataAnchorCache.get(el);
      };
      const semanticToken = (el) => {
        if (tokenCache.has(el)) return tokenCache.get(el);
        const token = [el.tagName && el.tagName.toLowerCase(),
          el.id ? 'id=' + safeAttribute(el.id) : '', el.getAttribute && el.getAttribute('role') ? 'role=' + safeAttribute(el.getAttribute('role')) : '',
          ...dataAnchors(el).map(([key, value]) => key + '=' + value),
          el.getAttribute && el.getAttribute('name') ? 'name=' + safeAttribute(el.getAttribute('name')) : '',
          el.getAttribute && el.getAttribute('for') ? 'for=' + safeAttribute(el.getAttribute('for')) : '',
          el.getAttribute && el.getAttribute('href') ? 'href=' + safeAttribute(el.getAttribute('href')) : '',
        ].filter(Boolean).join(':');
        tokenCache.set(el, token); return token;
      };
      const stableAnchor = (el) => el && el.getAttribute && ([el.id, el.getAttribute('name'),
        el.getAttribute('for'), el.getAttribute('href')].some((value) => value != null && value !== '') || dataAnchors(el).length > 0);
      const isSensitiveControl = (el) => el && el.nodeType === 1 && (
        ['INPUT', 'TEXTAREA', 'SELECT', 'OPTION'].includes(el.tagName) || el.isContentEditable ||
        String(el.type || '').toLowerCase() === 'password' || sensitive.test([
          el.name, el.id, el.autocomplete, el.getAttribute && el.getAttribute('name'),
          el.getAttribute && el.getAttribute('autocomplete'),
        ].filter(Boolean).join(' '))
      );
      const contentSample = (root) => {
        if (!root || isSensitiveControl(root)) return '';
        if (contentCache.has(root)) return contentCache.get(root);
        const parts = []; let length = 0;
        const walk = (node, depth) => {
          if (!node || depth > 4 || length >= 64) return;
          if (node.nodeType === 3) {
            const text = redactRefText(node.nodeValue).replace(/\s+/g, ' ').trim();
            if (text) { const chunk = text.slice(0, 64 - length); parts.push(chunk); length += chunk.length + 1; }
            return;
          }
          if (node.nodeType !== 1 || ['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT'].includes(node.tagName) || isSensitiveControl(node)) return;
          for (const child of node.childNodes || []) walk(child, depth + 1);
        };
        walk(root, 0);
        const sample = parts.join(' ').replace(/\s+/g, ' ').trim().slice(0, 64);
        contentCache.set(root, sample); return sample;
      };
      const shortDigest = (value) => {
        let a = 0x811c9dc5, b = 0x9e3779b9;
        for (let i = 0; i < value.length; i++) {
          const c = value.charCodeAt(i); a = Math.imul(a ^ c, 0x01000193); b = Math.imul(b ^ c, 0x85ebca6b);
        }
        return (a >>> 0).toString(16).padStart(8, '0') + (b >>> 0).toString(16).padStart(8, '0');
      };
      const treePath = (el) => { const path = [], resolverPath = []; let ordinalFallback = false, usesContentOrOrdinal = false, hasStableAnchor = false, p = el;
        while (p && path.length < 10) {
          if (p.nodeType === 11 && p.host) { p = p.host; continue; }
          if (p.nodeType === 1) {
            if (stableAnchor(p)) hasStableAnchor = true;
            const token = semanticToken(p);
            let segment = token, resolverSegment = token;
            let siblings = [p];
            if (p.parentNode && p.parentNode.children) {
              if (!siblingGroupCache.has(p.parentNode)) {
                const groups = new Map();
                for (const sibling of p.parentNode.children) {
                  const siblingToken = semanticToken(sibling);
                  if (!groups.has(siblingToken)) groups.set(siblingToken, []);
                  groups.get(siblingToken).push(sibling);
                }
                siblingGroupCache.set(p.parentNode, groups);
              }
              siblings = siblingGroupCache.get(p.parentNode).get(token) || [p];
            }
            // A duplicated anchor is not stable. Prefer a bounded, redaction-safe
            // content fingerprint from the nearest distinguishing ancestor.
            if (siblings.length > 1) {
              usesContentOrOrdinal = true;
              const sample = contentSample(p), digest = sample ? shortDigest(sample) : '';
              const digestPeers = digest ? siblings.filter((sibling) => shortDigest(contentSample(sibling)) === digest) : siblings;
              if (digest && digestPeers.length === 1) {
                segment = token + '#' + digest;
                resolverSegment = segment;
              } else {
                const ordinal = siblings.indexOf(p);
                segment = token + '@' + Math.max(0, ordinal);
                resolverSegment = token + '@?';
                ordinalFallback = true;
              }
            }
            path.unshift(segment); resolverPath.unshift(resolverSegment);
          }
          p = p.parentNode;
        }
        return { path, resolverPath, ordinalFallback, usesContentOrOrdinal, hasStableAnchor };
      };
      const add = (el, ctx) => {
        if (seen.has(el)) return; seen.add(el);
        const r = el.getBoundingClientRect(), cs = el.ownerDocument.defaultView.getComputedStyle(el);
        const left = r.left + ctx.x, top = r.top + ctx.y;
        const laidOut = hasLayout(el, r, cs);
        const inViewport = top + r.height > ctx.clip.top && left + r.width > ctx.clip.left &&
          top < ctx.clip.bottom && left < ctx.clip.right;
        if (!laidOut || (viewportMode === 'visible' && !inViewport)) return;
        // C2 — classification is field-declared only, and a control's live value is
        // never identity material here: the name comes from the label, never el.value.
        const kind = privacyControlKind(el);
        const secret = kind === 'secret';
        const rawName = (el.getAttribute('aria-label') || el.innerText || el.placeholder || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim();
        const name = secret ? '[REDACTED]' : rawName.slice(0, 80);
        const refPath = treePath(el);
        found.push({ role: el.getAttribute('role') || el.tagName.toLowerCase(), tag: el.tagName.toLowerCase(), type: el.type || null,
          id: el.id || null, name, x: Math.round(left + r.width / 2), y: Math.round(top + r.height / 2), w: Math.round(r.width), h: Math.round(r.height),
          ...(ctx.frameId ? { frameId: ctx.frameId } : {}),
          _refInput: { anchor: { id: safeAttribute(el.id || null), data: Object.fromEntries(dataAnchors(el)),
              name: safeAttribute(el.getAttribute('name')), for: safeAttribute(el.getAttribute('for')), href: safeAttribute(el.getAttribute('href')) },
            treePath: refPath.path, resolverPath: refPath.resolverPath, ordinalFallback: refPath.ordinalFallback,
            safeName: secret ? '[REDACTED]' : safeAttribute(rawName), frameId: ctx.frameId || null, frameAnchor: ctx.frameAnchor || null,
            anchored: stableAnchor(el),
            refStability: refPath.hasStableAnchor && !refPath.usesContentOrOrdinal ? 'strong' : 'heuristic' },
          disabled: !!el.disabled, checked: (el.checked ?? null), ...(isFormControl(el) ? {
                        valuePresent: String(el.value || '') !== '', valueLength: String(el.value || '').length,
            ...(kind ? { redacted: true } : {}),
            // 1.6.11: the native "Please fill out this field" bubble is browser UI, outside the DOM
            // and every screenshot; validity is read without checkValidity() (no invalid event). A
            // private control's message can quote its value, so only the flag is kept for it.
            ...(el.willValidate && el.validity && !el.validity.valid ? { invalid: true,
              ...(kind ? {} : { validationMessage: String(el.validationMessage || '').slice(0, 160) }) } : {}),
          } : {}) });
      };
      // Same recursive collector shape used by trusted-context capture: query this
      // root, recurse into every open shadowRoot, then same-origin contentDocument.
      const collect = (root, ctx) => {
        canvasRegions += root.querySelectorAll('canvas').length;
        const candidates = [...root.querySelectorAll(sel)];
        for (const el of root.querySelectorAll('*')) {
          if (el.localName && el.localName.includes('-') && el.hasAttribute('role')) candidates.push(el);
        }
        for (const el of candidates) add(el, ctx);
        for (const el of root.querySelectorAll('*')) {
          if (includeShadow && el.shadowRoot) collect(el.shadowRoot, ctx);
          if (frameMode !== 'top' && el.tagName === 'IFRAME') {
            try {
              const child = el.contentDocument;
              if (!child) { crossOriginFrames++; continue; }
              const r = el.getBoundingClientRect(); sameOriginFrames++;
              const frameRect = { left: ctx.x + r.left, top: ctx.y + r.top,
                right: ctx.x + r.right, bottom: ctx.y + r.bottom };
              const clip = { left: Math.max(ctx.clip.left, frameRect.left), top: Math.max(ctx.clip.top, frameRect.top),
                right: Math.min(ctx.clip.right, frameRect.right), bottom: Math.min(ctx.clip.bottom, frameRect.bottom) };
              collect(child, { x: ctx.x + r.left, y: ctx.y + r.top, frameId: 'frame-' + sameOriginFrames,
                frameAnchor: { id: safeAttribute(el.id || null), src: safeAttribute(el.getAttribute('src')) }, clip });
            } catch (_) { crossOriginFrames++; }
          }
        }
      };
      collect(document, { x: 0, y: 0, frameId: null, frameAnchor: null, clip: viewportClip });
      const total = found.length, truncated = total > limit, omitted = Math.max(0, total - limit);
      return { elements: found.slice(0, limit), total, truncated, omitted, cursor: truncated ? limit : total,
        crossOriginFrames, sameOriginFrames, canvasRegions };
    }, args: [_INTERACTIVE_SEL, max, SECRET_FIELD_SOURCE, REF_SENSITIVE_TEXT_SOURCE, viewport, frames, shadow, PII_FIELD_SOURCE, PII_CONTROL_TYPES] });
  const dom = (inj && inj[0] && inj[0].result) || { elements: [], total: 0, truncated: false, omitted: 0, cursor: 0, crossOriginFrames: 0, canvasRegions: 0 };
  // Page Intel is DOM-only: source is fixed to "dom". shadowClosed comes from the
  // DOM-only CDP walk above; on timeout/debugger failure it is honestly null, never a guessed 0.
  const shadowClosed = await pageIntelShadowClosed(tabId);
  const elements = (dom.elements || []).map((el, i) => {
    const role = el.role, name = el.name;
    const refName = el._refInput && typeof el._refInput.safeName === 'string'
      ? el._refInput.safeName : DragonRedaction.redactRefText(name);
    const refInput = { role, name: refName,
      treePath: el._refInput && el._refInput.treePath, ancestorChain: el._refInput && el._refInput.treePath,
      anchor: el._refInput && el._refInput.anchor, frameId: el._refInput && el._refInput.frameId,
      frameAnchor: el._refInput && el._refInput.frameAnchor };
    let ref;
    if (el._refInput && el._refInput.ordinalFallback) {
      const ambiguityInput = { ...refInput, treePath: el._refInput.resolverPath, ancestorChain: el._refInput.resolverPath };
      const ambiguityDigest = contentHash(ambiguityInput).slice('sha256:'.length);
      // Ordinal is retained only to diagnose the collision. It must never grant
      // a false unique identity: every indistinguishable peer gets the same ref.
      ref = 'element:' + ambiguityDigest + ':ambiguous:' + ambiguityDigest;
    } else ref = 'element:' + contentHash(refInput).slice('sha256:'.length);
    const { _refInput, ...safe } = el;
    return { i, ...safe, role, name, state: { disabled: !!el.disabled, checked: el.checked },
      refStability: el._refInput && el._refInput.refStability || 'heuristic', ref };
  });
  const scope = { frames, shadow: shadow ? "open" : "none", viewport };
  const result = { count: elements.length, elements, total: Number(dom.total) || 0, truncated: !!dom.truncated,
    omitted: Number(dom.omitted) || 0, cursor: Number(dom.cursor) || 0, scope, source: "dom", shadowClosed,
    crossOriginFrames: Number(dom.crossOriginFrames) || 0, canvasRegions: Number(dom.canvasRegions) || 0 };
  if (!elements.length && result.canvasRegions > 0) result.honestLimit = "CANVAS_ONLY_UI_UNREADABLE";
  return result;
}

// Canonical Page Intel tree RPC — DOM-only element-tree projection over pageSnapshot.
async function elementTree(tabId, opts) {
  const snapshot = await pageSnapshot(tabId, opts);
  return { ...snapshot, elements: snapshot.elements.map((el) => ({ role: el.role, name: el.name, x: el.x, y: el.y,
    w: el.w, h: el.h, state: el.state, ref: el.ref, refStability: el.refStability, ...(el.frameId ? { frameId: el.frameId } : {}) })) };
}
// Deprecated v1.5 alias: routes intact to elementTree; removal targeted no earlier than v1.6.
async function a11yTree(tabId, opts) { return elementTree(tabId, opts); }

// ── B1b Fast Page Intel — semantic scanPage / same-origin BFS scanSite ────────
// All deterministic selection/policy/checkpoint decisions live in scan-core.js
// (DragonScanCore). background.js owns DOM extraction, navigation, cancellation.
const _scanControls = new Set();
// Per-tab cache of the last-seen {text -> ref,bytes,tokensEst,contentHash} per structural
// refBasis. contentHash is a hand-rolled SHA-256 (extension/content-hash.js) run twice per
// element on every scanPage call; when a caller re-scans the SAME tab with `since` and the
// element's text hasn't changed, both hashes are skipped entirely. Correctness never depends
// on the cache: a miss (new tab, new refBasis, or changed text) always falls back to computing
// the real value, so a stale/absent entry can only cost time, never correctness.
const _scanChunkCache = new Map(); // tabId -> Map<refBasis, {text, ref, bytes, tokensEst, contentHash}>
function _scanCacheFor(tabId) {
  let m = _scanChunkCache.get(tabId);
  if (!m) { m = new Map(); _scanChunkCache.set(tabId, m); }
  return m;
}
// Any navigation start invalidates the tab's cache — a new document may reuse the same
// structural paths (refBasis) for entirely different content. Clearing on every 'loading'
// transition (including in-page pushState, which fires here too) is deliberately conservative:
// over-clearing only forfeits a cache hit, it never risks serving another page's hash.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') _scanChunkCache.delete(tabId);
});
// A full document load discards the recording's in-page mask and cursor nodes.
// Only this browser navigation lifecycle may install a new recording mask; a
// missing/tampered mask in the current document must continue to fail closed.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  const rec = _rec[tabId];
  if (!rec) {
    if (changeInfo.status === 'complete') {
      if (_activeViewport[tabId] && _dbg[tabId] && _dbg[tabId].attached) {
        _reapplyActiveViewport(tabId, { clearFirst: true }).catch(() => {});
      }
      if (typeof _envMaskOwned === 'function' && _envMaskOwned(tabId)) {
        installPrivacyMasks(tabId).catch(() => {});
      }
    }
    return;
  }
  // The generation bump is recorded even while stop is draining an in-flight frame:
  // it is the browser's proof that the frame's attestation failed on a navigation.
  // It installs nothing; the mask restore below never runs for a stopping recorder.
  if (changeInfo.status === 'loading') {
    if (!rec.maskNavigating) rec.maskNavigatingSince = Date.now();
    rec.maskNavigating = true;
    rec.maskReadyForNewDocument = false;
    rec.maskNavigationFailure = null;
    rec.navigationGeneration = (rec.navigationGeneration || 0) + 1;
    return;
  }
  if (rec.stopped) return;
  if (changeInfo.status !== 'complete' || !rec.maskNavigating) return;
  const generation = rec.navigationGeneration;
  rec.maskWork = (rec.maskWork || Promise.resolve()).then(async () => {
    let restoreFailure = null, stage = 'debugger';
    try {
      if (_rec[tabId] !== rec || rec.stopped || rec.navigationGeneration !== generation) return;
      try {
        await ensureDbg(tabId);
        // Clear and re-apply any active viewport override (recording-owned or session-owned)
        // so Chromium resets its CDP input DPR transform after cross-document navigation.
        await _reapplyActiveViewport(tabId, { clearFirst: true });
      } catch (error) {
        if (!DragonCaptureRetry.isStaleDetachError(String((error && error.message) || error))) throw error;
        await _resetTab(tabId); // one reattach when Chrome invalidated the cached debugger during navigation
      }
      if (_rec[tabId] !== rec || rec.stopped || rec.navigationGeneration !== generation) return;
      if (rec.maskRequired !== false) {
        stage = 'install';
        const installed = await installPrivacyMasks(tabId, { maskMode: rec.maskMode || 'strict' });
        if (!installed.privacyMasked) { restoreFailure = { attempt: installed, attested: null }; throw new Error(PRIVACY_MASK_FAILURE_REASONS.has(installed.maskError) ? installed.maskError : 'injection-error'); }
        stage = 'attest';
        const live = await attestPrivacyMasks(tabId);
        if (!live.privacyMasked) { restoreFailure = { attempt: live, attested: installed.documentId || null }; throw new Error(live.maskError || 'injection-error'); }
        rec.lastMaskDocumentId = live.documentId || null;
      }
      rec.maskReadyForNewDocument = true;
      if (_overlay[tabId]) {
        try {
          await _to('recording overlay install', _overlayInstall(tabId, _overlay[tabId].style, _overlay[tabId].motion), 2000);
          if (_dbg[tabId] && _dbg[tabId].cursor) {
            const { x, y } = _dbg[tabId].cursor;
            await _to('recording overlay position', _overlayPing(tabId, x, y, false), 2000);
          }
          const check = await _to('recording overlay attestation', chrome.scripting.executeScript({ target: { tabId }, world: 'MAIN',
            func: (style) => {
              const node = document.getElementById('__dragon_cursor');
              return !!node && typeof window.__dragonCursor === 'function' &&
                (!['pointing-hand', 'link-hand'].includes(style) || !!node.querySelector('img'));
            }, args: [_overlay[tabId].style] }), 2000);
          if (!check || !check[0] || check[0].result !== true) throw new Error('overlay attestation failed');
        } catch {
          const error = new Error('REC_OVERLAY_RESTORE_FAILED'); error.code = 'REC_OVERLAY_RESTORE_FAILED'; throw error;
        }
      }
      if (_rec[tabId] === rec && !rec.stopped && rec.navigationGeneration === generation) rec.maskNavigating = false;
    } catch (error) {
      if (_rec[tabId] === rec && !rec.stopped && rec.navigationGeneration === generation) {
        if (error && error.code === 'REC_OVERLAY_RESTORE_FAILED') {
          rec.captureErrors++;
          rec.lastCaptureError = 'REC_OVERLAY_RESTORE_FAILED';
          rec.maskNavigationFailure = 'overlay';
        } else {
          // The page navigated again while this document was being masked (a hop before its
          // 'loading' event arrived): Chrome reports the document gone, or the install and
          // the attestation answered from different documents. No shutter runs while
          // maskNavigating, and the next 'complete' restores again, so it is no privacy
          // failure. A restore that fails on a stable document still fails closed.
          // A debugger call that failed while the page navigated again is read the same way.
          const raw = String((error && error.message) || error);
          const attempt = restoreFailure ? restoreFailure.attempt : { maskDiagnostic: privacyInjectionDiagnostic(raw), maskMessage: raw.slice(0, 120) };
          const proof = await recordingNavigationProof(rec, { generation, restore: true }, restoreFailure ? restoreFailure.attested : null, attempt);
          if (proof) rec.restoreSuperseded = (rec.restoreSuperseded || 0) + 1;
          else {
            recordPrivacyMaskFailure(rec, PRIVACY_MASK_FAILURE_REASONS.has(error && error.message) ? error.message : 'injection-error');
            // Say which step failed and how: the verdict is already a failure; this is its evidence.
            if (!rec.lastCaptureError) rec.lastCaptureError = ('REC_MASK_RESTORE_FAILED: ' + stage + ' ' + (attempt.maskDiagnostic || 'none') + ' ' +
              String(attempt.maskMessage || attempt.maskError || raw)).slice(0, 160);
          }
        }
      }
    }
  });
});
chrome.tabs.onRemoved.addListener((tabId) => { _scanChunkCache.delete(tabId); });
function _beginScanControl(opts) {
  opts = opts || {};
  const token = opts.cancelToken == null ? null : String(opts.cancelToken);
  // A caller cancels an in-flight scan by re-issuing the SAME method with
  // {cancelToken, cancel:true}; that flips this flag between checkpoints.
  if (opts.cancel === true && token != null) { for (const c of _scanControls) if (c.token === token) c.cancelled = true; }
  const control = { token, cancelled: opts.cancel === true && token != null };
  _scanControls.add(control);
  return control;
}
function _scanCancelled(control) { return !!(control && control.cancelled); }
function _endScanControl(control) { _scanControls.delete(control); }
function sanitizeScanBudget(b) {
  b = b || {}; const out = {};
  for (const k of ['timeMs', 'bytes', 'tokens']) { const v = Number(b[k]); if (Number.isFinite(v) && v >= 0) out[k] = v; }
  return out;
}
function _normalizeScanUrl(url, base) {
  try { const u = base ? new URL(url, base) : new URL(url); u.hash = ''; return u.href; } catch (_) { return null; }
}
async function _scanTabUrl(tabId) { const t = await chrome.tabs.get(tabId); return t && t.url; }
async function _scanNavigate(tabId, url, timeoutMs) {
  await chrome.tabs.update(tabId, { url });
  const dl = Date.now() + Math.max(1000, Math.min(Number(timeoutMs) || 15000, 30000));
  // eslint-disable-next-line no-constant-condition
  while (Date.now() < dl) {
    try { const inj = await chrome.scripting.executeScript({ target: { tabId }, func: () => document.readyState }); if (inj && inj[0] && inj[0].result === 'complete') return true; } catch (_) {}
    await _nap(150);
  }
  return false;
}
async function _scanExtractLinks(tabId) {
  try {
    const inj = await chrome.scripting.executeScript({ target: { tabId }, func: () => {
      const out = [];
      for (const a of document.querySelectorAll('a[href]')) { const href = a.getAttribute('href'); if (href && !/^(javascript:|mailto:|tel:|#)/i.test(href)) out.push(href); }
      return out;
    } });
    return (inj && inj[0] && inj[0].result) || [];
  } catch (_) { return []; }
}

// In-page semantic extractor. Serializable in/out; returns per-frame descriptors
// tagged with originKind so DragonScanCore.discloseFrames can drop cross-origin
// payload while counting it honestly. No raw HTML leaves the page.
function _scanExtractInPage(optsJson) {
  const O = JSON.parse(optsJson);
  const refSensitive = new RegExp(O.refSensitiveSource, 'gi');
  const redact = (v) => String(v == null ? '' : v)
    .replace(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)[^/?#@]+@/, '$1[REDACTED]@')
    .replace(refSensitive, '$1$2[REDACTED]')
    .replace(/(?:\d[ -]?){13,19}/g, '[REDACTED]')
    .replace(/[A-Za-z0-9+/_=-]{32,}/g, '[REDACTED]');
  const clean = (s) => redact(String(s || '')).replace(/\s+/g, ' ').trim();
  const BLOCK_MAX = 1200;
  const HEADINGS = new Set(['H1', 'H2', 'H3', 'H4', 'H5', 'H6']);
  const UNIT = 'h1,h2,h3,h4,h5,h6,p,li,tr,blockquote,pre,figcaption,dd,dt';
  const roleFor = (tag) => HEADINGS.has(tag) ? 'heading'
    : tag === 'LI' ? 'listitem' : tag === 'TR' ? 'row'
      : tag === 'BLOCKQUOTE' ? 'quote' : tag === 'PRE' ? 'code' : tag.toLowerCase();
  // Bounded block fallback — split an oversized block on sentence boundaries only.
  const splitSentences = (text) => {
    const parts = text.split(/(?<=[.!?])\s+/);
    const out = []; let buf = '';
    for (const p of parts) {
      if (buf && (buf + ' ' + p).length > BLOCK_MAX) { out.push(buf.trim()); buf = p; }
      else buf = buf ? buf + ' ' + p : p;
    }
    if (buf.trim()) out.push(buf.trim());
    return out.length ? out : [text];
  };
  const nodePath = (el, framePrefix) => {
    const seg = []; let p = el, d = 0;
    while (p && d < 8) {
      if (p.nodeType === 1) {
        let s = p.tagName.toLowerCase();
        if (p.id) s += '#' + p.id;
        else { const par = p.parentElement; if (par) { const same = [...par.children].filter((c) => c.tagName === p.tagName); if (same.length > 1) s += ':' + same.indexOf(p); } }
        seg.unshift(s);
      }
      p = p.parentNode; if (p && p.nodeType === 11 && p.host) p = p.host; d++;
    }
    return (framePrefix ? framePrefix + '/' : '') + seg.join('>');
  };
  const collect = (root, framePrefix, offset, clip) => {
    const chunks = []; let curHeading = null;
    for (const el of root.querySelectorAll(UNIT)) {
      const isHeading = HEADINGS.has(el.tagName);
      const rawText = el.innerText;
      // Redact/clean/split is a pure function of rawText — an element that persists across
      // repeated same-tab scans (unchanged innerText) can skip re-running it. Freshly created
      // elements (e.g. a virtualized re-render) never carry this property, so it's always safe:
      // worst case is an ordinary cache miss identical to the pre-cache cost.
      let text, pieces;
      const cached = el.__dragonScanText;
      if (cached && cached.raw === rawText) { text = cached.text; pieces = cached.pieces; }
      else {
        text = clean(rawText);
        pieces = text.length > BLOCK_MAX ? splitSentences(text) : [text];
        el.__dragonScanText = { raw: rawText, text, pieces };
      }
      // Emit only leaf semantic units so a container never duplicates a child's text.
      if (!isHeading && el.querySelector(UNIT)) continue;
      if (!text) continue;
      // Rect is always recomputed live — an element's geometry can move (scroll/resize/layout
      // shift) without its text changing, so it must never be served from the text cache.
      const r = el.getBoundingClientRect();
      const left = r.left + offset.x, top = r.top + offset.y;
      // scope.viewport:"visible" is honest here — a unit is kept only when its top-level
      // rect intersects the top-level viewport, itself clipped by every same-origin
      // ancestor frame (so content scrolled out of a nested frame is excluded too).
      // "document" leaves clip wide open and keeps everything laid out.
      if (O.viewport === 'visible') {
        const inViewport = top + r.height > clip.top && left + r.width > clip.left && top < clip.bottom && left < clip.right;
        if (!inViewport) continue;
      }
      if (isHeading) curHeading = text;
      const rect = { x: Math.round(left), y: Math.round(top), w: Math.round(r.width), h: Math.round(r.height) };
      let k = 0;
      for (const piece of pieces) {
        chunks.push({ role: roleFor(el.tagName), heading: curHeading || null, text: piece, rect,
          refBasis: nodePath(el, framePrefix) + (pieces.length > 1 ? '#' + (k++) : '') });
      }
    }
    return chunks;
  };
  const frames = [];
  const walk = (doc, framePrefix, offset, clip) => {
    frames.push({ originKind: 'same', frameId: framePrefix || 'top', chunks: collect(doc, framePrefix, offset, clip) });
    if (O.shadow) {
      for (const el of doc.querySelectorAll('*')) {
        if (el.shadowRoot) frames.push({ originKind: 'same', frameId: (framePrefix || 'top') + ':shadow', chunks: collect(el.shadowRoot, (framePrefix || 'top') + ':shadow', offset, clip) });
      }
    }
    if (O.frames !== 'none') {
      let n = 0;
      for (const f of doc.querySelectorAll('iframe')) {
        try {
          const cd = f.contentDocument;
          if (!cd) { frames.push({ originKind: 'cross', url: f.getAttribute('src') || '' }); continue; }
          n++; const r = f.getBoundingClientRect();
          // Intersect the running clip with this frame's box (top-level coords) so a
          // nested frame can only ever narrow what "visible" means, never widen it.
          const childClip = { left: Math.max(clip.left, offset.x + r.left), top: Math.max(clip.top, offset.y + r.top),
            right: Math.min(clip.right, offset.x + r.right), bottom: Math.min(clip.bottom, offset.y + r.bottom) };
          walk(cd, (framePrefix || 'top') + '/f' + n, { x: offset.x + r.left, y: offset.y + r.top }, childClip);
        } catch (_) { frames.push({ originKind: 'cross', url: f.getAttribute('src') || '' }); }
      }
    }
  };
  const viewportClip = { left: 0, top: 0, right: (typeof innerWidth === 'number' ? innerWidth : 0), bottom: (typeof innerHeight === 'number' ? innerHeight : 0) };
  walk(document, null, { x: 0, y: 0 }, viewportClip);
  return frames;
}

async function scanPage(tabId, opts) {
  opts = opts || {};
  const s = opts.scope || {};
  const scope = {
    viewport: s.viewport === 'visible' ? 'visible' : 'document',
    frames: (s.frames === 'none' || s.frames === false) ? 'none' : 'all',
    shadow: !(s.shadow === false),
  };
  const budget = Object.assign({}, DragonScanCore.DEFAULT_BUDGET, sanitizeScanBudget(opts.budget));
  const control = _beginScanControl(opts);
  const startedAt = Date.now();
  try {
    if (_scanCancelled(control)) {
      return { chunks: [], total: 0, returned: 0, truncated: true, cursor: 'cur:0', revision: DragonScanCore.revisionFor([]),
        terminalReason: 'cancelled', retryable: false, scope, crossOriginFrames: 0,
        telemetry: { chunksScanned: 0, chunksDeduped: 0, bytesOut: 0, tokensEst: 0 }, source: 'dom' };
    }
    const inj = await chrome.scripting.executeScript({ target: { tabId }, func: _scanExtractInPage,
      args: [JSON.stringify({ refSensitiveSource: REF_SENSITIVE_TEXT_SOURCE, shadow: scope.shadow, frames: scope.frames, viewport: scope.viewport })] });
    const frames = (inj && inj[0] && inj[0].result) || [];
    // Cancellation observed AFTER in-page extraction: return `cancelled` without any
    // chunk processing (dedupe/hash/budget). A nested scan from scanSite shares the
    // caller's cancelToken, so a mid-crawl cancel lands here too (defect 4).
    if (_scanCancelled(control)) {
      return { chunks: [], total: 0, returned: 0, truncated: true, cursor: 'cur:0', revision: DragonScanCore.revisionFor([]),
        terminalReason: 'cancelled', retryable: false, scope, crossOriginFrames: 0,
        telemetry: { chunksScanned: 0, chunksDeduped: 0, bytesOut: 0, tokensEst: 0 }, source: 'dom' };
    }
    const disclosed = DragonScanCore.discloseFrames(frames);
    const cache = _scanCacheFor(tabId);
    const seenRefBasis = new Set();
    const enriched = disclosed.chunks.map((c) => {
      const text = String(c.text || '');
      const refBasis = String(c.refBasis || text);
      seenRefBasis.add(refBasis);
      const cached = cache.get(refBasis);
      // ref is derived from refBasis alone, so it is reusable even when text changed; the
      // hash/bytes/tokensEst triple is only reusable when the text itself is byte-identical.
      const ref = cached ? cached.ref : 'chunk:' + contentHash(refBasis).slice('sha256:'.length);
      let bytes, tokensEst, hash;
      if (cached && cached.text === text) { bytes = cached.bytes; tokensEst = cached.tokensEst; hash = cached.contentHash; }
      else {
        bytes = new TextEncoder().encode(text).length;
        tokensEst = DragonScanCore.estimateTokens(text);
        hash = contentHash(text);
      }
      cache.set(refBasis, { text, ref, bytes, tokensEst, contentHash: hash });
      return { role: c.role, heading: c.heading == null ? null : c.heading, text, rect: c.rect,
        ref, bytes, tokensEst, contentHash: hash };
    });
    // Bound cache memory to the current page's live elements — anything not re-observed this
    // scan (removed/replaced content) is pruned rather than kept forever.
    for (const key of cache.keys()) if (!seenRefBasis.has(key)) cache.delete(key);
    const elapsedMs = Date.now() - startedAt;
    const sel = DragonScanCore.selectChunks(enriched, { budget, elapsedMs, since: opts.since, cursor: opts.cursor });
    const retryable = ['budget-time', 'budget-bytes', 'budget-tokens'].includes(sel.terminalReason);
    const result = { chunks: sel.chunks, total: sel.total, returned: sel.returned, truncated: sel.truncated,
      revision: sel.revision, terminalReason: sel.terminalReason, retryable, scope,
      crossOriginFrames: disclosed.crossOriginFrames, telemetry: sel.telemetry, source: 'dom' };
    if (sel.truncated) result.cursor = sel.cursor;
    return result;
  } finally { _endScanControl(control); }
}

async function scanSite(tabId, opts) {
  opts = opts || {};
  // A bare cancel signal flips the flag on any live scan sharing the token and returns.
  if (opts.cancel === true && opts.cancelToken != null) {
    let signalled = 0; for (const c of _scanControls) if (c.token === String(opts.cancelToken)) { c.cancelled = true; signalled++; }
    return { ok: true, cancelled: true, signalled, terminalReason: 'cancelled', retryable: false };
  }
  const budget = Object.assign({}, DragonScanCore.DEFAULT_BUDGET, sanitizeScanBudget(opts.budget));
  const maxDepth = Number.isFinite(Number(opts.maxDepth)) ? Math.max(0, Math.floor(Number(opts.maxDepth))) : 2;
  const maxPages = Number.isFinite(Number(opts.maxPages)) ? Math.max(1, Math.floor(Number(opts.maxPages))) : 10;
  const respectRobots = opts.respectRobots !== false;
  const allowlist = Array.isArray(opts.allowlist) ? opts.allowlist : null;
  const control = _beginScanControl(opts);
  const startedAt = Date.now();
  try {
    let origin, startUrl, frontier, visited, pagesDone;
    if (opts.resume) {
      const cp = DragonScanCore.validateCheckpoint(opts.resume, opts.resume && opts.resume.origin);
      origin = cp.origin; startUrl = cp.startUrl; frontier = cp.frontier.slice();
      visited = new Set(cp.visited); pagesDone = cp.pagesDone.slice();
    } else {
      startUrl = opts.startUrl ? String(opts.startUrl) : await _scanTabUrl(tabId);
      const norm = _normalizeScanUrl(startUrl);
      if (!norm) return { ok: false, code: 'BAD_REQUEST', error: 'scanSite: could not resolve a start URL', terminalReason: 'error', retryable: false };
      origin = new URL(norm).origin; startUrl = norm;
      frontier = [{ url: norm, depth: 0 }]; visited = new Set(); pagesDone = [];
    }
    const originBase = origin + '/';

    let robotsRules = [];
    if (respectRobots) {
      try { const res = await fetch(origin + '/robots.txt', { credentials: 'omit' }); if (res && res.ok) robotsRules = DragonScanCore.parseRobots(await res.text()); } catch (_) {}
    }

    const pages = [], skippedByRobots = [], skippedByAllowlist = [], errors = [];
    let terminalReason = 'complete';
    // Three-axis budget is a running TOTAL across the whole crawl (BA D-B1b-3): bytes
    // and estimated tokens accumulate over pages; time is the wall clock since start.
    let spentBytes = 0, spentTokens = 0;

    while (frontier.length) {
      if (_scanCancelled(control)) { terminalReason = 'cancelled'; break; }
      if (Date.now() - startedAt > budget.timeMs) { terminalReason = 'budget-time'; break; }
      if (pagesDone.length >= maxPages) { terminalReason = 'cap-pages'; break; }
      const node = frontier.shift();
      const norm = _normalizeScanUrl(node.url);
      if (!norm || visited.has(norm)) continue;
      visited.add(norm);
      // `visited` means durably accounted for, not merely started. If cancel lands
      // while this page is navigating/settling/extracting, put it back at the head
      // of the checkpoint frontier and remove the premature visited marker. An
      // explicit resume must never skip the in-flight page.
      const keepResumable = (reason) => {
        visited.delete(norm);
        if (!frontier.some((entry) => _normalizeScanUrl(entry && entry.url) === norm)) {
          frontier.unshift({ url: norm, depth: node.depth });
        }
        terminalReason = reason;
      };
      const checkpointInFlight = () => keepResumable('cancelled');
      // Same-origin is an absolute hard fence — no redirect or link expands authority.
      if (!DragonScanCore.isSameOrigin(norm, originBase)) continue;
      if (respectRobots && !DragonScanCore.robotsAllows(new URL(norm).pathname, robotsRules)) { skippedByRobots.push(norm); continue; }
      if (allowlist && !DragonScanCore.allowlistAllows(norm, allowlist)) { skippedByAllowlist.push(norm); continue; }

      // Never begin a page with no byte/token budget left to scan it — keep it whole
      // and resumable, and stop with the exact axis. (Time is checked at loop top.)
      const remBytes = budget.bytes - spentBytes;
      const remTokens = budget.tokens - spentTokens;
      if (remBytes <= 0 || remTokens <= 0) { keepResumable(remBytes <= 0 ? 'budget-bytes' : 'budget-tokens'); break; }

      try {
        await _scanNavigate(tabId, norm, opts.navTimeoutMs);
        if (_scanCancelled(control)) { checkpointInFlight(); break; }
        try { await settle(tabId, { idleMs: 300, timeoutMs: 3000 }); } catch (_) {}
        if (_scanCancelled(control)) { checkpointInFlight(); break; }
        // Origin re-check happens NOW — immediately after navigation/settle and BEFORE
        // any content read. A same-origin request that redirected to a foreign origin
        // exposes zero content-derived chunks/hash/revision and is recorded honestly,
        // never extracted and never used to enqueue links (defect 2).
        const landed = _normalizeScanUrl(await _scanTabUrl(tabId));
        if (!landed || !DragonScanCore.isSameOrigin(landed, originBase)) {
          const code = landed ? 'CROSS_ORIGIN_REDIRECT' : 'LANDED_URL_UNAVAILABLE';
          errors.push({ url: norm, landedUrl: landed, code,
            terminalReason: 'error', retryable: false,
            error: landed ? 'scanSite redirect crossed the start origin' : 'scanSite could not verify the landed URL' });
          pagesDone.push(norm);
          pages.push({ url: norm, depth: node.depth, landedUrl: landed, originOk: false, crossOrigin: !!landed,
            chunks: 0, semanticChunks: [], returned: 0, total: 0, truncated: false, cursor: null,
            revision: null, crossOriginFrames: 0, terminalReason: 'error', telemetry: null });
          continue;
        }
        // A same-origin redirect cannot bypass either caller policy fence. Apply both
        // policies again to the LANDED URL before any page read, and account for the
        // landed target in visited so a later direct link cannot scan it twice.
        visited.add(landed);
        if (respectRobots && !DragonScanCore.robotsAllows(new URL(landed).pathname, robotsRules)) {
          skippedByRobots.push(landed); continue;
        }
        if (allowlist && !DragonScanCore.allowlistAllows(landed, allowlist)) {
          skippedByAllowlist.push(landed); continue;
        }
        const remTime = budget.timeMs - (Date.now() - startedAt);
        if (remTime <= 0) { keepResumable('budget-time'); break; }
        // Pass the crawl's REMAINING byte/token budget so a page truncates exactly when
        // the total is exhausted; the nested scan shares the caller's cancelToken.
        const pageResult = await scanPage(tabId, {
          budget: { timeMs: remTime, bytes: remBytes, tokens: remTokens },
          scope: opts.scope, cancelToken: opts.cancelToken });
        if (_scanCancelled(control)) { checkpointInFlight(); break; }
        spentBytes += (pageResult.telemetry && pageResult.telemetry.bytesOut) || 0;
        spentTokens += (pageResult.telemetry && pageResult.telemetry.tokensEst) || 0;
        const links = await _scanExtractLinks(tabId);
        // A page cut by the crawl's remaining byte/token/time budget is partial: it is
        // recorded with its OWN revision (never merged with a later re-scan) and kept
        // resumable at the frontier head so a resume re-reads it cleanly.
        const budgetPartial = pageResult.truncated && ['budget-bytes', 'budget-tokens', 'budget-time'].includes(pageResult.terminalReason);
        // Provenance: each page carries the actual returned semantic chunks plus the
        // metadata needed to prove them — revision, terminal reason, counts, origin/
        // landed URL and cross-origin marker. Count-only `chunks` stays for back-compat.
        pages.push({ url: norm, depth: node.depth, landedUrl: landed, originOk: true, crossOrigin: false,
          chunks: pageResult.returned, semanticChunks: pageResult.chunks, returned: pageResult.returned,
          total: pageResult.total, truncated: pageResult.truncated, cursor: pageResult.cursor || null,
          revision: pageResult.revision, crossOriginFrames: pageResult.crossOriginFrames,
          terminalReason: pageResult.terminalReason, partial: budgetPartial, telemetry: pageResult.telemetry });
        if (budgetPartial) { keepResumable(pageResult.terminalReason); break; }
        pagesDone.push(norm);
        if (node.depth < maxDepth) {
          for (const link of links) {
            // Relative hrefs are relative to the document that actually landed, not to
            // the pre-redirect request URL. Using `norm` here silently missed real pages.
            const abs = _normalizeScanUrl(link, landed);
            if (!abs || visited.has(abs)) continue;
            if (!DragonScanCore.isSameOrigin(abs, originBase)) continue;
            frontier.push({ url: abs, depth: node.depth + 1 });
          }
        }
      } catch (e) {
        // A page failure is recorded; other frontier pages may continue. No auto-retry.
        errors.push({ url: norm, terminalReason: 'error', retryable: true, error: String(e && e.message || e) });
        pagesDone.push(norm);
      }
    }

    const checkpoint = DragonScanCore.makeCheckpoint({ origin, startUrl, frontier, visited: [...visited], pagesDone });
    // Retryability follows the canonical telemetry.cjs#RETRYABLE_BY_REASON: only budget
    // cuts can be retried with a larger budget. cap-pages/cancelled/complete are not
    // retries — they are caller decisions or a clean finish (defect 7).
    const retryable = ['budget-time', 'budget-bytes', 'budget-tokens'].includes(terminalReason);
    const telemetry = { pagesScanned: pagesDone.length, pagesSkippedRobots: skippedByRobots.length,
      pagesSkippedAllowlist: skippedByAllowlist.length, pageErrors: errors.length,
      budgetBytesUsed: spentBytes, budgetTokensUsed: spentTokens };
    return { pages, pagesDone, skippedByRobots, skippedByAllowlist, errors, origin, startUrl,
      maxDepth, maxPages, respectRobots, terminalReason, retryable, checkpoint, telemetry, source: 'dom' };
  } catch (e) {
    return { ok: false, code: 'INTERNAL', error: String(e && e.message || e), terminalReason: 'error', retryable: false };
  } finally { _endScanControl(control); }
}

async function resolveRef(tabId, ref, opts) {
  const snapshot = await pageSnapshot(tabId, { ...(opts || {}), max: 20000, viewport: "document", frames: "all", shadow: true });
  const ambiguityMarker = String(ref || '').match(/:ambiguous:([0-9a-f]{64})$/);
  if (ambiguityMarker) {
    const ambiguousMatches = snapshot.elements.filter((candidate) => String(candidate.ref || '').endsWith(':ambiguous:' + ambiguityMarker[1]));
    return { ok: false, code: "REF_AMBIGUOUS", error: "Element reference relies on positional identity", ref,
      matches: ambiguousMatches.length || 1 };
  }
  const matches = snapshot.elements.filter((candidate) => candidate.ref === ref);
  if (matches.length > 1) return { ok: false, code: "REF_AMBIGUOUS", error: "Element reference matches more than one current element", ref, matches: matches.length };
  return matches.length === 1 ? { ok: true, ref, element: matches[0], source: snapshot.source }
    : { ok: false, code: "REF_STALE", error: "Element reference is no longer present", ref };
}

async function elementAtPoint(tabId, x, y) {
  const inj = await chrome.scripting.executeScript({ target: { tabId },
    func: (X, Y) => { const el = document.elementFromPoint(X, Y); if (!el) return null;
      const chain = []; let p = el; for (let k = 0; k < 6 && p && p !== document.documentElement; k++) { const cs = getComputedStyle(p);
        chain.push({ tag: p.tagName.toLowerCase(), cls: String(p.className || '').slice(0, 40), pos: cs.position, z: cs.zIndex }); p = p.parentElement; }
      const r = el.getBoundingClientRect();
      return { tag: el.tagName.toLowerCase(), role: el.getAttribute('role'), text: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 80),
        x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height), chain }; },
    args: [Math.round(x), Math.round(y)] });
  return (inj && inj[0] && inj[0].result) || null;
}

// ── C2: visual privacy masks ────────────────────────────────────────────────
// Opaque boxes over secret / field-declared PII controls (and over every visible
// frame Dragon cannot read), installed BEFORE any pixel path can read the page and
// taken down in a guaranteed cleanup path. The in-page layer re-syncs itself so a
// recording stays masked while the page moves. Every call is timeout-guarded: a
// wedged tab must never hold a capture hostage.
const PRIVACY_MASK_LAYER_ID = "__db_privacy_mask";
const PRIVACY_MASK_MAX_RECTS = 64;
const PRIVACY_MASK_FAILURE_REASONS = new Set(["mask-missing", "mask-detached", "mask-hidden", "uncovered-secret", "uncovered-pii", "uncovered-frame", "mask-not-rendered", "mask attestation unavailable", "injection-timeout", "injection-error"]);
function recordPrivacyMaskFailure(recording, reason) {
  const key = PRIVACY_MASK_FAILURE_REASONS.has(reason) ? reason : "injection-error";
  recording.maskFailures = (recording.maskFailures || 0) + 1;
  recording.maskFailureReasons ||= {};
  recording.maskFailureReasons[key] = (recording.maskFailureReasons[key] || 0) + 1;
}
function recordRecordingNavigationSkip(recording, reason) {
  recording.navigationSkips = (recording.navigationSkips || 0) + 1;
  recording.navigationSkipReasons ||= {};
  recording.navigationSkipReasons[reason] = (recording.navigationSkipReasons[reason] || 0) + 1;
}
// C2 — a recorder frame whose mask could not be attested is never pushed, whatever
// this returns. This only decides how the recording accounts for the dropped frame.
// A document transition is proven by the browser itself: the navigation generation
// that tabs.onUpdated bumps, or a documentId (assigned by Chrome, not the page) that
// differs from the attested document. tabs.onUpdated can trail the commit that broke
// the attestation by tens of milliseconds, so the generation proof is awaited for a
// bounded grace window, but only when Chrome itself reported that the attested
// document went away (frame removed, execution context destroyed, page no longer
// injectable). A page that merely did not answer (injection timeout: a busy main
// thread) or failed for another reason is no evidence of a navigation, and a history
// change that lands after the failure must not turn it into a skip. Tab status alone
// is never proof. Without proof the miss stays a privacy failure of the current
// document (fail closed for the whole recording).
// `attestedDocumentId` must be the document attested BEFORE this frame's attempt
// (grab() snapshots it): the mask restore of a new document may update
// rec.lastMaskDocumentId while a proof is running.
const RECORDING_NAVIGATION_GRACE_STEPS = 30; // x 25 ms, about 750 ms
const RECORDING_STOP_NAVIGATION_MAX_MS = 10000; // longest navigation gap a stop may close as a skip
const RECORDING_DOCUMENT_GONE = new Set(["frame-removed", "context-invalidated", "page-inaccessible"]);
// How a failed mask injection failed, from Chrome's own message: the recorder only
// waits for a trailing navigation when the attested document is reported gone.
function privacyInjectionDiagnostic(message) {
  message = String(message || "");
  return /frame.*removed|frame.*not found|No frame with id/i.test(message) ? 'frame-removed' :
    // Before target-closed: "Inspected target navigated or closed" is CDP's word for a navigation.
    /context.*invalidated|execution context.*destroyed|Inspected target navigated|Cannot find context with specified id/i.test(message) ? 'context-invalidated' :
    /No tab with id|tab.*closed|target.*closed|No target with given id/i.test(message) ? 'target-closed' :
    /Cannot access contents|Cannot access a chrome|showing error page|Missing host permission/i.test(message) ? 'page-inaccessible' :
    /timed out/i.test(message) ? 'script-timeout' : 'other';
}
async function recordingNavigationProof(rec, lease, attestedDocumentId, observed) {
  const observedDocumentId = observed && observed.documentId;
  // The failed read answered from the attested document itself: Chrome proves no
  // document transition happened, so no later or concurrent generation bump (an
  // in-page pushState, a click that navigates afterwards) may turn it into a skip.
  if (observedDocumentId && attestedDocumentId) return observedDocumentId === attestedDocumentId ? null : "document";
  // A mask restore runs inside its own navigation (maskNavigating is already set); only a
  // newer navigation proves anything there.
  const moved = () => (!lease.restore && rec.maskNavigating === true) || rec.navigationGeneration !== lease.generation;
  if (moved()) return "generation";
  if (observedDocumentId || !RECORDING_DOCUMENT_GONE.has(observed && observed.maskDiagnostic)) return null;
  for (let step = 0; step < RECORDING_NAVIGATION_GRACE_STEPS; step++) {
    await _nap(25);
    if (moved()) return "generation";
  }
  return null;
}
// Mask rendering contract (adversarial review 2026-10-28). The DOM checks below
// (node identity, inline styles, geometry, coverage) never see the final raster:
// a page stylesheet's filter or clip-path on the layer, a password inside a
// top-layer <dialog> painting above z-index 2147483647, and a control in a shadow
// root or a frame all passed them while the bytes showed the secret. So:
//  1. Pins. Every property that changes how the layer or a box paints is fixed
//     with !important twice: in a USER-origin stylesheet (chrome.scripting.insertCSS;
//     a user !important declaration outranks every page declaration, inline or not)
//     and inline (an element-attached !important outranks every page stylesheet,
//     the fallback when the user sheet could not be inserted). Box geometry is
//     inline !important, so no page rule moves or shrinks a box.
//  2. Top layer. The layer is a manual popover that every pre-shutter sync raises
//     again, so it paints above the page's modal dialogs, popovers and fullscreen
//     element, and no ancestor transform, filter, clip or opacity reaches it.
//  3. Scope. Controls come from the document, every open shadow root (and the
//     closed root of a custom element, through chrome.dom), and every same-origin
//     frame placed into top-level coordinates. A visible frame Dragon cannot read
//     (cross-origin, plugin) or cannot place exactly (transformed) is covered whole.
//  4. Bytes. After every shutter the captured image itself is decoded and every
//     box must show as opaque mask black in it (maskRenderCheck): whatever the page
//     did, a box that does not show as a box withholds the bytes.
//
// Inline `!important` so a page stylesheet cannot neutralize the layer, and the
// re-sync tick re-asserts both the style and the layer's attachment — a page that
// deletes or hides the mask gets it back within one tick, and attestPrivacyMasks
// refuses the shutter in the window before that.
//
// Tamper evidence across the shutter (review 2026-10-28): a pre-shutter attestation
// heals the layer first, so the bytes are taken after a fresh sync. The post-shutter
// check must NOT heal: healing there erased a page's removal of the layer between
// the pre-shutter attestation and the shutter (an e2e frame persisted an unmasked
// password that way). So a pre-shutter attestation takes a HOLD (the timer re-sync
// pauses; a hold older than 3 s is stale and no longer pauses) and records the
// sync's serial and tamper count; the post-shutter check verifies in place: the very
// layer and box nodes the last sync made, their unedited inline styles, no re-sync
// and no repaired tampering since the hold, then coverage. Tampering is a privacy
// failure; an intact mask that no longer covers a control that moved during the
// shutter only drops those bytes ("mask-moved").
const PRIVACY_MASK_PIN_CSS = "display:block !important;visibility:visible !important;opacity:1 !important;" +
  "filter:none !important;backdrop-filter:none !important;-webkit-backdrop-filter:none !important;" +
  "mix-blend-mode:normal !important;isolation:auto !important;clip-path:none !important;clip:auto !important;" +
  "mask:none !important;-webkit-mask:none !important;-webkit-mask-box-image:none !important;" +
  "transform:none !important;translate:none !important;rotate:none !important;scale:none !important;" +
  "offset-path:none !important;perspective:none !important;backface-visibility:visible !important;zoom:1 !important;" +
  "content-visibility:visible !important;contain:none !important;view-transition-name:none !important;" +
  "margin:0 !important;padding:0 !important;border:0 none !important;outline:0 none !important;" +
  "box-shadow:none !important;border-radius:0 !important;box-sizing:border-box !important;" +
  "min-width:0 !important;min-height:0 !important;max-width:none !important;max-height:none !important;" +
  "overflow:visible !important;animation:none !important;transition:none !important;" +
  "forced-color-adjust:none !important;pointer-events:none !important;float:none !important;";
const PRIVACY_MASK_LAYER_CSS = "position:fixed !important;inset:0 !important;width:auto !important;height:auto !important;" +
  "z-index:2147483647 !important;background:transparent !important;" + PRIVACY_MASK_PIN_CSS;
const PRIVACY_MASK_BOX_CSS = "position:absolute !important;background:#000 !important;" + PRIVACY_MASK_PIN_CSS;
const PRIVACY_MASK_USER_CSS = "#__db_privacy_mask{" + PRIVACY_MASK_LAYER_CSS + "}" +
  "#__db_privacy_mask>div{" + PRIVACY_MASK_BOX_CSS + "}" +
  "#__db_privacy_mask::backdrop{background:transparent !important;filter:none !important;backdrop-filter:none !important;opacity:0 !important;}" +
  "#__db_privacy_mask::before,#__db_privacy_mask::after,#__db_privacy_mask>div::before,#__db_privacy_mask>div::after" +
  "{content:none !important;display:none !important;}";
const PRIVACY_MASK_HOLD_MS = 3000;
// How often the mask scan asks chrome.dom about every built-in element that may host a closed shadow root.
const PRIVACY_MASK_CLOSED_SWEEP_MS = 1000;
// A screenshot whose post-shutter check found an intact mask that missed a moved control (an animation, a
// transition, a smooth scroll) takes up to this many shutters in all, CAPTURE_MASK_MOVED_NAP_MS apart (about a
// second in all), before it is refused; a recorder frame is simply dropped.
const CAPTURE_MASK_MOVED_SHUTTERS = 4;
const CAPTURE_MASK_MOVED_NAP_MS = 150;
// A recording's first frame, when only dropped, is taken again up to this many times in all.
const REC_INITIAL_FRAME_ATTEMPTS = 8;
const REC_INITIAL_FRAME_RETRY_MS = 125;
// A recorder shutter that is in flight when the tab starts navigating can hang until the 5-second
// CDP timeout: Chrome may drop the copy request with the old document's surface. Those bytes would
// be dropped anyway (the frame straddles a navigation), so the recorder stops waiting once it sees
// the navigation, and a late answer is discarded unread. Without this, one reload could leave a
// five-second hole in the recording.
const REC_SHUTTER_NAV_POLL_MS = 50;
const REC_SHUTTER_ABANDONED = Object.freeze({ abandoned: "navigation" });
function recorderShutter(tabId, params, rec, lease) {
  const shutter = _cmd(tabId, "Page.captureScreenshot", params);
  shutter.catch(() => {}); // an abandoned shutter may still fail later; nobody reads it
  let timer = null, settled = false;
  const navigated = () => rec.maskNavigating === true || rec.navigationGeneration !== lease.generation;
  const navigation = new Promise((resolve) => {
    const tick = () => {
      if (settled) return;
      if (navigated()) { resolve(REC_SHUTTER_ABANDONED); return; }
      timer = setTimeout(tick, REC_SHUTTER_NAV_POLL_MS);
    };
    timer = setTimeout(tick, REC_SHUTTER_NAV_POLL_MS);
  });
  return Promise.race([shutter, navigation]).finally(() => { settled = true; clearTimeout(timer); });
}
// The injected scan: the one definition of which pixels must be covered, shared by
// the re-sync tick, the pre-shutter sync and the post-shutter verification (the
// installer leaves it on the isolated world's global for attestPrivacyMasks).
async function _verifyBlankTabViaCdp(tabId) {
  try {
    const tab = await _to("tabs.get", chrome.tabs.get(tabId), 1500);
    const tabUrl = String((tab && (tab.url || tab.pendingUrl)) || "").trim().toLowerCase();
    if (tabUrl !== "about:blank") return null;
    await ensureDbg(tabId);
    const ev = await _cmd(tabId, "Runtime.evaluate", {
      expression: "JSON.stringify({ url: String(document.URL || ''), ready: String(document.readyState || ''), controls: document.querySelectorAll('input,textarea,select,iframe,frame,object,embed,fencedframe').length, iw: innerWidth || 0, ih: innerHeight || 0 })",
      returnByValue: true,
    });
    const raw = ev && ev.result && ev.result.value;
    if (typeof raw !== "string") return null;
    const info = JSON.parse(raw);
    if (String(info.url || "").trim().toLowerCase() !== "about:blank" || Number(info.controls) !== 0) return null;
    return info;
  } catch (_) {
    return null;
  }
}
async function installPrivacyMasks(tabId, opts) {
  const rawMask = opts && typeof opts === "object" ? (opts.maskMode !== undefined ? opts.maskMode : opts.mask) : undefined;
  const maskMode = rawMask === "secrets" ? "secrets" : "strict";
  // The user-origin pin sheet goes in first; without it the inline pins still hold
  // against every page stylesheet, and the render check judges the bytes either way.
  let pinned = false;
  try {
    if (chrome.scripting && typeof chrome.scripting.insertCSS === "function") {
      await _to("insertPrivacyMaskCss", chrome.scripting.insertCSS({ target: { tabId }, css: PRIVACY_MASK_USER_CSS, origin: "USER" }), 1500);
      pinned = true;
    }
  } catch (_) { pinned = false; }
  try {
    const inj = await _to("installPrivacyMasks", chrome.scripting.executeScript({
      target: { tabId },
      func: (layerId, secretSource, piiSource, piiTypes, maxRects, layerCss, boxCss, holdMs, closedSweepMs, reveal, maskMode) => {
        const secretsOnly = maskMode === "secrets";
        const secretRe = new RegExp(secretSource, "i"), piiRe = new RegExp(piiSource, "i");
        // 1.6.11 revealTestData: a PII control (never a secret one) that holds test data stays
        // visible so a verifier can grade it — an email at a domain reserved for testing
        // (RFC 2606/6761), or a value Dragon itself typed during this recording. Off by default.
        self.__dbPrivacyReveal = reveal && Array.isArray(reveal.values) ? { values: reveal.values.slice() } : null;
        const TEST_EMAIL_RE = /^[^\s@]+@(?:[a-z0-9-]+\.)*(?:example\.(?:com|net|org)|example|test|invalid|localhost)$/i;
        const testData = (el) => {
          const r = self.__dbPrivacyReveal;
          if (!r) return false;
          const value = String(el.value == null ? "" : el.value).trim();
          return !!value && (r.values.indexOf(value) >= 0 || TEST_EMAIL_RE.test(value));
        };
        // Mirror of DragonRedaction.privacyControlKind — an injected function cannot
        // see the worker scope, so it is rebuilt from the same two policy sources.
        const privacyControlKind = (el) => {
          const type = String(el.type || "").toLowerCase();
          const declared = [el.name, el.id, el.autocomplete].filter(Boolean).join(" ");
          if (type === "password" || secretRe.test(declared)) return "secret";
          if (piiTypes.indexOf(type) >= 0 || piiRe.test(declared)) return "pii";
          return null;
        };
        const CONTROLS = { input: 1, textarea: 1, select: 1 };
        const FRAMES = { iframe: 1, frame: 1, object: 1, embed: 1, fencedframe: 1 };
        const TOP_LAYER = ":modal,:popover-open,:fullscreen";
        const MAX_DEPTH = 8;
        // Open roots directly; a closed root through chrome.dom (the isolated world may read it,
        // the page's own scripts may not), on every element attachShadow accepts as a host: a
        // custom element or one of the built-in hosts (review round 2: a closed root on a plain
        // <div> hid its password from a scan that only pierced custom elements).
        // Asking chrome.dom about every <div> on every scan cost a 22k-element page more than half
        // its recording frame rate, so built-in hosts are asked in a sweep at most every closedSweepMs,
        // when a MutationObserver saw them inserted since, and while known to hold a closed root. A
        // custom element is asked every time (there are few). A closed root attached to a built-in
        // element after its insertion is found by the next sweep.
        const SHADOW_HOSTS = { article: 1, aside: 1, blockquote: 1, body: 1, div: 1, footer: 1, h1: 1, h2: 1, h3: 1, h4: 1,
          h5: 1, h6: 1, header: 1, main: 1, nav: 1, p: 1, section: 1, span: 1 };
        const HOST_SELECTOR = Object.keys(SHADOW_HOSTS).join(",");
        const piercing = typeof chrome === "object" && chrome && chrome.dom && typeof chrome.dom.openOrClosedShadowRoot === "function";
        const closedHosts = new Set(), pendingHosts = new Set();
        let lastClosedSweep = 0, sweeping = false;
        const closedRootOf = (el) => { try { return chrome.dom.openOrClosedShadowRoot(el) || null; } catch (_) { return null; } };
        const shadowOf = (el) => {
          if (el.shadowRoot) return el.shadowRoot;
          if (!piercing) return null;
          const name = String(el.localName || "");
          if (name.indexOf("-") > 0) return closedRootOf(el);
          if (SHADOW_HOSTS[name] !== 1) return null;
          if (!sweeping && !pendingHosts.has(el) && !closedHosts.has(el)) return null;
          pendingHosts.delete(el);
          const root = closedRootOf(el);
          if (root) closedHosts.add(el); else closedHosts.delete(el);
          return root;
        };
        if (self.__dbPrivacyMaskObserver) { try { self.__dbPrivacyMaskObserver.disconnect(); } catch (_) {} self.__dbPrivacyMaskObserver = null; }
        if (piercing && typeof MutationObserver === "function" && document.documentElement) {
          const observer = new MutationObserver((records) => {
            for (const record of records) {
              for (const node of record.addedNodes) {
                if (!node || node.nodeType !== 1) continue;
                if (SHADOW_HOSTS[String(node.localName || "")] === 1) pendingHosts.add(node);
                const inner = typeof node.querySelectorAll === "function" ? node.querySelectorAll(HOST_SELECTOR) : [];
                // A large insertion is cheaper to sweep than to queue.
                if (inner.length + pendingHosts.size > 4000) { pendingHosts.clear(); lastClosedSweep = 0; continue; }
                for (let i = 0; i < inner.length; i++) pendingHosts.add(inner[i]);
              }
            }
          });
          try { observer.observe(document.documentElement, { childList: true, subtree: true }); self.__dbPrivacyMaskObserver = observer; } catch (_) {}
        }
        const clipTo = (r, clip, ox, oy) => {
          const left = Math.max(r.left + ox, clip.left), top = Math.max(r.top + oy, clip.top);
          const right = Math.min(r.right + ox, clip.right), bottom = Math.min(r.bottom + oy, clip.bottom);
          return right - left >= 1 && bottom - top >= 1 ? { left, top, right, bottom, width: right - left, height: bottom - top } : null;
        };
        // A top-level control keeps its full rectangle (the inclusive viewport test the
        // mask always had); a control inside a frame is clipped to what the frame shows.
        const place = (r, ctx) => {
          if (!(r.width >= 1 && r.height >= 1)) return null;
          if (ctx.nested) return clipTo(r, ctx.clip, ctx.ox, ctx.oy);
          if (r.right < 0 || r.bottom < 0 || r.left > innerWidth || r.top > innerHeight) return null;
          return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
        };
        const styleOf = (el) => {
          try {
            const view = el.ownerDocument && el.ownerDocument.defaultView;
            return view && typeof view.getComputedStyle === "function" ? view.getComputedStyle(el) : null;
          } catch (_) { return null; }
        };
        // A frame's controls can be placed exactly only through a pure translation: no
        // transform, rotate, scale or zoom on the frame or on any flat-tree ancestor.
        const translatedOnly = (el) => {
          for (let n = el, guard = 0; n && guard < 512; guard++) {
            const cs = styleOf(n);
            if (!cs) return false;
            if ((cs.transform && cs.transform !== "none") || (cs.rotate && cs.rotate !== "none") ||
                (cs.scale && cs.scale !== "none") || (cs.zoom && cs.zoom !== "1" && cs.zoom !== "normal")) return false;
            n = n.parentElement || (n.parentNode && n.parentNode.host) || null;
          }
          return true;
        };
        const holdsPrivate = (root, depth) => {
          if (depth > MAX_DEPTH) return true;
          const all = root.querySelectorAll("*");
          for (let i = 0; i < all.length; i++) {
            const el = all[i], name = String(el.localName || "");
            if (CONTROLS[name] === 1 && privacyControlKind(el)) return true;
            if (FRAMES[name] === 1) return true;
            const sr = shadowOf(el);
            if (sr && holdsPrivate(sr, depth)) return true;
          }
          return false;
        };
        const scan = () => {
          sweeping = piercing && Date.now() - lastClosedSweep >= closedSweepMs;
          if (sweeping) { lastClosedSweep = Date.now(); closedHosts.clear(); pendingHosts.clear(); }
          const targets = []; let topLayer = 0, frames = 0;
          const raisedRects = [];
          const visit = (root, ctx, depth) => {
            try {
              const raised = root.querySelectorAll(TOP_LAYER);
              for (let i = 0; i < raised.length; i++) {
                if (raised[i].id === layerId) continue;
                topLayer++;
                // Where the page's own top-layer content is: a modal element, or one whose ::backdrop
                // paints anything, spans the viewport; otherwise its own box.
                if (raisedRects.length < 32) {
                  const el = raised[i], b = el.getBoundingClientRect();
                  let spans = false;
                  try {
                    const bd = getComputedStyle(el, "::backdrop");
                    const alpha = /rgba?\(([^)]+)\)/.exec(String(bd.backgroundColor || ""));
                    const channels = alpha ? alpha[1].split(",").map(Number) : [0, 0, 0, 0];
                    spans = el.matches(":modal") || (channels.length > 3 ? channels[3] > 0 : !!alpha) ||
                      (bd.backgroundImage && bd.backgroundImage !== "none") || (bd.backdropFilter && bd.backdropFilter !== "none");
                  } catch (_) { spans = true; }
                  raisedRects.push(spans ? { x: 0, y: 0, w: innerWidth, h: innerHeight } : { x: b.left + ctx.ox, y: b.top + ctx.oy, w: b.width, h: b.height });
                }
              }
            } catch (_) {}
            const all = root.querySelectorAll("*");
            for (let i = 0; i < all.length; i++) {
              const el = all[i];
              if (el.id === layerId) continue;
              const name = String(el.localName || "");
              if (CONTROLS[name] === 1) {
                const kind = privacyControlKind(el);
                const skipInSecrets = secretsOnly && (kind !== "secret" || (String(el.type || "").toLowerCase() !== "password" && !String(el.value == null ? "" : el.value).trim()));
                if (kind && !skipInSecrets && !(kind === "pii" && testData(el))) { const rect = place(el.getBoundingClientRect(), ctx); if (rect) targets.push({ kind, rect }); }
              } else if (FRAMES[name] === 1) {
                frames++;
                visitFrame(el, ctx, depth);
              }
              const sr = shadowOf(el);
              if (sr) visit(sr, ctx, depth);
            }
          };
          const visitFrame = (el, ctx, depth) => {
            // An <object> without a nested browsing context (an image) has no document to hide anything in. Its type
            // attribute is never trusted for this: <object type="image/png"> can still load an HTML document.
            if (el.localName === "object") {
              let nested = true;
              try { nested = !!(el.contentWindow || el.contentDocument); } catch (_) { nested = true; }
              if (!nested) return;
            }
            const r = el.getBoundingClientRect();
            const outer = place(r, ctx);
            if (!outer) return;
            const cs = styleOf(el);
            if (cs && (cs.visibility === "hidden" || cs.visibility === "collapse")) return;
            let doc = null;
            try { doc = el.contentDocument || null; } catch (_) { doc = null; }
            // Unreadable (cross-origin, plugin, too deep): covered whole only in 'strict' mode.
            if (!doc || !doc.documentElement || depth >= MAX_DEPTH) { if (!secretsOnly) targets.push({ kind: "frame", rect: outer }); return; }
            if (!cs || !translatedOnly(el)) {
              if (!secretsOnly && holdsPrivate(doc, depth + 1)) targets.push({ kind: "frame", rect: outer });
              return;
            }
            const pl = parseFloat(cs.paddingLeft) || 0, pt = parseFloat(cs.paddingTop) || 0;
            const pr = parseFloat(cs.paddingRight) || 0, pb = parseFloat(cs.paddingBottom) || 0;
            const cx = r.left + (el.clientLeft || 0) + pl, cy = r.top + (el.clientTop || 0) + pt;
            const content = { left: cx, top: cy, right: cx + Math.max(0, (el.clientWidth || 0) - pl - pr),
              bottom: cy + Math.max(0, (el.clientHeight || 0) - pt - pb) };
            const inner = clipTo(content, ctx.clip, ctx.ox, ctx.oy);
            if (!inner) return;
            visit(doc, { ox: ctx.ox + cx, oy: ctx.oy + cy, clip: inner, nested: true }, depth + 1);
          };
          visit(document, { ox: 0, oy: 0, clip: { left: 0, top: 0, right: innerWidth, bottom: innerHeight }, nested: false }, 0);
          return { targets, topLayer, frames, raisedRects };
        };
        if (self.__dbPrivacyMaskSync) { clearInterval(self.__dbPrivacyMaskSync); self.__dbPrivacyMaskSync = null; }
        const stale = document.getElementById(layerId); if (stale) stale.remove();
        const layer = document.createElement("div");
        layer.id = layerId;
        layer.setAttribute("aria-hidden", "true");
        const popover = typeof layer.showPopover === "function" && typeof layer.hidePopover === "function";
        if (popover) layer.setAttribute("popover", "manual");
        let masked = 0, rects = [], serial = 0, tampered = 0;
        const holds = self.__dbPrivacyMaskHolds = new Map();
        const held = () => {
          const now = Date.now();
          for (const [token, at] of holds) if (now - at > holdMs) holds.delete(token);
          return holds.size > 0;
        };
        const isOpen = () => { try { return popover && layer.matches(":popover-open"); } catch (_) { return false; } };
        // Top-layer order is the order of showing: hide-and-show puts the layer above every
        // dialog, popover or fullscreen element the page opened since the last raise.
        const raise = (force) => {
          if (!popover || !layer.isConnected) return false;
          try {
            if (layer.getAttribute("popover") !== "manual") layer.setAttribute("popover", "manual");
            if (isOpen()) { if (!force) return true; layer.hidePopover(); }
            layer.showPopover();
          } catch (_) {}
          return isOpen();
        };
        const sync = (force) => {
          // A capture between its shutter and its post-shutter check owns the layer as
          // it is; only that check (or a fresh pre-shutter attestation) may move on.
          if (!force && held()) return null;
          const prev = self.__dbPrivacyMaskState;
          if (prev && prev.layer === layer) {
            const kids = Array.prototype.slice.call(layer.children);
            const intact = layer.parentNode === document.documentElement && layer.style.cssText === prev.layerCss &&
              (!prev.popover || isOpen()) && kids.length === prev.boxes.length &&
              kids.every((kid, i) => kid === prev.boxes[i] && kid.style.cssText === prev.boxCss[i]);
            if (!intact) tampered++;
          }
          // Re-assert style and attachment every tick: this is what makes the mask
          // survive a page that removes the node or overrides its CSS.
          layer.style.cssText = layerCss;
          if (document.documentElement && layer.parentNode !== document.documentElement) {
            document.documentElement.appendChild(layer);
          }
          const found = scan();
          const boxes = []; rects = []; masked = 0;
          for (const target of found.targets) {
            const r = target.rect;
            const box = document.createElement("div");
            box.style.cssText = "left:" + r.left + "px !important;top:" + r.top + "px !important;width:" + r.width +
              "px !important;height:" + r.height + "px !important;" + boxCss;
            boxes.push(box); masked++;
            if (rects.length < maxRects) rects.push({ kind: target.kind, x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height) });
          }
          layer.replaceChildren(...boxes);
          // Only a page with top-layer elements of its own can paint above an open layer, so only
          // then does a pre-shutter sync hide and show it again (a page's toggle listeners see
          // nothing of Dragon on an ordinary page).
          const open = raise(force && found.topLayer > 0);
          serial++;
          // What this sync made, for the post-shutter integrity check: our own nodes, unedited,
          // and a digest of where the boxes are (a re-sync that moved nothing is harmless).
          const boxCssList = boxes.map((box) => box.style.cssText);
          let geometry = 5381;
          for (const ch of boxCssList.join("|")) geometry = ((geometry * 33) ^ ch.charCodeAt(0)) >>> 0;
          self.__dbPrivacyMaskState = { layer, layerCss: layer.style.cssText, boxes, boxCss: boxCssList,
            geometry: boxes.length + ":" + geometry, serial, tampered, popover: open };
          return found;
        };
        self.__dbPrivacyMaskState = null;
        self.__dbPrivacyMaskScan = scan;
        self.__dbPrivacyMaskRefresh = () => sync(true);
        sync(true);
        self.__dbPrivacyMaskSync = setInterval(() => sync(false), 250);
        const state = self.__dbPrivacyMaskState;
        return { masked, rects, topLayer: !!(state && state.popover) };
      },
      args: [PRIVACY_MASK_LAYER_ID, SECRET_FIELD_SOURCE, PII_FIELD_SOURCE, PII_CONTROL_TYPES, PRIVACY_MASK_MAX_RECTS,
        PRIVACY_MASK_LAYER_CSS, PRIVACY_MASK_BOX_CSS, PRIVACY_MASK_HOLD_MS, PRIVACY_MASK_CLOSED_SWEEP_MS,
        _rec[tabId] && _rec[tabId].revealTestData ? { values: _rec[tabId].revealTestData.values.slice(-200) } : null, maskMode],
    }), 2000);
    const result = inj && inj[0] && inj[0].result;
    if (!result) return { privacyMasked: false, maskedRects: [], maskedCount: 0 };
    return { privacyMasked: true, maskedRects: result.rects, maskedCount: result.masked, documentId: inj[0].documentId || null,
      maskPinned: pinned, maskTopLayer: result.topLayer === true };
  } catch (e) {
    const msg = String((e && e.message) || e);
    if (/Cannot access contents of url/i.test(msg)) {
      const blank = await _verifyBlankTabViaCdp(tabId);
      if (blank) {
        return { privacyMasked: true, maskedRects: [], maskedCount: 0, documentId: "about:blank",
          blankDocument: true, maskPinned: false, maskTopLayer: false };
      }
    }
    // Fail CLOSED: no attestation, so the bridge refuses to persist these bytes.
    return { privacyMasked: false, maskedRects: [], maskedCount: 0, maskError: msg.slice(0, 120),
      maskDiagnostic: privacyInjectionDiagnostic(msg) };
  }
}
// C2 — LIVE re-attestation. installPrivacyMasks is a statement about the past: a
// page can delete the layer, hide it, or shrink a box between install and the
// shutter. This re-reads the CURRENT page with the installer's own scan (document,
// shadow roots, same-origin frames, unreadable frames as wholes) and answers one
// question — is every on-screen secret/PII control right now sitting under a
// connected, opaque, visible box? A `false` here stops the byte. Whether the boxes
// actually PAINTED is a question about the bytes: maskRenderCheck answers it after
// the shutter.
// opts.hold — a shutter follows: heal, attest, then hold the layer (see above) and
//   return holdToken plus the sync's maskSerial/maskTampered.
// opts.verifyOnly + opts.expect (that pre-shutter result) — after the shutter: verify
//   in place without healing, release the hold, and return renderGeometry (the
//   attested boxes and the viewport) for the byte check.
async function attestPrivacyMasks(tabId, opts) {
  opts = opts || {};
  const mode = opts.verifyOnly ? "verify" : opts.hold ? "hold" : "check";
  const expect = opts.expect || {};
  try {
    const inj = await _to("attestPrivacyMasks", chrome.scripting.executeScript({
      target: { tabId },
      func: (layerId, maxRects, mode, expect) => {
        const holds = self.__dbPrivacyMaskHolds instanceof Map ? self.__dbPrivacyMaskHolds : null;
        try {
          // Scroll/disclosure/layout can expose a sensitive control between the
          // 250ms timer ticks. Refresh synchronously in the same injected task as
          // attestation so the following screenshot never relies on stale geometry.
          // Never after a shutter: there the layer is checked exactly as it is.
          let found = null;
          if (mode !== "verify" && typeof self.__dbPrivacyMaskRefresh === "function") found = self.__dbPrivacyMaskRefresh();
          const scan = self.__dbPrivacyMaskScan;
          const layer = document.getElementById(layerId);
          if (!layer || typeof scan !== "function") return { ok: false, reason: "mask-missing" };
          const root = document.documentElement;
          const connected = !!root && (layer.parentNode === root || (typeof root.contains === "function" && root.contains(layer)));
          if (!connected) return { ok: false, reason: "mask-detached" };
          let moved = false;
          if (mode === "verify") {
            const state = self.__dbPrivacyMaskState;
            const kids = Array.prototype.slice.call(layer.children);
            let open = false; try { open = layer.matches(":popover-open"); } catch (_) {}
            const intact = !!state && state.layer === layer && state.tampered === expect.tampered &&
              layer.style.cssText === state.layerCss && (!state.popover || open) && kids.length === state.boxes.length &&
              kids.every((kid, i) => kid === state.boxes[i] && kid.style.cssText === state.boxCss[i]);
            if (!intact) return { ok: false, reason: "mask-detached" };
            // Another capture's pre-shutter re-sync may run concurrently (a nested screenshot
            // during a recording). It is harmless unless it moved the boxes: then the bytes may
            // predate the move, so they are dropped, but nothing was tampered with.
            if (state.serial !== expect.serial && state.geometry !== expect.geometry) moved = true;
          }
          const styleOf = (el) => (typeof getComputedStyle === "function" ? getComputedStyle(el) : null);
          const shown = (el) => {
            const cs = styleOf(el);
            if (!cs) return false;
            if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse") return false;
            const opacity = cs.opacity === "" || cs.opacity == null ? 1 : Number(cs.opacity);
            return !(opacity < 1);
          };
          const opaque = (el) => {
            if (!shown(el)) return false;
            const parts = /^rgba?\(([^)]+)\)$/.exec(String((styleOf(el) || {}).backgroundColor || ""));
            if (!parts) return false;
            const channels = parts[1].split(",").map((v) => parseFloat(v));
            return channels.length < 4 || channels[3] >= 1;
          };
          if (!shown(layer)) return { ok: false, reason: "mask-hidden" };
          const boxes = Array.prototype.slice.call(layer.children).filter(opaque).map((b) => b.getBoundingClientRect());
          // 1px slack absorbs sub-pixel layout rounding, not a deliberately shrunk box.
          const covers = (r) => boxes.some((b) => b.left <= r.left + 1 && b.top <= r.top + 1 && b.right >= r.right - 1 && b.bottom >= r.bottom - 1);
          if (!found) found = scan();
          let masked = 0; const rects = [];
          for (const target of found.targets) {
            const r = target.rect;
            // In place after a shutter, an intact mask that misses a control means the
            // control moved under the shutter: its bytes are dropped, not a tamper.
            if (!covers(r)) return { ok: false, reason: mode === "verify" ? "mask-moved" : "uncovered-" + target.kind };
            masked++;
            if (rects.length < maxRects) rects.push({ kind: target.kind, x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height) });
          }
          if (moved) return { ok: false, reason: "mask-moved" };
          const result = { ok: true, masked, rects };
          const state = self.__dbPrivacyMaskState;
          if (mode === "hold" && holds && state) {
            const token = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
            holds.set(token, Date.now());
            result.holdToken = token; result.serial = state.serial; result.tampered = state.tampered; result.geometry = state.geometry;
          }
          if (mode === "verify") {
            // The attested boxes and the viewport they live in, for the byte check. The
            // boxes did not change across the shutter (identity, styles, geometry above).
            const de = document.documentElement, vv = self.visualViewport || null;
            let viewTransition = false;
            try { viewTransition = !!(de && de.matches(":active-view-transition")); } catch (_) {}
            result.render = {
              boxes: Array.prototype.slice.call(layer.children).map((kid) => { const b = kid.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; }),
              iw: innerWidth, ih: innerHeight,
              cw: de && typeof de.clientWidth === "number" && de.clientWidth > 0 ? de.clientWidth : innerWidth,
              ch: de && typeof de.clientHeight === "number" && de.clientHeight > 0 ? de.clientHeight : innerHeight,
              vv: vv ? { x: vv.offsetLeft || 0, y: vv.offsetTop || 0, w: vv.width, h: vv.height, s: vv.scale || 1 } : null,
              topLayer: found.topLayer || 0, raised: found.raisedRects || [], viewTransition,
            };
          }
          return result;
        } finally {
          if (mode === "verify" && holds && expect && expect.holdToken) holds.delete(expect.holdToken);
        }
      },
      args: [PRIVACY_MASK_LAYER_ID, PRIVACY_MASK_MAX_RECTS, mode,
        { holdToken: expect.holdToken || null, serial: expect.maskSerial == null ? null : expect.maskSerial,
          tampered: expect.maskTampered == null ? null : expect.maskTampered, geometry: expect.maskGeometry == null ? null : expect.maskGeometry }],
    }), 2000);
    const result = inj && inj[0] && inj[0].result;
    if (!result || result.ok !== true) {
      // documentId is Chrome's identity of the document that answered; the recorder
      // uses it to tell a new, not-yet-masked document from a tampered current one.
      return { privacyMasked: false, maskedRects: [], maskedCount: 0,
        maskError: String((result && result.reason) || "mask attestation unavailable").slice(0, 120),
        documentId: (inj && inj[0] && inj[0].documentId) || null };
    }
    return { privacyMasked: true, maskedRects: result.rects, maskedCount: result.masked, documentId: inj[0].documentId || null,
      ...(result.holdToken ? { holdToken: result.holdToken, maskSerial: result.serial, maskTampered: result.tampered, maskGeometry: result.geometry } : {}),
      ...(result.render ? { renderGeometry: result.render } : {}) };
  } catch (e) {
    const message = String((e && e.message) || e);
    if (/Cannot access contents of url/i.test(message)) {
      const blank = await _verifyBlankTabViaCdp(tabId);
      if (blank) {
        const iw = Number(blank.iw) || 1280, ih = Number(blank.ih) || 800;
        return {
          privacyMasked: true, maskedRects: [], maskedCount: 0, documentId: "about:blank", blankDocument: true,
          ...(mode === "hold" ? { holdToken: "blank-" + Date.now().toString(36), maskSerial: 0, maskTampered: 0, maskGeometry: "0:0" } : {}),
          ...(mode === "verify" ? { renderGeometry: { boxes: [], iw, ih, cw: iw, ch: ih, vv: null, topLayer: 0, raised: [], viewTransition: false } } : {}),
        };
      }
    }
    const reason = /timed out/i.test(message) ? "injection-timeout" : "injection-error";
    return { privacyMasked: false, maskedRects: [], maskedCount: 0, maskError: reason, maskDiagnostic: privacyInjectionDiagnostic(message),
      maskMessage: message.slice(0, 120) };
  }
}
// C2 — the bytes themselves. Every attested box must show as opaque mask black in the
// captured image: the one check that sees the final composite, so CSS effects, paint
// order in the top layer, view transitions and anything else the DOM checks cannot
// model are judged here. Geometry comes from the post-shutter verification (the very
// boxes that stayed intact across the shutter). maskRenderRegions is pure: where in
// the image each box must be black, past the JPEG block that straddles a box edge and
// clear of the viewport's scrollbars; maskRenderCheck decodes and counts.
const MASK_RENDER = { pngInset: 2, jpegInset: 18, edgeCss: 16, limit: 48, lowQualityLimit: 96, jpegOutlierRatio: 0.001 };
function maskRenderRegions(width, height, geo, jpeg) {
  if (!geo || !Array.isArray(geo.boxes)) return { error: "no-geometry" };
  const iw = Number(geo.iw), ih = Number(geo.ih), cw = Number(geo.cw), ch = Number(geo.ch);
  const v = geo.vv && Number(geo.vv.w) > 0 && Number(geo.vv.h) > 0 && Number(geo.vv.s) > 0 ? geo.vv : { x: 0, y: 0, w: cw, h: ch, s: 1 };
  const vs = Number(v.s), vx = Number(v.x) || 0, vy = Number(v.y) || 0;
  // The captured surface in screen CSS px: the visual viewport plus any classic scrollbar.
  const sbw = Math.max(0, iw - cw), sbh = Math.max(0, ih - ch);
  const dw = Number(v.w) * vs + sbw, dh = Number(v.h) * vs + sbh;
  if (!(width > 0 && height > 0 && dw > 0 && dh > 0)) return { error: "viewport" };
  const kx = width / dw, ky = height / dh, skew = Math.abs(kx - ky) / Math.max(kx, ky);
  if (!(skew <= 0.05)) return { error: "aspect " + width + "x" + height + " for " + Math.round(dw) + "x" + Math.round(dh) };
  const exact = Math.abs(vs - 1) < 1e-3 && skew < 0.01;
  // Overlay scrollbars paint above every page layer at the right and bottom edges.
  const right = Math.min(width, Number(v.w) * vs * kx) - (sbw > 0 ? 0 : MASK_RENDER.edgeCss * kx);
  const bottom = Math.min(height, Number(v.h) * vs * ky) - (sbh > 0 ? 0 : MASK_RENDER.edgeCss * ky);
  const base = jpeg ? MASK_RENDER.jpegInset : MASK_RENDER.pngInset;
  const regions = []; let unchecked = 0;
  geo.boxes.forEach((b, i) => {
    const x0 = (Number(b.x) - vx) * vs * kx, y0 = (Number(b.y) - vy) * vs * ky;
    const w = Number(b.w) * vs * kx, h = Number(b.h) * vs * ky;
    if (!(w > 0 && h > 0)) { unchecked++; return; }
    let ix = exact ? base : Math.max(base, 0.25 * w), iy = exact ? base : Math.max(base, 0.25 * h);
    ix = Math.min(ix, Math.max(0, (w - 1) / 2)); iy = Math.min(iy, Math.max(0, (h - 1) / 2));
    let left = Math.ceil(x0 + ix), top = Math.ceil(y0 + iy), rr = Math.floor(x0 + w - ix), bb = Math.floor(y0 + h - iy);
    // A box too small for its inset is still read along its centre line.
    if (rr - left < 1) { left = Math.floor(x0 + w / 2); rr = left + 1; }
    if (bb - top < 1) { top = Math.floor(y0 + h / 2); bb = top + 1; }
    left = Math.max(0, left); top = Math.max(0, top); rr = Math.min(Math.floor(right), rr); bb = Math.min(Math.floor(bottom), bb);
    if (rr - left < 1 || bb - top < 1) { unchecked++; return; }
    regions.push({ i, x: left, y: top, w: rr - left, h: bb - top });
  });
  return { regions, unchecked, exact };
}
function maskRenderOverlap(geo, box) {
  if (!(Number(geo && geo.topLayer) > 0)) return false;
  if (!Array.isArray(geo.raised)) return true;
  return !!box && geo.raised.some((r) => Number(r.x) < Number(box.x) + Number(box.w) && Number(box.x) < Number(r.x) + Number(r.w) &&
    Number(r.y) < Number(box.y) + Number(box.h) && Number(box.y) < Number(r.y) + Number(r.h));
}
function maskRenderOutliers(data, limit) {
  let n = 0;
  for (let p = 0; p < data.length; p += 4) if (data[p] > limit || data[p + 1] > limit || data[p + 2] > limit) n++;
  return n;
}
let _maskRenderCanvas = null;
async function maskRenderCheck(base64, mime, geo, quality) {
  const jpeg = mime === "image/jpeg";
  if (!geo || !Array.isArray(geo.boxes)) return { ok: false, reason: "mask-render-unverified", detail: "no-geometry" };
  if (!geo.boxes.length) return { ok: true, checked: 0, unchecked: 0 };
  let bitmap = null;
  try { bitmap = await createImageBitmap(await (await fetch("data:" + mime + ";base64," + base64)).blob()); }
  catch (e) { return { ok: false, reason: "mask-render-unverified", detail: "decode: " + String((e && e.message) || e).slice(0, 80) }; }
  try {
    const plan = maskRenderRegions(bitmap.width, bitmap.height, geo, jpeg);
    if (plan.error) return { ok: false, reason: "mask-render-unverified", detail: plan.error };
    if (!plan.regions.length) return { ok: true, checked: 0, unchecked: plan.unchecked };
    if (!_maskRenderCanvas || _maskRenderCanvas.width < bitmap.width || _maskRenderCanvas.height < bitmap.height) {
      _maskRenderCanvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    }
    const ctx = _maskRenderCanvas.getContext("2d", { willReadFrequently: true });
    ctx.clearRect(0, 0, bitmap.width, bitmap.height);
    ctx.drawImage(bitmap, 0, 0);
    const limit = jpeg && Number(quality) > 0 && Number(quality) < 50 ? MASK_RENDER.lowQualityLimit : MASK_RENDER.limit;
    for (const region of plan.regions) {
      const pixels = region.w * region.h;
      const outliers = maskRenderOutliers(ctx.getImageData(region.x, region.y, region.w, region.h).data, limit);
      if (outliers > (jpeg ? Math.floor(pixels * MASK_RENDER.jpegOutlierRatio) : 0)) {
        // Something painted where a box must be. A view transition, or page top-layer content over
        // this very box (a modal dialog with its backdrop spans the viewport), may be the page's own
        // content above an intact mask (the bytes are withheld either way); anything else is a mask
        // that did not render. Without rectangles (an older geometry) any page top layer counts.
        return { ok: false, reason: "mask-not-rendered", box: region.i, outliers, pixels,
          overlap: geo.viewTransition === true || maskRenderOverlap(geo, geo.boxes[region.i]) };
      }
    }
    return { ok: true, checked: plan.regions.length, unchecked: plan.unchecked };
  } finally { try { bitmap.close(); } catch (_) {} }
}
// R1f — evidence at the size it is read at. Bytes are shrunk only after they passed the mask
// checks above (a box that is mask black stays black when scaled), never before.
// Returns null when the image is already at most maxWidth wide.
async function shrinkImage(base64, mime, maxWidth, outMime, quality) {
  const width = Math.round(Number(maxWidth));
  if (!(width > 0)) return null;
  let bitmap = null;
  try {
    bitmap = await createImageBitmap(await (await fetch("data:" + mime + ";base64," + base64)).blob());
    if (!(bitmap.width > width)) return null;
    const height = Math.max(1, Math.round(bitmap.height * width / bitmap.width));
    const canvas = new OffscreenCanvas(width, height);
    const ctx = canvas.getContext("2d");
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bitmap, 0, 0, width, height);
    const type = outMime === "image/png" ? "image/png" : "image/jpeg";
    const blob = await canvas.convertToBlob(type === "image/jpeg" ? { type, quality: Math.max(0.1, Math.min(1, (Number(quality) || 70) / 100)) } : { type });
    const bytes = new Uint8Array(await blob.arrayBuffer());
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return { base64: btoa(bin), mime: type, width, height, fromWidth: bitmap.width, fromHeight: bitmap.height };
  } finally { try { if (bitmap) bitmap.close(); } catch (_) {} }
}
async function shapeCaptureDataUrl(dataUrl, shape) {
  if (!shape || !shape.maxWidth) return { dataUrl, scaled: null };
  const m = /^data:([^;,]+);base64,(.*)$/s.exec(String(dataUrl || ""));
  if (!m) return { dataUrl, scaled: null };
  const small = await shrinkImage(m[2], m[1], shape.maxWidth, m[1], shape.quality);
  if (!small) return { dataUrl, scaled: null };
  return { dataUrl: "data:" + small.mime + ";base64," + small.base64, scaled: { fromWidth: small.fromWidth, fromHeight: small.fromHeight, width: small.width, height: small.height } };
}

// Returns a cleanup ATTESTATION. Stop paths report this truthfully instead of
// assuming the page was restored; the bridge writes what actually happened.
async function removePrivacyMasks(tabId) {
  try {
    if (chrome.scripting && typeof chrome.scripting.removeCSS === "function") {
      try { await _to("removePrivacyMaskCss", chrome.scripting.removeCSS({ target: { tabId }, css: PRIVACY_MASK_USER_CSS, origin: "USER" }), 1500); } catch (_) {}
    }
    const inj = await _to("removePrivacyMasks", chrome.scripting.executeScript({
      target: { tabId },
      func: (layerId) => {
        if (self.__dbPrivacyMaskSync) { clearInterval(self.__dbPrivacyMaskSync); self.__dbPrivacyMaskSync = null; }
        self.__dbPrivacyMaskRefresh = null;
        self.__dbPrivacyMaskScan = null;
        if (self.__dbPrivacyMaskObserver) { try { self.__dbPrivacyMaskObserver.disconnect(); } catch (_) {} self.__dbPrivacyMaskObserver = null; }
        self.__dbPrivacyMaskState = null;
        if (self.__dbPrivacyMaskHolds instanceof Map) self.__dbPrivacyMaskHolds.clear();
        const layer = document.getElementById(layerId);
        if (layer) { try { if (layer.matches(":popover-open")) layer.hidePopover(); } catch (_) {} layer.remove(); }
        return { removed: !document.getElementById(layerId), timerCleared: !self.__dbPrivacyMaskSync };
      },
      args: [PRIVACY_MASK_LAYER_ID],
    }), 1500);
    const result = inj && inj[0] && inj[0].result;
    if (!result || result.removed !== true) return { removed: false, error: "mask removal returned no confirmation" };
    return { removed: true, timerCleared: result.timerCleared === true };
  } catch (e) {
    // The tab may be gone or wedged; say so rather than claiming a clean stop.
    return { removed: false, error: String((e && e.message) || e).slice(0, 120) };
  }
}

// ═══ R1a — forced environment states, isolated-world sensors, frame window, paint snapshot ═══
// The CDP logic is env-core.js / env-controller.js, the same code the tests drive over a plain CDP
// session. This block is only the glue: one controller per tab, its chrome.debugger transport, the
// C2 mask provider for the frame window, and the lifecycle that puts a tab back to Chrome's defaults
// when the case ends (env.reset), the session or the tab closes, the conditions expire (ttlMs), or a
// restarted worker finds conditions it no longer owns. Every restore is read back.
// R1a-GLUE-START
const ENV_SWEEP_MS = 30000;
const ENV_STORAGE_KEY = "dragonEnv";
const ENV_LONG_COMMANDS = new Set(["DOMSnapshot.captureSnapshot", "Runtime.evaluate", "Page.captureScreenshot"]);
function _envCmd(tabId, method, params) {
  return _to(method, chrome.debugger.sendCommand({ tabId }, method, params || {}), ENV_LONG_COMMANDS.has(method) ? 15000 : 5000);
}
function _envSend(tabId, method, params) {
  // While a fresh session is being attached, ensureDbg would wait for that very attach.
  if (_envReapplying[tabId]) return _envCmd(tabId, method, params);
  return ensureDbg(tabId).then(() => _envCmd(tabId, method, params));
}
async function _envHash(base64) {
  const bin = atob(String(base64 || ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}
function _envController(tabId, create) {
  let c = _envCtl[tabId];
  if (!c && create) {
    c = _envCtl[tabId] = DragonEnvController.createEnvController({
      send: (method, params) => _envSend(tabId, method, params),
      hash: _envHash, // request logs keep origin + path only (the controller's default), never a query
      busy: () => (_rec[tabId] ? "a recording owns this tab: stop it before opening a frame window" : null),
      // C2: the frame window keeps only bytes proven masked, exactly like every other capture.
      privacy: {
        install: (opts) => (_rec[tabId] && _rec[tabId].maskRequired !== false ? attestPrivacyMasks(tabId) : installPrivacyMasks(tabId, opts)),
        attest: async (opts) => {
          const res = await attestPrivacyMasks(tabId, opts);
          // Entry frames.trial starts on about:blank then navigates to the target page;
          // on the pre-window hold (never verifyOnly), install the mask on the newly-committed document.
          if (opts && opts.hold && !opts.verifyOnly && !res.privacyMasked && res.maskError === "mask-missing") {
            const installed = await installPrivacyMasks(tabId, opts);
            if (installed && installed.privacyMasked) return attestPrivacyMasks(tabId, opts);
          }
          return res;
        },
        renderCheck: (base64, mime, geo, quality) => maskRenderCheck(base64, mime, geo, quality),
        remove: () => (_rec[tabId] && _rec[tabId].maskRequired !== false ? Promise.resolve({ removed: false, keptForRecording: true }) : removePrivacyMasks(tabId)),
      },
    });
  }
  return c || null;
}
function _envReceiptConditions(tabId, method) {
  const c = typeof tabId === "number" ? _envCtl[tabId] : null;
  if (!c) return null;
  return c.active() || /^(env|sensors|frames)\./.test(String(method || "")) ? c.record() : null;
}
function _envAutoMark(tabId, t, label) {
  const c = typeof tabId === "number" ? _envCtl[tabId] : null;
  if (c && c.framesCapturing()) c.framesMark({ t, label: String(label || "input") });
}
function _envMaskOwned(tabId) { const c = _envCtl[tabId]; return !!(c && c.maskOwned()); }
function _envKeepsDebugger(tabId) { const c = _envCtl[tabId]; return !!(c && c.active()); }
async function _envReattached(tabId) {
  const c = _envCtl[tabId];
  if (!c || !c.active()) return;
  _envReapplying[tabId] = true;
  try { await c.reapply(); } catch (_) {} finally { delete _envReapplying[tabId]; }
}
function _envDetached(tabId, reason) {
  const c = _envCtl[tabId];
  if (!c) return;
  c.onDetached();
  if (reason === "target_closed") { delete _envCtl[tabId]; _envPersist(); return; }
  // The conditions of a running case must not vanish with the session: attach again and reapply,
  // unless the user cancelled debugging (then the next Dragon command attaches; until then every
  // receipt records the conditions as verified:false).
  if (c.active() && reason !== "canceled_by_user") setTimeout(() => { if (_envCtl[tabId] === c) ensureDbg(tabId).catch(() => {}); }, 250);
}
function _envPersist() {
  const out = {};
  for (const id of Object.keys(_envCtl)) { const p = _envCtl[id].persistable(); if (p) out[id] = p; }
  try { Promise.resolve(chrome.storage.session.set({ [ENV_STORAGE_KEY]: out })).catch(() => {}); } catch (_) {}
}
// A refused or failed command comes back as a typed result, like the other QA primitives.
async function _envRun(tabId, op, params) {
  if (typeof tabId !== "number") return { ok: false, code: "BAD_REQUEST", error: op + " needs a numeric tabId" };
  const c = _envController(tabId, true);
  try {
    if (op !== "sensorsRead") await ensureDbg(tabId);
    return await c[op](params || {});
  } catch (error) {
    const code = error && /^[A-Z][A-Z0-9_]+$/.test(String(error.code || "")) ? error.code : "ENV_APPLY_FAILED";
    return { ok: false, code, error: String((error && error.message) || error).slice(0, 300), ...(error && error.errors ? { errors: error.errors } : {}), conditions: c.record() };
  } finally { _envPersist(); _bumpDbg(tabId); }
}
// frames.trial: one probe trial in one call (env-controller.js trial). Its setup and action steps go through the do
// engine (firewall, receipts, and the window's own mark at the trusted input), its samples are page reads, and a
// request of the tab still in flight keeps the window open.
const ENV_TRIAL_BINDING = ["sessionId", "nonce", "browserInstanceId", "session", "taskId", "coverageDimension", "variant", "correlationId", "revision"];
function _envInflight(tabId, fromT) {
  const prefix = tabId + ":";
  for (const key of Object.keys(_reqMeta)) {
    if (!key.startsWith(prefix)) continue;
    const meta = _reqMeta[key];
    if (meta && !meta.persistent && Number(meta.startedAt) >= fromT) return true;
  }
  return false;
}
async function _envTrial(tabId, params) {
  if (typeof tabId !== "number") return { ok: false, code: "BAD_REQUEST", error: "frames.trial needs a numeric tabId" };
  const c = _envController(tabId, true);
  const binding = {};
  for (const key of ENV_TRIAL_BINDING) if (params && params[key] !== undefined) binding[key] = params[key];
  const io = {
    runSteps: (steps) => qaDo(tabId, { ...binding, tabId, steps, snapshot: false }),
    sample: (expr) => _evalRead(tabId, expr),
    networkBusy: (fromT) => _envInflight(tabId, fromT),
    network: (fromT) => (_net[tabId] || []).filter((e) => e && Number(e.t) >= fromT).slice(-100)
      .map((e) => ({ t: e.t, method: e.method || null, url: e.url || null, status: e.status == null ? null : e.status, type: e.type || null, ...(e.failed ? { failed: true } : {}) })),
  };
  try {
    await ensureDbg(tabId);
    return await c.trial(params || {}, io);
  } catch (error) {
    const code = error && /^[A-Z][A-Z0-9_]+$/.test(String(error.code || "")) ? error.code : "FRAMES_START_FAILED";
    return { ok: false, code, error: String((error && error.message) || error).slice(0, 300), conditions: c.record() };
  } finally { _envPersist(); _bumpDbg(tabId); }
}
function _envSummary(tabId, reason, r) {
  return { tabId, reason, atDefault: !!(r && r.atDefault), restored: (r && r.restored) || [], released: (r && r.released) || 0,
    ...(r && r.code ? { code: r.code, mismatches: r.mismatches } : {}), ...(r && r.frames ? { frames: r.frames } : {}) };
}
async function _envEndTab(tabId, reason) {
  const c = _envCtl[tabId];
  if (!c || !c.active()) return null;
  try { return _envSummary(tabId, reason, await _to("env reset", c.reset({ reason }), 20000)); }
  catch (error) { return { tabId, reason, atDefault: false, code: "ENV_RESET_UNVERIFIED", error: String((error && error.message) || error).slice(0, 160) }; }
  finally { _envPersist(); }
}
async function _envEndSession(sessionId, reason, windowId) {
  const tabs = new Set();
  for (const tid in sessionOfTab) if (sessionOfTab[tid] === sessionId) tabs.add(Number(tid));
  if (windowId != null) { try { for (const t of await chrome.tabs.query({ windowId })) tabs.add(t.id); } catch (_) {} }
  const results = [];
  for (const tid of tabs) { const r = await _envEndTab(tid, reason); if (r) results.push(r); }
  return { tabs: results.length, atDefault: results.every((r) => r.atDefault), results };
}
async function _envSweep() {
  const t = Date.now();
  for (const id of Object.keys(_envCtl)) {
    const c = _envCtl[id];
    if (c && c.expired(t)) { const r = await _envEndTab(Number(id), "ttl"); console.warn("[dragon-browser] env conditions on tab " + id + " outlived ttlMs; restored=" + !!(r && r.atDefault)); }
  }
}
setInterval(() => { _envSweep().catch(() => {}); }, ENV_SWEEP_MS);
try { chrome.alarms.onAlarm.addListener((a) => { if (a && a.name === "dragon-keepalive") _envSweep().catch(() => {}); }); } catch (_) {}
chrome.tabs.onRemoved.addListener((tabId) => { const c = _envCtl[tabId]; if (c) { c.onDetached(); delete _envCtl[tabId]; _envPersist(); } });
// A restarted worker: what it persisted belongs to a debugger session it no longer holds. Attaching
// again detaches that orphan (Chrome then drops its overrides); every dimension is still set back to
// its default explicitly.
const _envOrphanLog = [];
const _envOrphansDone = (async () => {
  let saved = {};
  try { saved = ((await chrome.storage.session.get([ENV_STORAGE_KEY])) || {})[ENV_STORAGE_KEY] || {}; } catch (_) {}
  for (const id of Object.keys(saved || {})) {
    const tabId = Number(id);
    try { await chrome.tabs.get(tabId); } catch (_) { continue; }
    try {
      const c = _envController(tabId, true);
      c._state.touched = new Set(DragonEnv.DIMENSIONS);
      await ensureDbg(tabId);
      const r = await c.reset({ reason: "orphan" });
      _envOrphanLog.push({ tabId, t: Date.now(), atDefault: !!r.atDefault, caseId: (saved[id] && saved[id].caseId) || null });
    } catch (error) { _envOrphanLog.push({ tabId, t: Date.now(), atDefault: false, error: String((error && error.message) || error).slice(0, 120) }); }
  }
  _envPersist();
})().catch(() => {});
// R1a-GLUE-END

// QA state identity — the SHA-256 of the machine-measured DOM a QA state receipt
// binds next to its screenshot. The page is serialized in place (no clone, so no
// cloned <img> fetches): elements with sorted attributes, text, open shadow roots,
// and the live state of form controls (value / checked / selectedIndex). A secret
// control contributes only its value length. Dragon's own nodes (privacy mask,
// cursor, ripple, marks, banner) are excluded so they never perturb the hash.
// The SHA-256 itself runs in the worker (crypto.subtle), never in the page.
const DOM_STATE_EXCLUDED_IDS = ["__db_", "__dragon", "cabinet-agent-banner"];
const DOM_STATE_MAX_NODES = 200000;
async function measureDomState(tabId) {
  const inj = await _to("measureDomState", chrome.scripting.executeScript({
    target: { tabId },
    func: (excluded, secretSource, maxNodes) => {
      const secretRe = new RegExp(secretSource, "i");
      const skip = (el) => !!el.id && excluded.some((prefix) => el.id === prefix || el.id.startsWith(prefix));
      const parts = []; let nodes = 0, truncated = false;
      // `inSecret`: inside a secret control (a secret <textarea>'s text is its value).
      const walk = (node, inSecret) => {
        if (truncated) return;
        if (++nodes > maxNodes) { truncated = true; return; }
        if (node.nodeType === 3) { parts.push("#t:", inSecret ? "len:" + String(node.data).length : JSON.stringify(node.data)); return; }
        if (node.nodeType !== 1 || skip(node)) return;
        const tag = node.localName;
        const control = tag === "input" || tag === "textarea" || tag === "select";
        const type = control ? String(node.type || tag).toLowerCase() : "";
        const secret = control && (type === "password" || secretRe.test([node.name, node.id, node.autocomplete].filter(Boolean).join(" ")));
        parts.push("<", tag);
        for (const name of node.getAttributeNames().sort()) {
          // Frameworks mirror a controlled input's value into its value attribute; for a
          // secret control that attribute is length-only too, never the secret itself.
          const attr = node.getAttribute(name);
          parts.push(" ", name, "=", secret && name === "value" ? "len:" + String(attr || "").length : JSON.stringify(attr));
        }
        if (control) {
          const raw = node.value == null ? "" : String(node.value);
          parts.push(" {", tag === "select" ? "sel=" + node.selectedIndex
            : (type === "checkbox" || type === "radio") ? "chk=" + node.checked
              : secret ? "len=" + raw.length : "val=" + JSON.stringify(raw), "}");
        }
        parts.push(">");
        if (node.shadowRoot) { parts.push("<#shadow>"); for (const child of node.shadowRoot.childNodes) walk(child, inSecret || secret); parts.push("</#shadow>"); }
        for (const child of node.childNodes) walk(child, inSecret || secret);
        parts.push("</", tag, ">");
      };
      if (document.documentElement) walk(document.documentElement, false);
      return { text: parts.join(""), nodes, truncated, url: location.href, readyState: document.readyState,
        viewport: innerWidth + "x" + innerHeight };
    },
    args: [DOM_STATE_EXCLUDED_IDS, SECRET_FIELD_SOURCE, DOM_STATE_MAX_NODES],
  }), 4000);
  const state = inj && inj[0] && inj[0].result;
  if (!state || typeof state.text !== "string") throw _b2TypedError("DOM_HASH_UNAVAILABLE", "the page DOM could not be read");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(state.text));
  const domHash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return { domHash, nodes: Math.min(state.nodes, DOM_STATE_MAX_NODES), truncated: state.truncated === true,
    url: redactCapturedUrl(state.url, SECRET_FIELD_RE), readyState: state.readyState, viewport: state.viewport,
    documentId: inj[0].documentId || null };
}
// Measure twice: a hash is reported as settled only when two reads `gapMs` apart
// agree. Bounded by timeoutMs; the last read is returned either way.
async function settledDomState(tabId, opts) {
  opts = opts || {};
  const gapMs = Math.max(50, Math.min(Number(opts.gapMs) || 250, 2000));
  const timeoutMs = Math.max(gapMs, Math.min(Number(opts.timeoutMs) || 3000, 15000));
  const startedAt = Date.now();
  let previous = await measureDomState(tabId), reads = 1;
  while (true) {
    await _nap(gapMs);
    const current = await measureDomState(tabId); reads++;
    const stable = current.domHash === previous.domHash && current.documentId === previous.documentId;
    if (stable || Date.now() - startedAt >= timeoutMs) {
      return { ok: true, ...current, stable, reads, waitedMs: Date.now() - startedAt };
    }
    previous = current;
  }
}

// The capture-result fields of a DOM identity measured before and after a shutter.
function domIdentityFields(before, after, error) {
  if (!after) return { domHash: null, domStable: false, domError: error || "DOM_HASH_UNAVAILABLE" };
  return {
    domHash: after.domHash,
    domStable: !!before && before.domHash === after.domHash && before.documentId === after.documentId,
    ...(before && before.domHash !== after.domHash ? { domHashBefore: before.domHash } : {}),
    dom: { nodes: after.nodes, truncated: after.truncated, url: after.url, readyState: after.readyState, viewport: after.viewport },
  };
}
async function measureDomStateSafe(tabId) {
  try { return { state: await measureDomState(tabId), error: null }; }
  catch (e) { return { state: null, error: String((e && e.message) || e).slice(0, 120) }; }
}

async function screenshotMarks(tabId, opts) {
  const inj = await chrome.scripting.executeScript({ target: { tabId },
    func: (sel, max, sensitiveSource) => {
      const sensitive = new RegExp(sensitiveSource, "i");
      const vis = (el) => { const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
        return el.getClientRects().length > 0 && r.width > 4 && r.height > 4 && cs.visibility !== 'hidden' && cs.display !== 'none' && r.top < innerHeight && r.left < innerWidth && r.bottom > 0 && r.right > 0; };
      const all = [...document.querySelectorAll(sel)].filter(vis), total = all.length;
      const els = all.slice(0, max), truncated = total > els.length, omitted = Math.max(0, total - els.length);
      const layer = document.createElement('div'); layer.id = '__db_marks';
      layer.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:none;';
      const colors = ['#1FA9FF', '#36d399', '#f59e0b', '#f87272', '#a78bfa', '#22d3ee'];
      const marks = els.map((el, i) => { const r = el.getBoundingClientRect(), c = colors[i % colors.length];
        const box = document.createElement('div');
        box.style.cssText = 'position:absolute;left:' + r.left + 'px;top:' + r.top + 'px;width:' + r.width + 'px;height:' + r.height + 'px;border:2px solid ' + c + ';box-sizing:border-box;border-radius:2px;';
        const tag = document.createElement('div'); tag.textContent = i;
        tag.style.cssText = 'position:absolute;left:' + r.left + 'px;top:' + Math.max(0, r.top - 15) + 'px;background:' + c + ';color:#001;font:700 11px ui-monospace,monospace;padding:0 4px;border-radius:3px;';
        layer.appendChild(box); layer.appendChild(tag);
        const secret = String(el.type || '').toLowerCase() === 'password' || sensitive.test([
          el.name, el.id, el.autocomplete, el.getAttribute('name'), el.getAttribute('autocomplete'),
        ].filter(Boolean).join(' '));
        const rawName = (el.getAttribute('aria-label') || el.innerText || el.placeholder || '').replace(/\s+/g, ' ').trim();
        return { n: i, role: el.getAttribute('role') || el.tagName.toLowerCase(), name: secret ? '[REDACTED]' : rawName.slice(0, 60),
          x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), w: Math.round(r.width), h: Math.round(r.height),
          ...(secret ? { redacted: true, valuePresent: String(el.value || '') !== '', valueLength: String(el.value || '').length } : {}) }; });
      document.documentElement.appendChild(layer);
      return { marks, total, truncated, omitted, cursor: truncated ? marks.length : total };
    }, args: [_INTERACTIVE_SEL, (opts && opts.max) || 80, SECRET_FIELD_SOURCE] });
  const marked = (inj && inj[0] && inj[0].result) || { marks: [], total: 0, truncated: false, omitted: 0, cursor: 0 };
  const marks = marked.marks || [];
  let dataUrl = null;
  try {
    await ensureDbg(tabId);
    const rawMask = opts && typeof opts === "object" ? (opts.maskMode !== undefined ? opts.maskMode : opts.mask) : undefined;
    const maskMode = rawMask === false || rawMask === "off" ? "off" : (rawMask === "secrets" ? "secrets" : "strict");
    const quality = (opts && opts.quality) || 70;
    if (maskMode === "off") {
      const shot = await _cmd(tabId, "Page.captureScreenshot", { format: 'jpeg', quality, captureBeyondViewport: false });
      _bumpDbg(tabId);
      if (shot && shot.data) dataUrl = 'data:image/jpeg;base64,' + shot.data;
    } else {
      // C2 — install masks before screenshot; skip capture without attestation. During a
      // recording the recorder owns the mask: attest it, never reinstall or remove it.
      const lease = beginRecordingMaskUse(tabId);
      const recHasMask = !!(lease.rec && lease.rec.maskRequired !== false);
      try {
        const privacy = (recHasMask || (typeof _envMaskOwned === "function" && _envMaskOwned(tabId))) ? await attestPrivacyMasks(tabId) : await installPrivacyMasks(tabId, { maskMode });
        // C2 — install, then re-verify against the live page immediately before the shutter,
        // and verify in place after it.
        const live = privacy.privacyMasked ? await attestPrivacyMasks(tabId, { hold: true }) : privacy;
        if (live.privacyMasked && !(recHasMask && (lease.rec.maskNavigating || lease.rec.navigationGeneration !== lease.generation))) {
          const shot = await _cmd(tabId, "Page.captureScreenshot", { format: 'jpeg', quality, captureBeyondViewport: false });
          _bumpDbg(tabId);
          const after = await attestPrivacyMasks(tabId, { verifyOnly: true, expect: live });
          const unchanged = after.privacyMasked && (!live.documentId || after.documentId === live.documentId) &&
            !(recHasMask && (lease.rec.maskNavigating || lease.rec.navigationGeneration !== lease.generation));
          // The image is optional here, so a mask that did not render simply withholds it.
          if (unchanged && shot && shot.data && (await maskRenderCheck(shot.data, 'image/jpeg', after.renderGeometry, quality)).ok) {
            dataUrl = 'data:image/jpeg;base64,' + shot.data;
          }
        }
      } finally {
        lease.release();
        const activeRecMasked = !!(_rec[tabId] && _rec[tabId].maskRequired !== false);
        if (!recHasMask && !activeRecMasked && !(typeof _envMaskOwned === "function" && _envMaskOwned(tabId))) await removePrivacyMasks(tabId);
      }
    }
  } catch (e) { /* image optional */ }
  try { await chrome.scripting.executeScript({ target: { tabId }, func: () => { const l = document.getElementById('__db_marks'); if (l) l.remove(); } }); } catch {}
  return { dataUrl, marks, count: marks.length, total: marked.total, truncated: marked.truncated,
    omitted: marked.omitted, cursor: marked.cursor, scope: { frames: "top", shadow: "none", viewport: "visible" }, source: "dom" };
}

// ── v3 Phase 3: observability getters + settle ──────────────────────────────
// MV3 cannot require the app-root CommonJS module; keep this runtime mirror in
// lockstep with the pure, node+SW-loadable exports in diag.cjs.
function sliceSince(entries, since) {
  const source = Array.isArray(entries) ? entries : [];
  const cursorOf = (entry, index) => Number.isFinite(Number(entry && entry.cursor)) ? Number(entry.cursor)
    : (Number.isFinite(Number(entry && entry.t)) ? Number(entry.t) : index + 1);
  const hasSince = since != null && Number.isFinite(Number(since));
  return { entries: hasSince ? source.filter((entry, index) => cursorOf(entry, index) > Number(since)) : source.slice(),
    cursor: source.length ? cursorOf(source[source.length - 1], source.length - 1) : (hasSince ? Number(since) : 0) };
}
function applyByteBudget(entries, maxBytes) {
  const requested = maxBytes == null ? NaN : Number(maxBytes), budget = Math.min(Number.isFinite(requested) && requested >= 0 ? requested : 64 * 1024, 256 * 1024);
  const kept = Array.isArray(entries) ? entries.slice() : []; let omitted = 0;
  const bytes = () => new TextEncoder().encode(JSON.stringify(kept)).byteLength;
  while (kept.length && bytes() > budget) { kept.shift(); omitted++; }
  return { entries: kept, truncated: omitted > 0, omitted };
}
function diagnosticDelta(source, opts) {
  const delta = sliceSince(source, opts && opts.since);
  const budgeted = applyByteBudget(delta.entries, opts && opts.maxBytes);
  return { ...budgeted, cursor: delta.cursor };
}
function getConsole(tabId, opts) {
  const all = _logs[tabId] || [];
  const out = (opts && opts.errorsOnly) ? all.filter((e) => e.type === 'error' || e.type === 'warning') : all;
  const viewed = diagnosticDelta(out, opts);
  return { count: viewed.entries.length, ...viewed };
}
// Opt-in filters so a QA caller can ask for exactly the API traffic a state receipt
// binds (e.g. {types:["XHR","Fetch"], match:"/api/", methods:["POST"]}) instead of
// paging every asset request through an agent's tool-output limit.
function filterNetwork(entries, opts) {
  opts = opts || {};
  const list = (value) => (value == null ? null : (Array.isArray(value) ? value : [value]).map((item) => String(item)));
  const match = opts.match != null && String(opts.match) !== "" ? String(opts.match).toLowerCase() : null;
  const methods = list(opts.methods), types = list(opts.types);
  const methodSet = methods && new Set(methods.map((m) => m.toUpperCase())), typeSet = types && new Set(types.map((t) => t.toLowerCase()));
  const minStatus = opts.minStatus != null && Number.isFinite(Number(opts.minStatus)) ? Number(opts.minStatus) : null;
  return (entries || []).filter((e) => (!opts.failedOnly || e.failed || (e.status && e.status >= 400))
    && (!match || String(e.url || "").toLowerCase().includes(match))
    && (!methodSet || methodSet.has(String(e.method || "").toUpperCase()))
    && (!typeSet || typeSet.has(String(e.type || "").toLowerCase()))
    && (minStatus == null || Number(e.status) >= minStatus));
}
function getNetwork(tabId, opts) {
  const out = filterNetwork(_net[tabId] || [], opts);
  const viewed = diagnosticDelta(out, opts);
  return { count: viewed.entries.length, requests: viewed.entries, cursor: viewed.cursor, truncated: viewed.truncated, omitted: viewed.omitted };
}
function getFailedRequests(tabId, opts) {
  const viewed = diagnosticDelta((_net[tabId] || []).filter((e) => e.failed || Number(e.status) >= 400), opts);
  return { count: viewed.entries.length, requests: viewed.entries, cursor: viewed.cursor, truncated: viewed.truncated, omitted: viewed.omitted };
}
function getPageErrors(tabId, opts) {
  const viewed = diagnosticDelta(_pageErrors[tabId] || [], opts);
  return { count: viewed.entries.length, ...viewed };
}
async function settle(tabId, opts) {
  opts = opts || {};
  await ensureDbg(tabId).catch(() => {});
  const idleMs = Math.max(0, Math.min(Number(opts.idleMs) || 600, 8000));
  const timeoutMs = Math.max(1, Math.min(Number(opts.timeoutMs) || 8000, 8000));
  const start = Date.now(), baseline = Math.max(start, _networkLastNew[tabId] || 0);
  const result = await _runTypedWait(tabId, { ...opts, timeoutMs }, async () => {
    let domReady = true;
    try { const r = await chrome.scripting.executeScript({ target: { tabId }, func: () => document.readyState }); domReady = (r && r[0] && r[0].result) === 'complete'; } catch {}
    // Idle is defined by NEW settling requests. EventSource/WebSocket never update
    // _networkLastNew, and an already-pending long poll is not counted as activity.
    return domReady && Date.now() - Math.max(baseline, _networkLastNew[tabId] || 0) >= idleMs;
  });
  return { ...result, settled: result.ok === true, waitedMs: Math.max(result.waitedMs, Date.now() - start) };
}

// Arm a tab-scoped waiter for the chrome.downloads lifecycle. DownloadItem.filename
// is the completed absolute browser path; the Node bridge ingests it into the
// requested DRAGON_OUT_DIR directory and hashes the real bytes.
async function awaitDownload(tabId, p) {
  p = p || {};
  const timeoutMs = Math.max(1, Math.min(Number(p.timeoutMs || p.timeout) || 30000, 600000));
  if (p.waitOnly || p.cancelOnly) {
    const armed = _downloadWaiters[tabId];
    if (!armed || !armed.pending) {
      const missing = new Error("no download is armed for this tab");
      missing.code = "DOWNLOAD_NOT_ARMED";
      throw missing;
    }
    if (p.cancelOnly && typeof armed.cancel === "function") armed.cancel("download canceled");
    try { return await armed.pending; }
    finally { if (_downloadWaiters[tabId] === armed) delete _downloadWaiters[tabId]; }
  }
  if (_downloadWaiters[tabId]) {
    const busy = new Error("a download waiter is already active for this tab");
    busy.code = "DOWNLOAD_IN_PROGRESS";
    throw busy;
  }
  // Reserve synchronously with the check so concurrent callers cannot cross-wire
  // one chrome.downloads id into two tab-scoped requests.
  const waiter = { tabId, armedAt: Date.now(), downloadId: null };
  _downloadWaiters[tabId] = waiter;
  let timer = null;
  let keepArmed = false;
  try {
    let guid = null;
    let filename = null;
    let storedFilename = null;
    let sourceURL = null;
    let bytes = 0;
    let settled = false;
    let resolvePending;
    let rejectPending;
    const pending = new Promise((resolve, reject) => { resolvePending = resolve; rejectPending = reject; });
    // A very short caller timeout can expire while debugger setup is still in
    // flight; attach a handler now, then rethrow through the awaited return.
    pending.catch(() => {});
    waiter.pending = pending;
    const finish = (ok, value, code) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (waiter.downloadId != null && _downloadWaitersById[waiter.downloadId] === waiter) {
        delete _downloadWaitersById[waiter.downloadId];
      }
      if (ok) resolvePending(value);
      else {
        const error = value instanceof Error ? value : new Error(String(value || code || "download failed"));
        if (!error.code) error.code = code || "DOWNLOAD_FAILED";
        rejectPending(error);
      }
    };
    waiter.cancel = (message) => finish(false, message || "download canceled", "DOWNLOAD_CANCELED");
    const rememberItem = (item) => {
      item = item || {};
      if (!guid && item.id != null) guid = "chrome-download-" + browserInstanceId + "-" + item.id;
      if (item.filename) {
        filename = String(item.filename);
        storedFilename = _downloadBasename(item.filename) || storedFilename;
      }
      sourceURL = String(item.finalUrl || item.url || sourceURL || "");
      if (Number.isFinite(Number(item.bytesReceived))) bytes = Number(item.bytesReceived);
    };
    const completeFromSearch = async () => {
      if (settled || waiter.completing) return;
      waiter.completing = true;
      try {
        const matches = await chrome.downloads.search({ id: waiter.downloadId });
        rememberItem(matches && matches[0]);
      } catch (_) {}
      finish(true, { guid, filename, storedFilename, sourceURL, bytes });
    };
    waiter.onCreated = (item) => {
      rememberItem(item);
      if (item.state === "complete") completeFromSearch();
      else if (item.state === "interrupted") finish(false, "download interrupted", "DOWNLOAD_INTERRUPTED");
    };
    waiter.onChanged = (delta) => {
      delta = delta || {};
      if (delta.filename && delta.filename.current) {
        filename = String(delta.filename.current);
        storedFilename = _downloadBasename(filename) || storedFilename;
      }
      if (delta.bytesReceived && Number.isFinite(Number(delta.bytesReceived.current))) bytes = Number(delta.bytesReceived.current);
      const state = delta.state && delta.state.current;
      if (state === "complete") completeFromSearch();
      else if (state === "interrupted") {
        const reason = String(delta.error && delta.error.current || "");
        if (/USER_CANCELED/i.test(reason)) finish(false, "download canceled", "DOWNLOAD_CANCELED");
        else finish(false, reason ? "download interrupted: " + reason : "download interrupted", "DOWNLOAD_INTERRUPTED");
      }
    };
    timer = setTimeout(() => finish(false, "download did not complete within " + timeoutMs + "ms", "DOWNLOAD_TIMEOUT"), timeoutMs);
    if (p.armOnly) {
      keepArmed = true;
      return { armed: true };
    }
    return await pending;
  } finally {
    if (!keepArmed && timer) clearTimeout(timer);
    if (!keepArmed && _downloadWaiters[tabId] === waiter) delete _downloadWaiters[tabId];
  }
}

// ── QA helpers: high-level GUI automation for reliable QA ───────────────────
async function _findByText(tabId, text, opts) {
  opts = opts || {};
  const inj = await chrome.scripting.executeScript({
    target: { tabId },
    func: (t, role, exact, sel, presence) => {
      const norm = (s) => (s || "").replace(/\s+/g, " ").trim();
      const want = norm(t).toLowerCase();
      const vis = (e) => { const r = e.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return false; const cs = getComputedStyle(e); return cs.display !== 'none' && cs.visibility !== 'hidden' && cs.opacity !== '0'; };
      // MODAL-SCOPE: if an open dialog is on top, search INSIDE it first. This disambiguates a
      // confirm button (in the modal) from an identically-labelled trigger BEHIND the overlay —
      // the #1 reason a trusted click "lands on the wrong control" or hits the overlay and no-ops.
      // Fixed-position dialogs can have a null offsetParent, so use the same
      // geometry/computed-style visibility check as ordinary controls.
      const dialogs = [...document.querySelectorAll('[role=dialog],[role=alertdialog],[aria-modal="true"]')].filter(vis);
      const topDialog = dialogs[dialogs.length - 1] || null; // portals append → last = topmost
      // A dialog's own popups (a Select's listbox, a menu, a command list) are portaled to <body>,
      // outside the dialog element, and drawn above it: they are searched first, beside the dialog.
      // Before, an option of a Radix Select inside a Radix Dialog was never found — a visible option
      // was CLICK_TARGET_NOT_FOUND and {select} could not pick it (a delivery dialog seen on 2026-10-28).
      const popups = topDialog ? [...document.querySelectorAll('[role=listbox],[role=menu],[cmdk-list]')].filter((e) => vis(e) && !topDialog.contains(e)) : [];
      // A presence check (waitFor / assert / if) looks at the whole page: a toast or a status line outside
      // an open dialog is there all the same.
      const roots = topDialog && !presence ? [...popups, topDialog] : [document];
      const within = (q) => { const seen = new Set(); for (const r of roots) for (const e of r.querySelectorAll(q)) seen.add(e); return [...seen]; };
      const clickable = 'button,input[type=button],input[type=submit],[role=button],[role=menuitem],[role=menuitemradio],[role=option],[role=tab],[role=switch],a[href],summary,[onclick]';
      const actualRole = (e) => e.getAttribute('role') ||
        (e.matches('button,input[type=button],input[type=submit]') ? 'button' : e.matches('a[href]') ? 'link' : null);
      const names = (e) => {
        const aria = norm(e.getAttribute('aria-label'));
        const labelledBy = (e.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean)
          .map((id) => norm(document.getElementById(id)?.textContent)).filter(Boolean).join(' ');
        return [aria, labelledBy, norm(e.textContent), norm(e.getAttribute('value')), norm(e.getAttribute('title'))].filter(Boolean);
      };
      const matchedName = (e) => names(e).find((label) => exact ? label.toLowerCase() === want : label.toLowerCase().includes(want)) || '';
      const matches = (e) => {
        if (!vis(e) || (role && actualRole(e) !== role)) return false;
        return !!matchedName(e);
      };
      const interactive = within(sel || clickable).filter(matches);
      const passive = sel || interactive.length ? [] :
        within('li,div,span,label').filter(matches);
      const cands = interactive.length ? interactive : passive;
      cands.sort((a, b) => {
        const an = matchedName(a), bn = matchedName(b);
        return Number(bn.toLowerCase() === want) - Number(an.toLowerCase() === want) || an.length - bn.length;
      });
      if (!cands.length) return { ok: false, matched: 0 };
      // Presence needs no click point: answer before any scrolling, so a wait never moves the page.
      if (presence) return { ok: true, matched: cands.length, txt: matchedName(cands[0]).slice(0, 40), inDialog: !!topDialog, present: true };
      const isDisabled = (e) => !!(e.disabled || e.getAttribute('aria-disabled') === 'true' || e.closest('[disabled],[aria-disabled="true"]') || getComputedStyle(e).pointerEvents === 'none');
      // HIT-TEST: pick the first candidate that actually receives the click — i.e. some point in its
      // box hit-tests to itself/a descendant (not an overlay on top). Try center + 4 inset points so
      // a partially-covered button still works. If none is reachable, report it covered (don't click
      // an overlay blindly). This is why DOM .click() "worked" but trusted click didn't.
      const exposedPoint = (target) => {
        const r = target.getBoundingClientRect();
        const pts = [[r.left + r.width / 2, r.top + r.height / 2], [r.left + r.width * 0.5, r.top + r.height * 0.28], [r.left + r.width * 0.5, r.top + r.height * 0.72], [r.left + r.width * 0.22, r.top + r.height / 2], [r.left + r.width * 0.78, r.top + r.height / 2]];
        for (const [x, y] of pts) { if (x < 0 || y < 0 || x > innerWidth || y > innerHeight) continue; const top = document.elementFromPoint(x, y); if (top && (top === target || target.contains(top))) return { x, y }; }
        return null;
      };
      let disabledMatch = null;
      for (const el of cands.slice(0, 12)) {
        const target = (el.closest && el.closest(clickable)) || el;
        const r0 = target.getBoundingClientRect(); if (!(r0.width > 0 && r0.height > 0)) continue;
        if (isDisabled(target)) { disabledMatch ||= { el, target, rect: r0 }; continue; }
        target.scrollIntoView({ block: "center", inline: "center" });
        const pt = exposedPoint(target);
        if (pt) return { ok: true, matched: cands.length, x: pt.x, y: pt.y, w: r0.width, h: r0.height, tag: target.tagName, txt: matchedName(el).slice(0, 40), disabled: false, inDialog: !!topDialog };
      }
      if (disabledMatch) {
        const { el, target, rect } = disabledMatch;
        return { ok: true, matched: cands.length, x: rect.left + rect.width / 2, y: rect.top + rect.height / 2,
          w: rect.width, h: rect.height, tag: target.tagName, txt: matchedName(el).slice(0, 40), disabled: true, inDialog: !!topDialog };
      }
      // No candidate is reachable — return the best match flagged as covered, with what's on top.
      const el = cands[0], target = (el.closest && el.closest(clickable)) || el, r = target.getBoundingClientRect();
      const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      return { ok: true, matched: cands.length, x: r.left + r.width / 2, y: r.top + r.height / 2,
        w: r.width, h: r.height, tag: target.tagName, txt: matchedName(el).slice(0, 40), disabled: false,
        inDialog: !!topDialog, covered: true, coveredBy: top ? (top.tagName.toLowerCase() + (top.className ? '.' + String(top.className).slice(0, 30) : '')) : null };
    },
    args: [String(text), opts.role || null, !!opts.exact, opts.sel || null, !!opts.presence],
  });
  return (inj && inj[0] && inj[0].result) || { ok: false };
}

async function qaClickText(tabId, p) {
  if (_clickCountOf(p) == null) return { ok: false, code: "CLICK_COUNT_INVALID", clickCount: p.clickCount,
    hint: "clickCount is 1 (default), 2 (double-click) or 3 (triple-click)" };
  const f = await _findByText(tabId, p.text, p);
  // P1 (2026-06-27 CASE): corrective hint — a text-click that matches nothing is the #1
  // foot-gun (often the caller actually meant a pixel coord). Point them at the right form.
  if (!f.ok) return { ok: false, code: 'CLICK_TARGET_NOT_FOUND', matched: f.matched || 0, hint: 'no visible element text-matched ' + JSON.stringify(p.text) + ' — for a PIXEL click use {clickXY:[x,y]} or {click:{x,y}}; for a CSS target use {clickSelector:"..."}; widen perceive {max} to find the element first.' };
  // Honest BLOCKED signals (2026-06-29 CASE) — report WHY instead of clicking nothing, so the agent
  // never has to fall back to a fake DOM .click(). Disabled = a form rule gates it; covered = an
  // overlay/duplicate is on top of every reachable point.
  if (f.disabled) return { ok: false, code: 'CLICK_TARGET_DISABLED', disabled: true, matched: f.matched, clicked: f.txt, inDialog: f.inDialog,
    hint: 'element "' + f.txt + '" is DISABLED — a validation rule (e.g. password strength, required field) is blocking it. Fix the gating input first; a click cannot register on a disabled control. Do NOT script-click it via DOM.' };
  if (f.covered) return { ok: false, code: 'CLICK_TARGET_COVERED', covered: true, coveredBy: f.coveredBy, matched: f.matched, clicked: f.txt,
    hint: 'element "' + f.txt + '" is covered by ' + (f.coveredBy || 'another element') + ' at every test point — a real click cannot reach it. If it is a duplicate behind a modal, the dialog scope should target the in-modal one; if a stray overlay, {dismiss:true} first.' };
    await _nap(80);
  const dispatched = await trustedClickXY(tabId, f.x, f.y, { fidelity: p.fidelity, clickCount: p.clickCount, input: p.input, hold: p.hold });
  if (dispatched && dispatched.ok === false) return { ...dispatched, clicked: f.txt, matched: f.matched };
  return { ok: true, clicked: f.txt, matched: f.matched, clickDispatched: true,
    x: f.x, y: f.y, target: { tag: f.tag, w: f.w, h: f.h }, inDialog: f.inDialog,
    ...(dispatched && dispatched.clickCount ? { clickCount: dispatched.clickCount } : {}),
    ...(dispatched && dispatched.input ? { input: dispatched.input } : {}) };
}

// ── native date/time, range and colour fields (1.6.11) ───────────────────────
// Chrome draws date/time inputs as segments in the OS region's order (dd/mm/yyyy on a Mac whose
// navigator.language is en-US), so the order is read from the field's own UA shadow tree through
// CDP DOM.describeNode (pierce), never guessed. Each segment is reached with arrow keys from the
// first one and typed as a person would; the field's value is the proof.
const _TEMPORAL_FIELD_RE = /^-webkit-datetime-edit-(year|month|day|week|hour|minute|second|millisecond|ampm)-field$/;
const _TEMPORAL_TYPES = Object.freeze(["date", "time", "datetime-local", "month", "week"]);

function _temporalPlan(type, value) {
  const v = String(value == null ? "" : value).trim();
  const time = (t) => { const m = /^(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/.exec(t);
    return m ? { hour: +m[1], minute: +m[2], second: m[3] != null ? +m[3] : null, millisecond: m[4] != null ? +m[4].padEnd(3, "0") : null } : null; };
  const date = (d) => { const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d); return m ? { year: +m[1], month: +m[2], day: +m[3] } : null; };
  let parts = null;
  if (type === "date") parts = date(v);
  else if (type === "time") parts = time(v);
  else if (type === "datetime-local") { const [d, t] = v.split("T"); const dp = d ? date(d) : null, tp = t ? time(t) : null; parts = dp && tp ? { ...dp, ...tp } : null; }
  else if (type === "month") { const m = /^(\d{4})-(\d{2})$/.exec(v); parts = m ? { year: +m[1], month: +m[2] } : null; }
  else if (type === "week") { const m = /^(\d{4})-W(\d{2})$/.exec(v); parts = m ? { year: +m[1], week: +m[2] } : null; }
  if (!parts) return null;
  if (parts.month != null && (parts.month < 1 || parts.month > 12)) return null;
  if (parts.day != null && (parts.day < 1 || parts.day > 31)) return null;
  if (parts.week != null && (parts.week < 1 || parts.week > 53)) return null;
  if (parts.hour != null && (parts.hour > 23 || parts.minute > 59 || (parts.second != null && parts.second > 59))) return null;
  return parts;
}

function _temporalMatches(type, want, actual) {
  const got = _temporalPlan(type, actual);
  if (!got || !want) return false;
  for (const k of ["year", "month", "day", "week", "hour", "minute", "second", "millisecond"]) {
    if (want[k] == null && (k === "second" || k === "millisecond")) { if (got[k]) return false; continue; }
    if (want[k] == null) continue;
    if ((got[k] == null ? 0 : got[k]) !== want[k]) return false;
  }
  return true;
}

// The segment kinds in display order, from a DOM.describeNode({pierce:true}) tree of the input.
function _temporalFields(node) {
  const out = [];
  const walk = (n) => {
    if (!n) return;
    const a = n.attributes || [];
    for (let i = 0; i + 1 < a.length; i += 2) if (a[i] === "pseudo") { const m = _TEMPORAL_FIELD_RE.exec(a[i + 1]); if (m) out.push(m[1]); }
    for (const r of n.shadowRoots || []) walk(r);
    for (const c of n.children || []) walk(c);
  };
  walk(node);
  return out;
}

async function _nodeIdFor(tabId, selector, nth) {
  await _cmd(tabId, "DOM.enable");
  const doc = await _cmd(tabId, "DOM.getDocument", { depth: 0 });
  const root = doc && doc.root && doc.root.nodeId;
  const found = root ? await _cmd(tabId, "DOM.querySelectorAll", { nodeId: root, selector: String(selector) }) : null;
  return found && Array.isArray(found.nodeIds) ? found.nodeIds[Number(nth) || 0] || null : null;
}

async function _pressPlain(tabId, key) {
  const base = _keyDescriptor(key, 0);
  if (Array.from(key).length === 1) base.text = key;
  try { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", ...base }); }
  finally { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...base }); }
  await _nap(6 + Math.random() * 8);
}

async function _readValue(tabId, selector, nth) {
  const r = await chrome.scripting.executeScript({ target: { tabId }, func: (sel, n) => {
    const el = document.querySelectorAll(sel)[n || 0]; return el ? String(el.value) : null; }, args: [String(selector), Number(nth) || 0] });
  return r && r[0] ? r[0].result : null;
}

async function _fillTemporal(tabId, selector, nth, type, value) {
  const want = _temporalPlan(type, value);
  if (!want) return null; // not the field's ISO form: the 1.6.10 keystroke path stays
  await ensureDbg(tabId); await _foreground(tabId);
  let fields = [];
  try {
    const nodeId = await _nodeIdFor(tabId, selector, nth);
    if (!nodeId) return { ok: false, code: "FILL_TARGET_NOT_FOUND", hint: "no element matches the fill selector" };
    const described = await _cmd(tabId, "DOM.describeNode", { nodeId, depth: -1, pierce: true });
    fields = _temporalFields(described && described.node);
    await _cmd(tabId, "DOM.focus", { nodeId });
  } catch (e) {
    return { ok: false, code: "FILL_FAILED", cause: String((e && e.message) || e).slice(0, 160), hint: "the native " + type + " field could not be focused" };
  }
  if (!fields.length) return { ok: false, code: "FILL_UNSUPPORTED_NATIVE", fieldType: type,
    hint: "the browser exposed no segments for this " + type + " field; type its displayed form with {type, keystroke:true}" };
  const pm = want.hour != null && want.hour >= 12;
  const digits = { year: want.year, month: want.month, day: want.day, week: want.week,
    hour: want.hour == null ? null : fields.includes("ampm") ? ((want.hour % 12) || 12) : want.hour,
    minute: want.minute, second: want.second == null ? 0 : want.second, millisecond: want.millisecond == null ? 0 : want.millisecond };
  let keystrokes = 0;
  const press = async (key) => { await _pressPlain(tabId, key); keystrokes++; };
  for (let i = 0; i < fields.length; i++) {
    const f = fields[i];
    // From the first segment (ArrowLeft there is harmless) to this one, whatever auto-advance did.
    for (let k = 0; k < fields.length; k++) await press("ArrowLeft");
    for (let k = 0; k < i; k++) await press("ArrowRight");
    if (f === "ampm") { await press(pm ? "P" : "A"); continue; }
    if (f === "month" && type === "month") {
      // a month input names its month: clear it and step up from January
      await press("Backspace");
      for (let k = 0; k < want.month; k++) await press("ArrowUp");
      continue;
    }
    const raw = digits[f];
    if (raw == null) continue;
    const text = f === "year" ? String(raw).padStart(4, "0") : String(raw).padStart(f === "millisecond" ? 3 : 2, "0");
    for (const ch of text) await press(ch);
  }
  await _nap(60);
  const finalValue = await _readValue(tabId, selector, nth);
  _bumpDbg(tabId);
  const ok = finalValue != null && _temporalMatches(type, want, finalValue);
  return { ok, ...(ok ? {} : { code: "FILL_MISMATCH" }), finalValue, verify: "native-" + type, fields, keystrokes };
}

// A range is set the way a keyboard user sets it: focus, Home (or End), then arrow steps. A click
// would move the thumb to the click point first (the probe saw it jump to 50).
async function _fillRange(tabId, selector, nth, value) {
  const want = Number(String(value == null ? "" : value).trim());
  const infoR = await chrome.scripting.executeScript({ target: { tabId }, func: (sel, n) => {
    const el = document.querySelectorAll(sel)[n || 0]; if (!el) return null;
    const num = (x, d) => { const v = parseFloat(x); return Number.isFinite(v) ? v : d; };
    const stepAttr = String(el.getAttribute("step") || "").trim().toLowerCase();
    return { min: num(el.min, 0), max: num(el.max, 100), step: stepAttr === "any" ? null : num(stepAttr, 1), disabled: !!el.disabled, value: String(el.value) };
  }, args: [String(selector), Number(nth) || 0] });
  const info = infoR && infoR[0] && infoR[0].result;
  if (!info) return { ok: false, code: "FILL_TARGET_NOT_FOUND", hint: "no element matches the fill selector" };
  if (!Number.isFinite(want) || String(value).trim() === "") return { ok: false, code: "FILL_INVALID", hint: "a range takes a number" };
  if (info.disabled) return { ok: false, code: "CLICK_TARGET_DISABLED", hint: "the range is disabled" };
  if (info.step == null) return { ok: false, code: "FILL_UNSUPPORTED_NATIVE", fieldType: "range", hint: "step=any has no keyboard grid: drag the thumb with {drag}" };
  const eps = info.step * 1e-6;
  if (want < info.min - eps || want > info.max + eps) return { ok: false, code: "FILL_MISMATCH", finalValue: info.value, hint: "the range holds " + info.min + " to " + info.max };
  const fromMin = Math.round((want - info.min) / info.step);
  if (Math.abs(info.min + fromMin * info.step - want) > eps) return { ok: false, code: "FILL_MISMATCH", finalValue: info.value, hint: want + " is not on the range's step of " + info.step };
  const top = info.min + Math.floor((info.max - info.min) / info.step + eps) * info.step;
  const fromMax = Math.round((top - want) / info.step);
  const useEnd = fromMax < fromMin;
  const count = useEnd ? fromMax : fromMin;
  if (count > 400) return { ok: false, code: "RANGE_TOO_FINE", finalValue: info.value, hint: "more than 400 arrow steps: drag the thumb with {drag}, then fill the last steps" };
  await ensureDbg(tabId); await _foreground(tabId);
  try {
    const nodeId = await _nodeIdFor(tabId, selector, nth);
    if (!nodeId) return { ok: false, code: "FILL_TARGET_NOT_FOUND", hint: "no element matches the fill selector" };
    await _cmd(tabId, "DOM.focus", { nodeId });
  } catch (e) { return { ok: false, code: "FILL_FAILED", cause: String((e && e.message) || e).slice(0, 160) }; }
  await _pressPlain(tabId, useEnd ? "End" : "Home");
  for (let k = 0; k < count; k++) await _pressPlain(tabId, useEnd ? "ArrowLeft" : "ArrowRight");
  await _nap(40);
  const finalValue = await _readValue(tabId, selector, nth);
  _bumpDbg(tabId);
  const ok = finalValue != null && Math.abs(Number(finalValue) - want) <= eps;
  return { ok, ...(ok ? {} : { code: "FILL_MISMATCH" }), finalValue, verify: "native-range", keystrokes: count + 1 };
}

// ── OS file chooser, clipboard capture and permission emulation (1.6.11) ─────
// File chooser: a Dragon click on an upload control opened the macOS panel over the user's screen,
// out of every CDP input's reach. Around each Dragon pointer/key step the chooser is intercepted
// (Page.setInterceptFileChooserDialog), so the panel never opens; interception is switched off
// again 1.5 s after the last Dragon input so the user's own clicks still open it.
const FILE_CHOOSER_WINDOW_MS = 1500, FILE_CHOOSER_PENDING_MS = 5 * 60 * 1000;
const _fileChooserState = {}; // tabId -> { timer }
const _fileChoosers = {};     // tabId -> last intercepted chooser { mode, backendNodeId, t }
const _pendingChooser = {};   // tabId -> an intercepted chooser that still waits for files

function _noteFileChooser(tabId, params) {
  _fileChoosers[tabId] = { mode: String((params && params.mode) || "selectSingle"), backendNodeId: params && params.backendNodeId, t: Date.now() };
}

async function _armFileChooser(tabId, inputKind) {
  if (inputKind !== "pointer" && inputKind !== "key") return 0;
  try { await ensureDbg(tabId); await _cmd(tabId, "Page.setInterceptFileChooserDialog", { enabled: true }); }
  catch (_) { return 0; }
  const st = _fileChooserState[tabId] || (_fileChooserState[tabId] = {});
  clearTimeout(st.timer);
  // Safety net: a step that throws never reaches the 1.5 s disarm, so interception also ends 30 s
  // after it was armed, whatever happens.
  st.timer = setTimeout(() => { _cmd(tabId, "Page.setInterceptFileChooserDialog", { enabled: false }).catch(() => {}); }, 30000);
  return Date.now();
}

function _disarmFileChooserLater(tabId) {
  const st = _fileChooserState[tabId];
  if (!st) return;
  clearTimeout(st.timer);
  st.timer = setTimeout(() => {
    _cmd(tabId, "Page.setInterceptFileChooserDialog", { enabled: false }).catch(() => {});
  }, FILE_CHOOSER_WINDOW_MS);
}

async function _takeFileChooser(tabId, since, waitMs) {
  const deadline = Date.now() + waitMs;
  for (;;) {
    const fc = _fileChoosers[tabId];
    if (fc && fc.t >= since) { delete _fileChoosers[tabId]; return fc; }
    if (Date.now() >= deadline) return null;
    await _nap(20);
  }
}

// files are resolved by the bridge through the upload allowlist (filesResolved); a caller's own
// `files` never reaches DOM.setFileInputFiles unresolved.
async function _answerFileChooser(tabId, chooser, s) {
  const files = Array.isArray(s.filesResolved) ? s.filesResolved : null;
  if (!files) {
    _pendingChooser[tabId] = chooser;
    return { opened: true, mode: chooser.mode, filled: 0, pending: true,
      hint: s.files != null ? "files must go through the bridge upload allowlist; call uploadFile with path to fill this chooser"
        : "the OS file dialog was intercepted and waits: repeat the step with files:[...] or call uploadFile with path (no selector) to fill it" };
  }
  if (chooser.mode === "selectSingle" && files.length > 1) {
    _pendingChooser[tabId] = chooser;
    return { opened: true, mode: chooser.mode, filled: 0, pending: true, code: "FILE_CHOOSER_SINGLE", hint: "this input takes one file; " + files.length + " were given" };
  }
  await _cmd(tabId, "DOM.setFileInputFiles", { files, backendNodeId: chooser.backendNodeId });
  delete _pendingChooser[tabId];
  return { opened: true, mode: chooser.mode, filled: files.length };
}

// Clipboard: what the PAGE writes when its "Copy" control runs, recorded in the page itself
// (Clipboard.writeText/write, a copy event's setData, else the selection). The OS clipboard is
// never read. A copy out of a private control, or text that looks like a secret, is reported
// only as redacted + length.
function _clipboardRecorder() {
  const KEY = Symbol.for("dragon.clipboard.v1");
  if (globalThis[KEY]) return true;
  const log = [];
  Object.defineProperty(globalThis, KEY, { value: log, configurable: true });
  const push = (source, text, priv) => {
    const value = String(text == null ? "" : text);
    log.push({ source, text: value.slice(0, 4000), length: value.length, private: !!priv, t: Date.now() });
    if (log.length > 20) log.shift();
  };
  const privateControl = (el) => !!el && el.tagName === "INPUT" && (/^password$/i.test(el.type || "") ||
    /pass|secret|token|otp|cvv|cvc|card|pin/i.test([el.name, el.id, el.autocomplete].filter(Boolean).join(" ")));
  const C = globalThis.Clipboard && globalThis.Clipboard.prototype;
  if (C && typeof C.writeText === "function") {
    const writeText = C.writeText;
    C.writeText = function (text) { push("writeText", text, false); return writeText.apply(this, arguments); };
  }
  if (C && typeof C.write === "function") {
    const write = C.write;
    C.write = function (items) {
      try {
        for (const item of items || []) {
          if (item && Array.isArray(item.types) && item.types.includes("text/plain"))
            item.getType("text/plain").then((b) => b.text()).then((t) => push("write", t, false)).catch(() => {});
        }
      } catch (_) {}
      return write.apply(this, arguments);
    };
  }
  let copying = null;
  const D = globalThis.DataTransfer && globalThis.DataTransfer.prototype;
  if (D && typeof D.setData === "function") {
    const setData = D.setData;
    D.setData = function (type, value) {
      if (copying && /^text(\/plain)?$/i.test(String(type))) copying.set = String(value);
      return setData.apply(this, arguments);
    };
  }
  document.addEventListener("copy", (e) => {
    const active = document.activeElement;
    const field = active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA") && typeof active.selectionStart === "number";
    const selected = field ? String(active.value).slice(active.selectionStart, active.selectionEnd) : String(globalThis.getSelection ? globalThis.getSelection() : "");
    const priv = privateControl(active);
    copying = { set: null };
    setTimeout(() => {
      const set = copying && copying.set;
      copying = null;
      if (set != null) push("copy-event", set, priv);
      else if (!e.defaultPrevented) push("selection", selected, priv);
    }, 0);
  }, true);
  return true;
}

async function _evalMain(tabId, expression) {
  const r = await _cmd(tabId, "Runtime.evaluate", { expression, returnByValue: true, awaitPromise: false });
  if (r && r.exceptionDetails) throw new Error(String((r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text || "page evaluation failed").slice(0, 160));
  return r && r.result ? r.result.value : undefined;
}

// revealTestData: hand the values Dragon typed to the live mask, which re-syncs at once.
// 1.6.11: while a recording runs, a trusted click into a field sometimes leaves focus on <body>
// (1.6.10 too: {fill} then failed TYPE_VERIFY_FAILED or CLEAR_FAILED about half the time). Before
// select-all or typing, Dragon checks that the field holds focus and, if it does not, focuses it
// through CDP DOM.focus — never a script focus() in the page.
async function _ensureFieldFocus(tabId, selector, nth) {
  if (!selector) return { focused: null };
  const check = async () => {
    try {
      const r = await chrome.scripting.executeScript({ target: { tabId }, func: (sel, n) => {
        const el = document.querySelectorAll(sel)[n || 0];
        if (!el) return null;
        let active = document.activeElement;
        while (active && active.shadowRoot && active.shadowRoot.activeElement) active = active.shadowRoot.activeElement;
        return active === el || (!!active && el.contains(active));
      }, args: [String(selector), Number(nth) || 0] });
      return r && r[0] ? r[0].result : null;
    } catch (_) { return null; }
  };
  if ((await check()) !== false) return { focused: true };
  try { const nodeId = await _nodeIdFor(tabId, selector, nth); if (nodeId) await _cmd(tabId, "DOM.focus", { nodeId }); } catch (_) {}
  await _nap(30);
  return { focused: (await check()) === true, via: "dom-focus" };
}

async function _focusUnderLastPress(tabId) {
  const s = _dbg[tabId];
  const last = s && s.lastPress;
  if (!last || Date.now() - last.at > 10000) return false;
  try {
    const hit = await _cmd(tabId, "DOM.getNodeForLocation", { x: Math.round(last.x), y: Math.round(last.y), includeUserAgentShadowDOM: false });
    if (!hit || !hit.backendNodeId) return false;
    await _cmd(tabId, "DOM.focus", { backendNodeId: hit.backendNodeId });
    await _nap(30);
    return true;
  } catch (_) { return false; }
}

async function _syncRevealValues(tabId, values) {
  try {
    await chrome.scripting.executeScript({ target: { tabId }, func: (list) => {
      if (!self.__dbPrivacyReveal) return false;
      self.__dbPrivacyReveal.values = list;
      if (typeof self.__dbPrivacyMaskRefresh === "function") self.__dbPrivacyMaskRefresh();
      return true;
    }, args: [values] });
  } catch (_) {}
}

async function _armClipboard(tabId) {
  try { await ensureDbg(tabId); await _evalMain(tabId, "(" + _clipboardRecorder.toString() + ")()"); return true; }
  catch (_) { return false; }
}

async function _readClipboardCapture(tabId) {
  await _nap(80); // Clipboard.write reads its blob asynchronously
  let entries;
  try { entries = await _evalMain(tabId, "(() => { const log = globalThis[Symbol.for('dragon.clipboard.v1')]; return log ? log.splice(0) : null; })()"); }
  catch (e) { return { written: false, error: String((e && e.message) || e).slice(0, 120) }; }
  if (entries == null) return { written: false, installed: false, hint: "no capture is armed in this document: put captureClipboard:true on the step that copies" };
  if (!entries.length) return { written: false, hint: "the page wrote nothing to the clipboard (a copy through a saved reference to writeText is not seen)" };
  const last = entries[entries.length - 1];
  const secretShaped = DragonRedaction.redactRefText(last.text) !== last.text;
  if (last.private || secretShaped) return { written: true, source: last.source, length: last.length, redacted: true, writes: entries.length };
  return { written: true, source: last.source, text: last.text, length: last.length, ...(last.length > last.text.length ? { truncated: true } : {}), writes: entries.length };
}

// Permission prompts are browser UI, and chrome.debugger has no Browser domain to answer them
// (setting a real site permission needs the contentSettings permission, which would disable the
// extension for every user until they accept it). {permissions} answers them INSIDE the page
// instead: geolocation, permissions.query, getUserMedia (a test camera/silent microphone) and
// Notification — installed for every new document of this tab while Dragon drives it.
const _PERMISSION_NAMES = Object.freeze(["geolocation", "camera", "microphone", "notifications"]);
const _permEmu = {}; // tabId -> { cfg, identifier, source }

function _permissionPlan(spec) {
  if (spec === "reset" || spec === "status") return { ok: true, op: spec };
  const bad = (hint) => ({ ok: false, code: "PERMISSIONS_INVALID", hint });
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) return bad('permissions is {geolocation|camera|microphone|notifications:"grant"|"deny", position?}, "status" or "reset"');
  const cfg = {};
  for (const key of Object.keys(spec)) {
    if (key === "position") continue;
    if (!_PERMISSION_NAMES.includes(key)) return bad("unknown permission " + key + "; known: " + _PERMISSION_NAMES.join(", "));
    if (spec[key] !== "grant" && spec[key] !== "deny") return bad(key + ' is "grant" or "deny"');
    cfg[key] = spec[key];
  }
  if (!Object.keys(cfg).length) return bad("name at least one permission");
  if (spec.position != null) {
    const p = spec.position || {};
    const latitude = Number(p.latitude), longitude = Number(p.longitude), accuracy = p.accuracy == null ? 10 : Number(p.accuracy);
    if (!(Number.isFinite(latitude) && latitude >= -90 && latitude <= 90 && Number.isFinite(longitude) && longitude >= -180 && longitude <= 180 && Number.isFinite(accuracy) && accuracy > 0))
      return bad("position is {latitude -90..90, longitude -180..180, accuracy? > 0}");
    cfg.position = { latitude, longitude, accuracy };
  } else if (cfg.geolocation === "grant") return bad('geolocation:"grant" needs position:{latitude,longitude}');
  return { ok: true, op: "set", cfg };
}

function _permissionShim(cfg) {
  const KEY = Symbol.for("dragon.permissions.v1");
  if (globalThis[KEY]) { globalThis[KEY].cfg = cfg; return true; }
  const state = { cfg, log: [] };
  Object.defineProperty(globalThis, KEY, { value: state, configurable: true });
  const setting = (name) => state.cfg[name];
  const note = (name, answer) => { state.log.push({ name, answer, t: Date.now() }); if (state.log.length > 50) state.log.shift(); };
  const geo = globalThis.navigator && navigator.geolocation;
  if (geo) {
    const G = Object.getPrototypeOf(geo);
    const getCurrentPosition = G.getCurrentPosition, watchPosition = G.watchPosition, clearWatch = G.clearWatch;
    const position = () => {
      const p = state.cfg.position || {};
      const coords = { latitude: p.latitude, longitude: p.longitude, accuracy: p.accuracy, altitude: null, altitudeAccuracy: null, heading: null, speed: null };
      return { coords: { ...coords, toJSON: () => coords }, timestamp: Date.now(), toJSON() { return { coords, timestamp: this.timestamp }; } };
    };
    const denied = () => ({ code: 1, message: "User denied Geolocation", PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3 });
    const watches = new Set();
    let nextWatch = 7000;
    G.getCurrentPosition = function (ok, err) {
      const s = setting("geolocation");
      if (!s) return getCurrentPosition.apply(this, arguments);
      note("geolocation", s);
      setTimeout(() => { if (s === "grant") { if (ok) ok(position()); } else if (err) err(denied()); }, 0);
    };
    G.watchPosition = function (ok, err) {
      const s = setting("geolocation");
      if (!s) return watchPosition.apply(this, arguments);
      note("geolocation", s);
      const id = ++nextWatch; watches.add(id);
      setTimeout(() => { if (!watches.has(id)) return; if (s === "grant") { if (ok) ok(position()); } else if (err) err(denied()); }, 0);
      return id;
    };
    G.clearWatch = function (id) { if (watches.delete(id)) return; return clearWatch.apply(this, arguments); };
  }
  const P = globalThis.Permissions && globalThis.Permissions.prototype;
  if (P && typeof P.query === "function") {
    const query = P.query;
    P.query = function (descriptor) {
      const name = descriptor && descriptor.name;
      const s = ["geolocation", "camera", "microphone", "notifications"].includes(name) ? setting(name) : null;
      if (!s) return query.apply(this, arguments);
      return Promise.resolve({ name, state: s === "grant" ? "granted" : "denied", onchange: null,
        addEventListener() {}, removeEventListener() {}, dispatchEvent() { return false; } });
    };
  }
  const M = globalThis.MediaDevices && globalThis.MediaDevices.prototype;
  if (M && typeof M.getUserMedia === "function") {
    const getUserMedia = M.getUserMedia;
    M.getUserMedia = function (constraints) {
      const c = constraints || {};
      const video = !!c.video, audio = !!c.audio;
      const sv = video ? setting("camera") : null, sa = audio ? setting("microphone") : null;
      if (!(video || audio) || (video && !sv) || (audio && !sa)) return getUserMedia.apply(this, arguments);
      if (video) note("camera", sv);
      if (audio) note("microphone", sa);
      if (sv === "deny" || sa === "deny") return Promise.reject(new DOMException("Permission denied", "NotAllowedError"));
      const tracks = [];
      if (video) {
        const canvas = document.createElement("canvas"); canvas.width = 640; canvas.height = 480;
        const g = canvas.getContext("2d"); let n = 0;
        const draw = () => { g.fillStyle = "#123"; g.fillRect(0, 0, 640, 480); g.fillStyle = "#fff"; g.font = "28px sans-serif"; g.fillText("Dragon test camera " + (n++), 24, 240); };
        draw();
        const timer = setInterval(draw, 200);
        const track = canvas.captureStream(5).getVideoTracks()[0];
        track.addEventListener("ended", () => clearInterval(timer));
        tracks.push(track);
      }
      if (audio) {
        const ctx = new (globalThis.AudioContext || globalThis.webkitAudioContext)();
        const osc = ctx.createOscillator(), gain = ctx.createGain(), dest = ctx.createMediaStreamDestination();
        gain.gain.value = 0; osc.connect(gain); gain.connect(dest); osc.start();
        tracks.push(dest.stream.getAudioTracks()[0]);
      }
      return Promise.resolve(new MediaStream(tracks));
    };
  }
  const N = globalThis.Notification;
  if (typeof N === "function") {
    const own = Object.getOwnPropertyDescriptor(N, "permission");
    try {
      Object.defineProperty(N, "permission", { configurable: true, get() {
        const s = setting("notifications");
        return s ? (s === "grant" ? "granted" : "denied") : (own && own.get ? own.get.call(N) : (own ? own.value : "default"));
      } });
    } catch (_) {}
    const requestPermission = N.requestPermission;
    N.requestPermission = function (callback) {
      const s = setting("notifications");
      if (!s) return requestPermission.apply(this, arguments);
      note("notifications", s);
      const answer = s === "grant" ? "granted" : "denied";
      if (typeof callback === "function") setTimeout(() => callback(answer), 0);
      return Promise.resolve(answer);
    };
  }
  return true;
}

async function applyPermissions(tabId, spec) {
  const plan = _permissionPlan(spec);
  if (!plan.ok) return plan;
  await ensureDbg(tabId);
  const readState = "(() => { const s = globalThis[Symbol.for('dragon.permissions.v1')]; return s ? { cfg: s.cfg, log: s.log.slice(-50) } : null; })()";
  if (plan.op === "status") {
    const page = await _evalMain(tabId, readState);
    return { ok: true, emulated: !!_permEmu[tabId], permissions: _permEmu[tabId] ? _permEmu[tabId].cfg : null, requests: (page && page.log) || [] };
  }
  const prev = _permEmu[tabId];
  if (prev && prev.identifier) { try { await _cmd(tabId, "Page.removeScriptToEvaluateOnNewDocument", { identifier: prev.identifier }); } catch (_) {} }
  if (plan.op === "reset") {
    delete _permEmu[tabId];
    await _evalMain(tabId, "(() => { const s = globalThis[Symbol.for('dragon.permissions.v1')]; if (s) s.cfg = {}; return true; })()");
    return { ok: true, emulated: false, reset: true };
  }
  const source = "(" + _permissionShim.toString() + ")(" + JSON.stringify(plan.cfg) + ")";
  const added = await _cmd(tabId, "Page.addScriptToEvaluateOnNewDocument", { source });
  await _evalMain(tabId, source);
  _permEmu[tabId] = { cfg: plan.cfg, identifier: added && added.identifier, source };
  return { ok: true, emulated: true, permissions: plan.cfg,
    hint: "answered inside the page for this tab, now and after each navigation while Dragon drives it; the browser prompt never opens" };
}

async function _reapplyPermissionEmulation(tabId) {
  const e = _permEmu[tabId];
  if (!e) return;
  const added = await _cmd(tabId, "Page.addScriptToEvaluateOnNewDocument", { source: e.source });
  e.identifier = added && added.identifier;
  await _evalMain(tabId, e.source);
}

async function qaFillField(tabId, p) {
  // Keep this function self-contained: acceptance extracts the real function
  // into a VM. This source is pinned to the W2 vocabulary mirrored above.
  const sensitive = new RegExp(String.raw`password|passwd|passcode|pwd|(?:new|old|current|confirm|confirmation|repeat)[-_\s]*pass(?:word)?\b|\bpass(?!-(?:through|thru))\b|\bsecret\b|(?<![\w-])pin(?![\w-])|[-_\s]pin(?![\w-])|\bpin[-_]?(?:code|number|num)\b|otp|2fa|mfa|verification[-_\s]*code|api[-_\s]*(?:key|token)|authorization|bearer|cookie|session(?:[-_\s]*id)?|credit[-_\s]*card|card[-_\s]*number|cc[-_\s]*number|cvv|cvc|(?:access|refresh|id|auth|csrf|reset)[-_\s]*token\b|(?<!design[-_\s])(?<!css[-_\s])(?<!theme[-_\s])(?<!color[-_\s])(?<!spacing[-_\s])\btoken\b`, "i");
  const secretReport = (raw) => ({ redacted: true, present: raw != null && String(raw) !== "", length: raw == null ? null : String(raw).length });
  const sel = p.selector;
  const info = await chrome.scripting.executeScript({
    target: { tabId },
    func: (s, n) => { const el = document.querySelectorAll(s)[n || 0]; return el ? {
      type: (el.type || el.tagName).toLowerCase(), value: "value" in el ? String(el.value == null ? "" : el.value) : null,
      name: el.name || el.getAttribute("name") || "", id: el.id || "", autocomplete: el.autocomplete || el.getAttribute("autocomplete") || "" } : null; },
    args: [String(sel), Number(p.nth) || 0],
  });
  const meta = info && info[0] && info[0].result;
  if (!meta) return { ok: false, code: "FILL_TARGET_NOT_FOUND", error: "field not found",
    hint: "no element matches the fill selector; the step shape is {fill:{selector,value}} or {fill:value, selector}" };
  // A native <select> takes the option whose value or label matches, by typeahead: never a click
  // (on macOS it opens an OS menu outside the page) and never select-all/delete (1.6.11).
  if (meta.type === "select-one" || meta.type === "select-multiple") {
    const target = await _nativeSelectTarget(tabId, { selector: sel, nth: p.nth });
    if (target && target.found) {
      const picked = await _selectNativeOption(tabId, target, { fillValue: p.value });
      return { ...picked, requested: String(p.value), beforeValue: meta.value, fieldType: meta.type, verify: "native-select",
                ...(picked.ok ? { finalValue: picked.value } : {}) };
    }
  }
  // Native date/time, range and colour fields (1.6.11): typed segment by segment, stepped with keys,
  // or refused by name — never select-all/delete (CLEAR_FAILED) and never a click that moves a thumb.
  if (["date", "time", "datetime-local", "month", "week"].includes(meta.type)) { // inline: acceptance runs qaFillField alone in a VM
    const temporal = await _fillTemporal(tabId, sel, p.nth, meta.type, p.value);
    if (temporal) return { ...temporal, requested: String(p.value), beforeValue: meta.value, fieldType: meta.type };
  }
  if (meta.type === "range") return { ...(await _fillRange(tabId, sel, p.nth, p.value)), requested: String(p.value), beforeValue: meta.value, fieldType: meta.type };
  if (meta.type === "color") return { ok: false, code: "FILL_UNSUPPORTED_NATIVE", fieldType: "color", beforeValue: meta.value, requested: String(p.value),
    hint: "a colour input opens the OS colour panel, which no trusted page input reaches" };
  const secret = meta.type === "password" || sensitive.test([sel, meta.name, meta.id, meta.autocomplete].filter(Boolean).join(" "));
  const isDate = !!p.date || meta.type === "date";
  const requested = String(p.value);
  const typed = await trustedType(tabId, requested, { selector: sel, nth: p.nth, clear: true, keystroke: isDate });
  if (!typed.ok) {
    if (!secret) return { ...typed, beforeValue: meta.value, requested };
    return { ok: false, code: typed.code || "FILL_FAILED", error: typed.error || typed.hint,
      beforeValue: secretReport(meta.value), requested: secretReport(requested), fieldType: meta.type, redacted: true };
  }
  await _nap(120);
  const rb = await chrome.scripting.executeScript({
    target: { tabId },
    func: (s, n) => { const el = document.querySelectorAll(s)[n || 0]; return el ? el.value : null; },
    args: [String(sel), Number(p.nth) || 0],
  });
  const value = rb && rb[0] && rb[0].result;
  const finalValue = value == null ? null : String(value);
  if (finalValue !== requested) {
    if (secret) return { ok: false, code: "FILL_MISMATCH", beforeValue: secretReport(meta.value),
      finalValue: secretReport(finalValue), requested: secretReport(requested), fieldType: meta.type, redacted: true };
    // trustedType already judged a grouped re-render of the typed number ("formatted-number": 120000
    // shown as 120,000 in a currency field); the fill takes the same reading while the field still shows
    // it. Before, every such fill was FILL_MISMATCH (six times in the 2026-10-28 canary).
    if (typed.verify === "formatted-number" && finalValue === typed.finalValue)
      return { ok: true, value: finalValue, beforeValue: meta.value, finalValue, requested, fieldType: meta.type, clear: typed.clear, verify: "formatted-number" };
    return { ok: false, code: "FILL_MISMATCH", beforeValue: meta.value, finalValue, requested, fieldType: meta.type };
  }
  if (secret) return { ok: true, value: secretReport(finalValue), beforeValue: secretReport(meta.value),
    finalValue: secretReport(finalValue), requested: secretReport(requested), fieldType: meta.type,
    redacted: true, clear: !!typed.clear };
  return { ok: true, value: finalValue, beforeValue: meta.value, finalValue, requested,
    fieldType: meta.type, clear: typed.clear };
}

// ── native <select> (1.6.11) ────────────────────────────────────────────────
// A native <select>'s list is browser UI — on macOS an NSMenu outside the page — so clicking it opens
// a menu no CDP input reaches and nothing renders in the DOM to pick (the session saw exactly that).
// Typeahead is the one trusted way to pick in a closed native select on every platform (on macOS the
// arrow keys and Space open the NSMenu too): the option label's keystrokes move the selection, the
// page gets real input/change events, and a pause over 1 s resets the browser's typeahead buffer. Each
// keystroke that lands on another option fires its own change, as a person typing would;
// changeEvents/intermediateChanges report it so a QA caller can judge an app that saves on change.
const _nativeSelectTypedAt = new Map();
const NATIVE_TYPEAHEAD_RESET_MS = 1100;

// Which native <select> a {select}/{fill} means: its CSS selector (or a <label> for it), a triggerText
// naming its label / aria-label / title / name / shown option, or — when no trigger is named and the
// top dialog (else the page) has no ARIA combobox — its first visible native select.
async function _nativeSelectTarget(tabId, p) {
  p = p || {};
  const sel = p.selector != null ? p.selector : p.triggerSelector;
  let inj = null;
  try {
    inj = await chrome.scripting.executeScript({ target: { tabId }, func: (sel, nth, triggerText) => {
      const norm = (x) => String(x == null ? "" : x).replace(/\s+/g, " ").trim().toLowerCase();
      const vis = (e) => { const r = e.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return false; const cs = getComputedStyle(e); return cs.display !== "none" && cs.visibility !== "hidden"; };
      const all = [...document.querySelectorAll("select")];
      const pack = (el, by) => ({ found: true, index: all.indexOf(el), by, multiple: !!el.multiple });
      if (sel != null) {
        let el = null;
        try { el = document.querySelectorAll(String(sel))[nth || 0] || null; } catch (_) { return { found: false }; }
        if (!el) return { found: false };
        if (el.tagName === "SELECT") return pack(el, "selector");
        if (el.tagName === "LABEL" && el.control && el.control.tagName === "SELECT") return pack(el.control, "label");
        return { found: false };
      }
      const dialogs = [...document.querySelectorAll('[role=dialog],[role=alertdialog],[aria-modal="true"],dialog[open]')].filter(vis);
      const root = dialogs[dialogs.length - 1] || document;
      // A select a person can see: Radix and others keep a visually hidden (1 px, aria-hidden) native
      // select behind their custom trigger for form submission — that one is never the target.
      const usable = (e) => { if (!vis(e) || (e.closest && e.closest('[aria-hidden="true"]'))) return false; const r = e.getBoundingClientRect(); return r.width >= 4 && r.height >= 4; };
      const scoped = [...root.querySelectorAll("select")].filter(usable);
      if (triggerText != null) {
        const want = norm(triggerText);
        if (!want) return { found: false };
        const names = (el) => {
          const out = [];
          try { for (const l of (el.labels || [])) out.push(l.textContent); } catch (_) {}
          for (const a of ["aria-label", "title", "name"]) { const v = el.getAttribute(a); if (v) out.push(v); }
          for (const id of String(el.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean)) { const n = document.getElementById(id); if (n) out.push(n.textContent); }
          const o = el.options[el.selectedIndex]; if (o) out.push(o.label || o.text);
          return out.map(norm).filter(Boolean);
        };
        const hit = scoped.find((el) => names(el).some((n) => n === want)) || scoped.find((el) => names(el).some((n) => n.includes(want)));
        return hit ? pack(hit, "triggerText") : { found: false };
      }
      // No trigger named: ARIA comboboxes keep the default they had; a top dialog (else page) without
      // one falls back to its native selects (a single native <select> is an implicit combobox).
      const aria = [...root.querySelectorAll('button[role=combobox],[role=combobox],[aria-haspopup=listbox]')].filter((e) => e.tagName !== "SELECT" && vis(e));
      if (aria.length) return { found: false };
      const el = scoped[nth || 0];
      return el ? pack(el, "default") : { found: false };
    }, args: [sel == null ? null : String(sel), Number(p.nth) || 0, p.triggerText == null ? null : String(p.triggerText)] });
  } catch (_) { return { found: false }; }
  return (inj && inj[0] && inj[0].result) || { found: false };
}

// Focus the index-th <select> through CDP DOM.focus — never a click, which opens the OS menu.
async function _focusNativeSelect(tabId, index) {
  try {
    await _cmd(tabId, "DOM.enable");
    const doc = await _cmd(tabId, "DOM.getDocument", { depth: 0 });
    const root = doc && doc.root && doc.root.nodeId;
    const found = root ? await _cmd(tabId, "DOM.querySelectorAll", { nodeId: root, selector: "select" }) : null;
    const nodeId = found && Array.isArray(found.nodeIds) ? found.nodeIds[index] : null;
    if (!nodeId) return { ok: false, cause: "SELECT_GONE" };
    await _cmd(tabId, "DOM.focus", { nodeId });
    return { ok: true };
  } catch (e) { return { ok: false, cause: String((e && e.message) || e).slice(0, 160) }; }
}

async function _selectNativeOption(tabId, t, p) {
  p = p || {};
  const want = { text: p.optionText != null ? String(p.optionText) : null, value: p.optionValue != null ? String(p.optionValue) : null,
    index: p.optionIndex != null ? Number(p.optionIndex) : null, any: p.fillValue != null ? String(p.fillValue) : null };
  const planned = await chrome.scripting.executeScript({ target: { tabId }, func: (idx, want) => {
    const el = document.querySelectorAll("select")[idx];
    if (!el) return { gone: true };
    const norm = (x) => String(x == null ? "" : x).replace(/\s+/g, " ").trim();
    const opts = [...el.options].map((o, i) => ({ i, text: norm(o.label || o.text), value: o.value,
      disabled: !!(o.disabled || (o.parentElement && o.parentElement.tagName === "OPTGROUP" && o.parentElement.disabled)) }));
    const plan = { multiple: !!el.multiple, disabled: !!el.disabled || (typeof el.matches === "function" && el.matches(":disabled")),
      selectedIndex: el.selectedIndex, options: opts.map((o) => o.text).slice(0, 40), by: null, candidates: [], sharing: 0 };
    const byText = (w) => {
      const exact = norm(w), lower = exact.toLowerCase();
      const tiers = [["exact", (o) => o.text === exact], ["case", (o) => o.text.toLowerCase() === lower],
        ["prefix", (o) => !!lower && o.text.toLowerCase().startsWith(lower)], ["contains", (o) => !!lower && o.text.toLowerCase().includes(lower)]];
      for (const [by, test] of tiers) { const m = opts.filter(test); if (m.length) return { by, m }; }
      return { by: null, m: [] };
    };
    if (want.value != null) { plan.by = "value"; plan.candidates = opts.filter((o) => o.value === want.value); }
    else if (want.index != null) { plan.by = "index"; plan.candidates = Number.isInteger(want.index) && opts[want.index] ? [opts[want.index]] : []; }
    else if (want.any != null) {
      const byValue = opts.filter((o) => o.value === want.any);
      if (byValue.length) { plan.by = "value"; plan.candidates = byValue; }
      else { const r = byText(want.any); plan.by = r.by; plan.candidates = r.m; }
    } else if (want.text != null) { const r = byText(want.text); plan.by = r.by; plan.candidates = r.m; }
    // Labels that begin with the target's: a typeahead search lands on the first of them counted from
    // the current selection, so each extra one may need another pass.
    const target = plan.candidates[0];
    if (target) plan.sharing = opts.filter((o) => o.text.toLowerCase().startsWith(target.text.toLowerCase())).length;
    plan.candidates = plan.candidates.slice(0, 10);
    return plan;
  }, args: [t.index, want] });
  const plan = planned && planned[0] && planned[0].result;
  const base = { native: true, matchedBy: t.by };
  if (!plan || plan.gone) return { ok: false, stage: "trigger", code: "SELECT_TRIGGER_FAILED", cause: "SELECT_GONE", ...base,
    hint: "the native <select> left the page before it could be read; perceive again and retry" };
  if (plan.multiple) return { ok: false, stage: "trigger", code: "SELECT_NATIVE_MULTIPLE_UNSUPPORTED", ...base, options: plan.options,
    hint: "this is a <select multiple>: its options render in the page, so click each one ({clickSelector}, holding Mod to add) instead of {select}" };
  if (plan.disabled) return { ok: false, stage: "trigger", code: "SELECT_TARGET_DISABLED", ...base,
    hint: "the native <select> is disabled: satisfy the rule that enables it first" };
  if (!plan.candidates.length) {
    const asked = want.value != null ? "optionValue " + JSON.stringify(want.value) : want.index != null ? "optionIndex " + want.index
      : JSON.stringify(want.any != null ? want.any : want.text);
    return { ok: false, stage: "option", code: "SELECT_OPTION_NOT_FOUND", matched: 0, typed: false, ...base, options: plan.options,
      hint: "no option of this native <select> matched " + asked + "; it holds: " + plan.options.slice(0, 12).join(" | ") };
  }
  if (plan.candidates.length > 1) return { ok: false, stage: "option", code: "SELECT_OPTION_AMBIGUOUS", ...base, by: plan.by,
    candidates: plan.candidates.map((o) => o.text),
    hint: "several options match (" + plan.by + "): pass the full label as optionText, or optionValue / optionIndex" };
  const target = plan.candidates[0];
  const picked = { picked: target.text, value: target.value, index: target.i };
  if (target.disabled) return { ok: false, stage: "option", code: "SELECT_OPTION_DISABLED", ...base, ...picked,
    hint: "that option is disabled: a person cannot pick it either" };
  if (plan.selectedIndex === target.i) return { ok: true, ...picked, ...base, strategy: "none", typed: false, changed: false, changeEvents: 0, intermediateChanges: 0 };
  await ensureDbg(tabId); await _foreground(tabId);
  const focus = await _focusNativeSelect(tabId, t.index);
  if (!focus.ok) return { ok: false, stage: "trigger", code: "SELECT_TRIGGER_FAILED", cause: focus.cause, ...base,
    hint: "could not focus the native <select> (it is never clicked: a click opens the OS menu); make it visible and enabled, then retry" };
  // Count the change/input events the page receives (isolated world, observe-only).
  const watch = async (on) => {
    const r = await chrome.scripting.executeScript({ target: { tabId }, func: (idx, on) => {
      const el = document.querySelectorAll("select")[idx];
      const reg = globalThis.__dragonNativeSelectWatch = globalThis.__dragonNativeSelectWatch || [];
      if (on) {
        if (!el) return null;
        const rec = { el, change: 0, input: 0 };
        rec.on = (e) => { rec[e.type] = (rec[e.type] || 0) + 1; };
        el.addEventListener("change", rec.on, true); el.addEventListener("input", rec.on, true);
        reg.push(rec);
        return { focused: document.activeElement === el };
      }
      const at = reg.findIndex((r) => r.el === el);
      const rec = at >= 0 ? reg.splice(at, 1)[0] : null;
      if (rec) { rec.el.removeEventListener("change", rec.on, true); rec.el.removeEventListener("input", rec.on, true); }
      const o = el && el.options[el.selectedIndex];
      return { change: rec ? rec.change : null, input: rec ? rec.input : null, selectedIndex: el ? el.selectedIndex : -1,
        selectedText: o ? String(o.label || o.text).replace(/\s+/g, " ").trim() : null };
    }, args: [t.index, on] });
    return (r && r[0] && r[0].result) || null;
  };
  const armed = await watch(true);
  if (!armed || !armed.focused) {
    await watch(false);
    return { ok: false, stage: "trigger", code: "SELECT_TRIGGER_FAILED", cause: "NOT_FOCUSED", ...base,
      hint: "the native <select> did not take focus; make it visible and enabled, then retry" };
  }
  const attempts = Math.max(1, Math.min(6, plan.sharing || 1));
  let used = 0;
  for (; used < attempts; used++) {
    const since = Date.now() - (_nativeSelectTypedAt.get(tabId) || 0);
    if (since < NATIVE_TYPEAHEAD_RESET_MS) await _nap(NATIVE_TYPEAHEAD_RESET_MS - since);
    for (const ch of target.text) {
      try { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", text: ch, key: ch }); }
      finally { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", key: ch }); }
      await _nap(5 + Math.random() * 9);
    }
    _nativeSelectTypedAt.set(tabId, Date.now());
    await _nap(60);
    const now = await chrome.scripting.executeScript({ target: { tabId }, func: (idx) => {
      const el = document.querySelectorAll("select")[idx]; return el ? el.selectedIndex : -1; }, args: [t.index] });
    if (now && now[0] && now[0].result === target.i) { used++; break; }
  }
  const seen = (await watch(false)) || {};
  _bumpDbg(tabId);
  const landed = seen.selectedIndex === target.i;
  const evidence = { strategy: "typeahead", typed: true, attempts: Math.min(used, attempts), changeEvents: seen.change == null ? null : seen.change,
    intermediateChanges: seen.change == null ? null : Math.max(0, seen.change - (landed ? 1 : 0)) };
  if (landed) return { ok: true, ...picked, ...base, ...evidence, changed: true };
  return { ok: false, stage: "option", code: "SELECT_NATIVE_UNREACHABLE", ...base, ...evidence, wanted: target.text, selectedText: seen.selectedText,
    hint: "typeahead did not reach " + JSON.stringify(target.text) + ": another option label begins the same way and the browser lands on it first" };
}

// qaSelectOption — robust combobox/select picker. Handles Radix Select, cmdk command
// palettes, and portal-rendered option lists. Opens the control (explicit trigger, or the
// first combobox by default), POLLS for the option to render (portals render late), and—if the
// open popover has a search box—types to filter first (cmdk pattern). Verifies the pick.
async function qaSelectOption(tabId, p) {
  p = p || {};
  // A native <select> is resolved first and picked by focus + typeahead, never clicked (1.6.11);
  // ARIA/Radix/cmdk selects keep the path below unchanged.
  const native = await _nativeSelectTarget(tabId, p);
  if (native && native.found) return _selectNativeOption(tabId, native, p);
  const optSel = "[role=option],[cmdk-item],[data-radix-collection-item],[role=menuitemradio],[role=menuitem],li[role],li";
  // An option already showing in an open list is picked directly: the list may cover its own trigger
  // (Radix Select's item-aligned content sits over it), so a trigger click would miss.
  if (p.optionText != null) {
    const shown = await _findByText(tabId, p.optionText, { sel: "[role=option],[cmdk-item],[role=menuitemradio]" });
    if (shown && shown.ok && !shown.disabled && !shown.covered) {
      await _nap(60);
      await trustedClickXY(tabId, shown.x, shown.y, {});
      await _nap(300);
      return { ok: true, picked: shown.txt, typed: false, alreadyOpen: true };
    }
  }
  const openTrigger = async () => {
    if (p.triggerSelector) return trustedClickSelector(tabId, p.triggerSelector, p.nth, {});
    if (p.triggerText) return qaClickText(tabId, { text: p.triggerText });
    // The first combobox of the top dialog when one is open, else of the page: a page control behind
    // a modal is never the one meant, and a click outside a modal dialog closes it.
    const pt = await _comboboxPoint(tabId, p.nth);
    if (!pt.ok) return { ok: false, code: "CLICK_TARGET_NOT_FOUND", matched: pt.matched || 0 };
    await _nap(60);
    return trustedClickXY(tabId, pt.x, pt.y, {});
  };
  const trigger = await openTrigger();
  if (!trigger || trigger.ok === false) {
    const named = p.triggerText != null ? "trigger " + JSON.stringify(String(p.triggerText)) : p.triggerSelector ? "triggerSelector " + JSON.stringify(String(p.triggerSelector)) : "the first combobox";
    return { ok: false, stage: "trigger", code: "SELECT_TRIGGER_FAILED", cause: (trigger && trigger.code) || null,
      matched: trigger && trigger.matched, coveredBy: (trigger && trigger.coveredBy) || undefined,
      hint: "could not click " + named + ((trigger && trigger.code) ? " (" + trigger.code + ")" : "") + ": a select shows its current value, so triggerText is that value (or pass a CSS triggerSelector); if a list is already open, press Escape first" };
  }

  const searchSel = "[cmdk-input],[role=dialog] input[type=text],[role=listbox] input,[role=combobox][aria-expanded=true] input";
  // Two attempts: the first trigger click may have CLOSED an already-open list (toggle) —
  // if no options render, re-toggle and poll again. A list that is showing without the option is
  // the answer, so it is not toggled shut. Also types into a cmdk search box if present.
  let typed = false, f = null;
  for (let attempt = 0; attempt < 2 && !(f && f.ok); attempt++) {
    if (attempt > 0) {
      if ((await _visibleOptions(tabId)).length) break;
      await openTrigger();
    }
    const deadline = Date.now() + 1600;
    while (Date.now() < deadline) {
      await _nap(170);
      if (!typed && p.optionText && (await _exists(tabId, { selector: searchSel }))) {
        await trustedType(tabId, String(p.search || p.optionText), {}); typed = true; await _nap(380);
      }
      f = await _findByText(tabId, p.optionText, { sel: optSel });
      if (f && f.ok) break;
    }
  }
  if (!f || !f.ok) {
    const options = await _visibleOptions(tabId);
    return { ok: false, stage: "option", code: "SELECT_OPTION_NOT_FOUND", matched: (f && f.matched) || 0, typed, options,
      hint: options.length ? "no option matched " + JSON.stringify(String(p.optionText)) + "; the open list shows: " + options.slice(0, 8).join(" | ")
        : "no option list was showing after the trigger click; perceive the page to see what the control opened" };
  }
  await _nap(60);
  await trustedClickXY(tabId, f.x, f.y, {});
  await _nap(300);
  return { ok: true, picked: f.txt, typed };
}

// The first visible combobox of the top dialog (else of the page), scrolled into view: its centre.
async function _comboboxPoint(tabId, nth) {
  const inj = await chrome.scripting.executeScript({ target: { tabId }, func: (n) => {
    const vis = (e) => { const r = e.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return false; const cs = getComputedStyle(e); return cs.display !== 'none' && cs.visibility !== 'hidden'; };
    const dialogs = [...document.querySelectorAll('[role=dialog],[role=alertdialog],[aria-modal="true"]')].filter(vis);
    const root = dialogs[dialogs.length - 1] || document;
    const boxes = [...root.querySelectorAll('button[role=combobox],[role=combobox],[aria-haspopup=listbox]')].filter(vis);
    const e = boxes[n || 0];
    if (!e) return { ok: false, matched: boxes.length };
    e.scrollIntoView({ block: 'center', inline: 'center' });
    const r = e.getBoundingClientRect();
    return { ok: true, matched: boxes.length, x: r.left + r.width / 2, y: r.top + r.height / 2 };
  }, args: [Number(nth) || 0] });
  return (inj && inj[0] && inj[0].result) || { ok: false };
}

// Texts of the options showing in open lists (at most 20), for a typed option miss.
async function _visibleOptions(tabId) {
  try {
    const inj = await chrome.scripting.executeScript({ target: { tabId }, func: () => {
      const norm = (x) => (x || '').replace(/\s+/g, ' ').trim();
      const vis = (e) => { const r = e.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return false; const cs = getComputedStyle(e); return cs.display !== 'none' && cs.visibility !== 'hidden'; };
      const out = [];
      for (const e of document.querySelectorAll('[role=option],[cmdk-item],[role=menuitemradio],[role=menuitem]')) {
        if (out.length >= 20) break;
        const t = norm(e.textContent).slice(0, 60);
        if (t && vis(e) && !out.includes(t)) out.push(t);
      }
      return out;
    } });
    return (inj && inj[0] && inj[0].result) || [];
  } catch (_) { return []; }
}

// qaMenuSelect — drive a Radix/shadcn DropdownMenu (the "…" kebab): open the trigger, wait for the
// PORTALED [role=menu], move the cursor INTO the menu (so Radix's outside-pointer / blur dismissal
// can't close it), then teleport-click the item — all in ONE round-trip. This is the primitive a
// plain two-step {click} can't do: the menu auto-dismisses in the gap between two separate clicks
// (the item-click then lands on the element BEHIND the menu). Handoff: Upgrade-Plan-Radix-Action-Menu.
// Shape: {menuSelect:{trigger:{selector|xy:[x,y]|text, nth?}, item:{text|nth}, menuRole?, timeoutMs?}}
async function qaMenuSelect(tabId, p) {
  p = p || {};
  await ensureDbg(tabId);
  const trig = p.trigger || { selector: p.triggerSelector, text: p.triggerText, x: (Array.isArray(p.xy) ? p.xy[0] : p.x), y: (Array.isArray(p.xy) ? p.xy[1] : p.y), nth: p.nth };
  if (trig && Array.isArray(trig.xy)) { trig.x = trig.xy[0]; trig.y = trig.xy[1]; }
  const openTrigger = async () => {
    if (trig.selector) return (await trustedClickSelector(tabId, trig.selector, trig.nth, {})).ok;
    if (trig.x != null) { await trustedClickXY(tabId, trig.x, trig.y, {}); return true; }
    if (trig.text) return (await qaClickText(tabId, { text: trig.text })).ok;
    return false;
  };
  if (!(await openTrigger())) return { ok: false, stage: "trigger", hint: "menuSelect needs trigger {selector | xy:[x,y] | text}" };

  const menuSel = p.menuRole ? ('[role=' + p.menuRole + ']') : '[role=menu],[role=listbox]';
  const itemSel = "[role=menuitem],[role=menuitemradio],[role=menuitemcheckbox],[role=option],[cmdk-item]";
  const item = (p.item && typeof p.item === 'object') ? p.item : { text: (typeof p.item === 'string' ? p.item : (p.optionText || p.itemText)), nth: p.itemNth };
  const wantText = item.text != null ? String(item.text) : null;
  const wantNth = item.nth != null ? Number(item.nth) : null;

  const probe = () => chrome.scripting.executeScript({
    target: { tabId },
    func: (mSel, iSel, want, nth) => {
      const norm = (s) => (s || "").replace(/\s+/g, " ").trim();
      const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
      const menus = [...document.querySelectorAll(mSel)].filter(vis);
      const menu = menus[menus.length - 1]; // portals append → last = topmost
      if (!menu) return { menuOpen: false };
      const mb = menu.getBoundingClientRect();
      const items = [...menu.querySelectorAll(iSel)].filter(vis);
      let pick = null;
      if (want) { const w = norm(want).toLowerCase(); pick = items.find((e) => norm(e.textContent).toLowerCase().includes(w)); }
      else if (nth != null) pick = items[nth];
      const res = { menuOpen: true, menu: { x: Math.round(mb.left + mb.width / 2), y: Math.round(mb.top + mb.height / 2) }, items: items.map((e) => norm(e.textContent).slice(0, 30)) };
      if (pick) { const r = pick.getBoundingClientRect(); res.item = { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), text: norm(pick.textContent).slice(0, 30), disabled: pick.getAttribute('aria-disabled') === 'true' || pick.hasAttribute('disabled') }; }
      return res;
    },
    args: [menuSel, itemSel, wantText, wantNth],
  }).then((x) => x && x[0] && x[0].result);

  const deadline = Date.now() + (Number(p.timeoutMs) || 2000);
  let last = null, reopened = false;
  while (Date.now() < deadline) {
    await _nap(110);
    const r = await probe();
    last = r;
    if (r && r.menuOpen) {
      await humanMove(tabId, r.menu.x, r.menu.y, {}); // cursor INTO the menu → block outside-pointer dismiss
      if (r.item) {
        if (r.item.disabled) return { ok: false, stage: "item", disabled: true, item: r.item.text, items: r.items };
        await trustedClickXY(tabId, r.item.x, r.item.y, { fast: true }); // teleport-click INSIDE the menu (no far path that reads as "outside")
        await _nap(240);
        const after = await probe();
        return { ok: true, picked: r.item.text, menuClosed: !(after && after.menuOpen), items: r.items };
      }
    } else if (!reopened) { reopened = true; await openTrigger(); } // first click may have toggled an already-open menu closed
  }
  return { ok: false, stage: (last && last.menuOpen) ? "item" : "menu", items: (last && last.items) || [], hint: (last && last.menuOpen) ? "menu open but item not matched — check item.text/.nth (items listed)" : "menu did not open — check trigger selector/coords" };
}

async function qaReadForm(tabId, p) {
  p = p || {};
  const inj = await chrome.scripting.executeScript({
    target: { tabId },
    func: (scopeSel, sensitiveSource, piiSource, piiTypes) => {
      const sensitive = new RegExp(sensitiveSource, "i"), piiField = new RegExp(piiSource, "i");
      // Mirror of DragonRedaction.privacyControlKind — see installPrivacyMasks.
      const privacyControlKind = (e) => {
        const type = String(e.type || "").toLowerCase();
        const declared = [e.name, e.id, e.autocomplete].filter(Boolean).join(" ");
        if (type === "password" || sensitive.test(declared)) return "secret";
        if (piiTypes.indexOf(type) >= 0 || piiField.test(declared)) return "pii";
        return null;
      };
      const norm = (s) => (s || "").replace(/\s+/g, " ").trim();
      const root = (scopeSel && document.querySelector(scopeSel)) || document.querySelector('[role=dialog]') || document.querySelector('.modal') || document.body;
      const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
      const fields = [...root.querySelectorAll("input,textarea,select")].filter(vis).map((e) => {
        const type = (e.type || e.tagName).toLowerCase();
        const kind = privacyControlKind(e);
        const value = String(e.value || "");
        // C2 — a live control value never leaves the page. What a form read actually
        // needs is the shape: which field, is it filled, how long, is it complaining.
        return { type, placeholder: kind === "secret" ? "[REDACTED]" : (e.placeholder || ""), value: "[REDACTED]",
          required: !!e.required, invalid: e.getAttribute("aria-invalid") === "true",
          redacted: true, valuePresent: value !== "", valueLength: value.length };
      });
      const combos = [...root.querySelectorAll("[role=combobox]")].filter(vis).map((e) => norm(e.textContent).slice(0, 40));
      const buttons = [...root.querySelectorAll("button")].filter(vis).map((e) => ({ txt: norm(e.textContent).slice(0, 30), disabled: !!e.disabled }));
      const errors = [...root.querySelectorAll('[aria-invalid=true],.text-destructive,.text-red-500,[role=alert]')].map((e) => norm(e.textContent).slice(0, 80)).filter(Boolean).slice(0, 6);
      const title = norm((root.querySelector('h1,h2,h3,[role=heading]') || {}).textContent || "");
      return { title, fields, combos, buttons, errors };
    },
    args: [p.scope || null, SECRET_FIELD_SOURCE, PII_FIELD_SOURCE, PII_CONTROL_TYPES],
  });
  return (inj && inj[0] && inj[0].result) || { ok: false };
}

async function qaActAndWait(tabId, p) {
  const before = (_net[tabId] || []).length;
  if (p.selector) { const r = await trustedClickSelector(tabId, p.selector, p.nth, {}); if (!r.ok) return { ok: false, stage: "click", matched: r.matched }; }
  else if (p.text) { const r = await qaClickText(tabId, { text: p.text }); if (!r.ok) return { ok: false, stage: "click" }; }
  const pat = p.urlPattern ? new RegExp(p.urlPattern, "i") : null;
  const timeoutMs = Math.min(Number(p.timeoutMs) || 8000, 20000);
  const deadline = Date.now() + timeoutMs;
  let match = null;
  while (Date.now() < deadline) {
    await _nap(200);
    const arr = _net[tabId] || [];
    for (let i = before; i < arr.length; i++) {
      const e = arr[i];
      if ((!pat || pat.test(e.url || "")) && (e.status || e.failed)) { match = e; break; }
    }
    if (match) break;
  }
  return { ok: true, result: match, sawRequests: (_net[tabId] || []).length - before };
}

// _exists / _waitFor — presence checks for conditional + typed wait RPCs
const _activeWaits = new Set();
function _beginWait(tabId, opts) {
  opts = opts || {};
  const supplied = bindingParams(opts);
  const control = { tabId, sessionId: supplied.sessionId || sessionOfTab[tabId] || DEFAULT_SESSION,
    token: opts.cancelToken == null ? null : String(opts.cancelToken), cancelled: false, signal: opts.cancelToken };
  if (opts.cancel === true && control.token != null) { for (const active of _activeWaits) if (active.token === control.token) active.cancelled = true; control.cancelled = true; }
  _activeWaits.add(control);
  return control;
}
function _waitCancelled(control) {
  const signal = control && control.signal;
  return !!(control && (control.cancelled || (signal && typeof signal === "object" && (signal.cancelled === true || signal.aborted === true))));
}
function _cancelSessionWaits(sessionId) {
  for (const control of _activeWaits) if (control.sessionId === sessionId) control.cancelled = true;
  for (const tabId in _downloadWaiters) {
    if (sessionOfTab[tabId] !== sessionId) continue;
    const waiter = _downloadWaiters[tabId];
    if (waiter && typeof waiter.cancel === "function") waiter.cancel("download canceled because the session closed");
  }
}
async function _runTypedWait(tabId, opts, predicate) {
  opts = opts || {}; const startedAt = Date.now();
  const timeoutMs = Math.max(1, Math.min(Number(opts.timeoutMs) || 8000, 8000));
  const control = _beginWait(tabId, opts);
  try {
    while (true) {
      if (_waitCancelled(control)) return { ok: false, cancelled: true, waitedMs: Date.now() - startedAt };
      if (await predicate()) return { ok: true, waitedMs: Date.now() - startedAt };
      if (Date.now() - startedAt >= timeoutMs) return { ok: false, timedOut: true, retryable: true, safeToRetry: true, waitedMs: Date.now() - startedAt };
      await _nap(Math.min(100, Math.max(1, timeoutMs - (Date.now() - startedAt))));
    }
  } finally { _activeWaits.delete(control); }
}
async function _exists(tabId, q) {
  if (!q) return false;
  if (q.selector) {
    const inj = await chrome.scripting.executeScript({ target: { tabId },
      func: (s) => { let e = null; try { e = document.querySelector(s); } catch (_) { return false; } if (!e) return false;
        const r = e.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return false;
        const cs = getComputedStyle(e); return cs.display !== 'none' && cs.visibility !== 'hidden'; }, args: [String(q.selector)] });
    return !!(inj && inj[0] && inj[0].result);
  }
  if (q.text) { const f = await _findByText(tabId, q.text, { presence: true }); return !!f.ok; }
  return false;
}
async function _waitFor(tabId, q, timeoutMs) {
  q = q || {};
  return _runTypedWait(tabId, { ...q, timeoutMs: timeoutMs == null ? q.timeoutMs : timeoutMs }, () => _exists(tabId, q));
}
// A string in {waitFor} / {assert} / {if} is tried as a CSS selector, then as visible text, as a person
// reading the step would take it. Returns how it matched ("selector" | "text") or null. Before, a
// string matched nothing: every {waitFor:"…"} waited the full 8 s and failed as INTERNAL (QA
// executors wrote it four times in the 2026-10-27/28 canary, "#login-email" and a store name).
async function _existsString(tabId, s) {
  const inj = await chrome.scripting.executeScript({ target: { tabId }, func: (q) => {
    let e = null; try { e = document.querySelector(q); } catch (_) { return null; }
    if (!e) return null;
    const r = e.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return null;
    const cs = getComputedStyle(e); return cs.display !== 'none' && cs.visibility !== 'hidden' ? 'selector' : null;
  }, args: [String(s)] });
  if (inj && inj[0] && inj[0].result === 'selector') return 'selector';
  const f = await _findByText(tabId, String(s), { presence: true });
  return f && f.ok ? 'text' : null;
}
async function _present(tabId, q) {
  return typeof q === 'string' ? (await _existsString(tabId, q)) != null : _exists(tabId, q);
}
// One {waitFor} step: {text|selector,timeoutMs} or a string; a timeout is WAIT_TIMEOUT naming what was awaited.
async function _waitForStep(tabId, s) {
  const q = s.waitFor;
  const timedOut = (what, kind, r) => r.timedOut ? { code: 'WAIT_TIMEOUT', hint: 'waited ' + r.waitedMs + ' ms for ' + kind + ' ' + JSON.stringify(String(what == null ? '' : what).slice(0, 80)) +
    ' and it did not appear: perceive the page for the exact text or a CSS selector, or wait longer (timeoutMs, 8000 max)' } : {};
  if (typeof q === 'string') {
    let as = null;
    const r = await _runTypedWait(tabId, { timeoutMs: s.timeoutMs }, async () => (as = await _existsString(tabId, q)) != null);
    return { step: 'waitFor', q, as, ...r, ...timedOut(q, 'text or selector', r) };
  }
  if (!q || typeof q !== 'object' || (q.text == null && q.selector == null)) {
    return { step: 'waitFor', ok: false, code: 'WAIT_INVALID', retryable: false, safeToRetry: false,
      hint: 'use {waitFor:"text or CSS selector"} or {waitFor:{text|selector, timeoutMs?}}' };
  }
  const r = await _waitFor(tabId, q, q.timeoutMs == null ? s.timeoutMs : q.timeoutMs);
  return { step: 'waitFor', q: q.text || q.selector, ...r, ...timedOut(q.text != null ? q.text : q.selector, q.text != null ? 'text' : 'selector', r) };
}
async function _waitForSelector(tabId, opts) {
  opts = opts || {}; const state = String(opts.state || "visible").toLowerCase();
  if (!["present", "visible", "hidden"].includes(state)) return { ok: false, code: "BAD_REQUEST", retryable: false, safeToRetry: false, waitedMs: 0 };
  return _runTypedWait(tabId, opts, async () => {
    const injected = await chrome.scripting.executeScript({ target: { tabId }, func: (selector, wanted) => {
      let el = null; try { el = document.querySelector(selector); } catch (_) { return false; }
      const visible = !!(el && el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0 && getComputedStyle(el).display !== "none" && getComputedStyle(el).visibility !== "hidden");
      return wanted === "present" ? !!el : (wanted === "hidden" ? !visible : visible);
    }, args: [String(opts.selector || ""), state] });
    return !!(injected && injected[0] && injected[0].result);
  });
}
async function _waitForText(tabId, opts) {
  opts = opts || {};
  return _runTypedWait(tabId, opts, async () => {
    const injected = await chrome.scripting.executeScript({ target: { tabId }, func: (text) => String(document.body && document.body.innerText || "").includes(text), args: [String(opts.text || "")] });
    return !!(injected && injected[0] && injected[0].result);
  });
}
async function _waitForState(tabId, opts) {
  opts = opts || {}; const state = String(opts.state || "complete").toLowerCase();
  if (state !== "complete" && state !== "interactive") return { ok: false, code: "BAD_REQUEST", retryable: false, safeToRetry: false, waitedMs: 0 };
  return _runTypedWait(tabId, opts, async () => {
    const injected = await chrome.scripting.executeScript({ target: { tabId }, func: () => document.readyState });
    const current = injected && injected[0] && injected[0].result;
    return state === "complete" ? current === "complete" : current === "interactive" || current === "complete";
  });
}
async function _sleepBounded(tabId, opts) {
  opts = opts || {}; const startedAt = Date.now(), ms = Math.max(0, Math.min(Number(opts.ms) || 0, 8000));
  const control = _beginWait(tabId, opts);
  try {
    while (Date.now() - startedAt < ms) {
      if (_waitCancelled(control)) return { ok: false, cancelled: true, waitedMs: Date.now() - startedAt };
      await _nap(Math.min(50, ms - (Date.now() - startedAt)));
    }
    return { ok: true, waitedMs: Math.min(ms, Date.now() - startedAt) };
  } finally { _activeWaits.delete(control); }
}
// _evalViaDebugger — CDP Runtime.evaluate fallback for pages whose strict CSP blocks `new Function` in MAIN world.
// Debugger-initiated Runtime.evaluate is exempt from page CSP in Chromium while preserving exact auto-return semantics.
async function _evalViaDebugger(tabId, src, errKey) {
  try {
    await ensureDbg(tabId);
    const runExpr = (expression) => _cmd(tabId, "Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    let r = await runExpr("(() => { return (\n" + src + "\n); })()");
    const ex1 = r && r.exceptionDetails;
    if (ex1) {
      const msg1 = String((ex1.exception && (ex1.exception.className || ex1.exception.description)) || ex1.text || "");
      if (/SyntaxError/i.test(msg1)) {
        r = await runExpr("(() => {\n" + src + "\n})()");
      }
    }
    if (r && r.exceptionDetails) {
      const ex = r.exceptionDetails;
      return { [errKey]: String((ex.exception && ex.exception.description) || ex.text || "evaluation failed").slice(0, 240) };
    }
    return r && r.result ? (r.result.value ?? null) : null;
  } catch (e) {
    return { [errKey]: String((e && e.message) || e).slice(0, 240) };
  }
}

// _evalRead — run arbitrary JS in the page and return its value (for `read` steps).
// Falls back to CDP Runtime.evaluate when page CSP blocks `new Function` (`unsafe-eval`).
async function _evalRead(tabId, code) {
  const src = String(code);
  const inj = await chrome.scripting.executeScript({
    target: { tabId }, world: "MAIN",
    func: (s) => { const run = (b) => (new Function(b))(); // P1 (2026-06-27 CASE): auto-return — try expression first (see executeJs)
      try { return run("return (" + s + ")"); } catch (e1) { try { return run(s); } catch (e2) { return { __read_error: String((e2 && e2.message) || e2) }; } } },
    args: [src],
  });
  const res = (inj && inj[0] && inj[0].result) ?? null;
  if (res && typeof res === "object" && typeof res.__read_error === "string" && /unsafe-eval|Content Security Policy/i.test(res.__read_error)) {
    return await _evalViaDebugger(tabId, src, "__read_error");
  }
  return res;
}

// _focusCycle — simulate a browser tab losing then regaining focus IN-PAGE (no other tab
// needed): fires blur + visibilitychange(hidden), dwells `ms`, then visibilitychange(visible)
// + focus. This is the exact trigger React Query's refetchOnWindowFocus / focusManager listen
// for, so it reproduces "switch away and come back" bugs. Uses func-injection (NOT eval) so it
// also works on CSP-locked pages like lovable.dev.
async function _focusCycle(tabId, ms) {
  const dwell = Math.min(Number(ms) || 600, 10000);
  const blur = () => {
    window.dispatchEvent(new Event("blur"));
    try { Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true }); } catch (e) {}
    try { Object.defineProperty(document, "hidden", { value: true, configurable: true }); } catch (e) {}
    document.dispatchEvent(new Event("visibilitychange"));
  };
  const focus = () => {
    try { Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true }); } catch (e) {}
    try { Object.defineProperty(document, "hidden", { value: false, configurable: true }); } catch (e) {}
    document.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  };
  await chrome.scripting.executeScript({ target: { tabId }, world: "MAIN", func: blur });
  await _nap(dwell);
  await chrome.scripting.executeScript({ target: { tabId }, world: "MAIN", func: focus });
  return { ok: true, dwell, mode: "in-page" };
}

// _switchTab — REAL browser-level focus cycle: activate another tab in the same window, dwell,
// then re-activate the target tab. Genuine OS/Chrome focus change (gold-standard for refocus
// bugs). Falls back to _focusCycle if the window has no other tab.
async function _switchTab(tabId, ms) {
  const dwell = Math.min(Number(ms) || 1200, 12000);
  try {
    const t = await chrome.tabs.get(tabId);
    const tabs = await chrome.tabs.query({ windowId: t.windowId });
    const other = (tabs.find((x) => x.id !== tabId) || {}).id;
    if (other == null) { const f = await _focusCycle(tabId, dwell); return { ...f, mode: "in-page-fallback" }; }
    await chrome.tabs.update(other, { active: true });
    await _nap(dwell);
    await chrome.tabs.update(tabId, { active: true });
    await _nap(400);
    return { ok: true, dwell, other, mode: "real-tab" };
  } catch (e) { return { ok: false, error: String((e && e.message) || e) }; }
}

// qaDo — ONE round trip = perceive→act→perceive, now a mini automation language.
// Steps: {click}/{clickXY}/{clickSelector}/{contextClick|rightClick}/{contextSelect}/{hover}/{chord}/{scroll}/{drag}/{clear}/{fill}/{select}/{type}/{key}/{wait}
//   + {goto:"<url>", timeoutMs?}  — navigate THIS tab + wait for load (merges navigate+act
//       into one call; `select` now polls + handles cmdk/portal + auto-finds the combobox)
//   + {waitFor:{text|selector,timeoutMs},required?}  — wait for dynamic UI
//   + {assert:{text|selector,absent?,label?,required?}} — checkpoints, self-reported
//   + {if:{text|selector}, then:[...], else:[...]}      — branch (obstacles/optional)
//   + {repeat:N, steps:[...]}                            — loop a sub-sequence
//   + {dismiss:true}                                     — smart-dismiss obstacle
//   + {read:"<js; use return>", as:"key"}                — run custom JS, value → out.reads[key]
//   + {focusCycle: ms | true | {ms}}                     — simulate tab blur→dwell→focus IN-PAGE
//       (fires visibilitychange/focus = refetchOnWindowFocus trigger; works under CSP, no 2nd tab)
//   + {switchTab: ms | true | {ms}}                      — REAL focus cycle: activate another tab,
//       dwell, return (gold-standard; falls back to focusCycle if window has no other tab)
//   + {expectNet:"pattern" | {pattern,status?,method?,timeoutMs?,required?}} — assert an API call
// → out = { completed, results, reads?, asserts?, snapshot?, form?, net? }. ONE call does
//   navigate→act→waitFor→READ custom data→assert network — high-speed multistep, single round trip.
// Long chains: pass envelope {timeout: <ms>} to POST /rpc (default 40s).
async function detectChallenge(tabId) {
  let observed;
  try {
    observed = await chrome.scripting.executeScript({ target: { tabId }, func: () => {
    // 1.8 A1: also how each marker looks (size, shown or not), so an invisible reCAPTCHA in an ad does not stop the agent.
    const geo = (el) => {
      const r = el.getBoundingClientRect();
      let visible = r.width > 0 && r.height > 0;
      try { if (visible && typeof el.checkVisibility === "function") visible = el.checkVisibility({ opacityProperty: true, visibilityProperty: true }); } catch (_) {}
      if (visible) { const cs = getComputedStyle(el); if (cs.display === "none" || cs.visibility === "hidden" || Number(cs.opacity) < 0.1) visible = false; }
      // far outside the page (badge parked at -10000px) is not shown either
      if (visible && (r.bottom < -200 || r.right < -200 || r.top > (document.documentElement.scrollHeight || 1e6) + 200)) visible = false;
      return { w: Math.round(r.width), h: Math.round(r.height), visible };
    };
    const iframes = [...document.querySelectorAll("iframe")];
    const iframeUrls = iframes.map((frame) => frame.src || "");
    const frames = iframes.filter((f) => /recaptcha|hcaptcha|turnstile/i.test(f.src || "")).slice(0, 20).map((f) => ({ url: (f.src || "").slice(0, 300), ...geo(f) }));
    const markers = [
      'div.g-recaptcha', '[data-sitekey][data-callback]', '[data-hcaptcha-widget-id]',
      '.h-captcha', '.cf-turnstile', '#challenge-form', '.cf-challenge',
      'input[autocomplete="one-time-code"]', 'input[name*="otp" i]',
      'input[id*="otp" i]', 'input[name*="verification-code" i]',
      'input[id*="verification-code" i]', 'input[name*="mfa" i]',
    ];
    const selectors = [], marks = [];
    for (const selector of markers) { try { const el = document.querySelector(selector); if (el) { selectors.push(selector); marks.push({ selector, ...geo(el) }); } } catch (_) {} }
    return { iframeUrls, selectors, frames, marks, text: String(document.body && document.body.innerText || "").slice(0, 4000) };
    } });
  } catch (error) {
    if (/Cannot access contents of url/i.test(String((error && error.message) || error))) {
      const blank = await _verifyBlankTabViaCdp(tabId);
      if (blank) return { detected: false, type: null, blocking: false, blockers: [], passive: [], ref: null };
    }
    throw error;
  }
  const markers = observed && observed[0] && observed[0].result || { iframeUrls: [], selectors: [], frames: [], marks: [], text: "" };
  const assessed = DragonChallengeVisibility.assessChallenge(markers);
  return { ...DragonChallenge.classifyChallenge(markers), blocking: assessed.blocking, blockers: assessed.blockers, passive: assessed.passive, ref: null };
}
// 1.8 A1: strict (QA) sessions keep B3 behaviour: any detected marker hands off. Unknown policy fails closed (strict).
function challengeGate(tabId, p, steps) {
  let strict = true;
  try { const { binding } = policyBinding({ ...(p || {}), tabId }); strict = strictPolicy(resolvePolicy(binding, Date.now()).policy); } catch (_) {}
  if (p && p.challengeGate === "any") strict = true;
  return { strict, typing: DragonChallengeVisibility.stepsType(steps) };
}
const challengeStops = (ch, gate) => DragonChallengeVisibility.mustHandOff(ch, ch, gate);
// Shown with the result when a marker is present but did not stop the run (agent and QA still see it).
const challengeNote = (ch) => ch && ch.detected ? { type: ch.type, blocking: !!ch.blocking, passive: (ch.passive || []).slice(0, 6) } : null;
function _handoffEvidenceEnvelope(kind, payload, ref) {
  const contentHashValue = contentHash(payload);
  return { v: 1, kind, ts: Date.now(), correlationId: null, contentHash: contentHashValue,
    ref: ref || "observation:" + contentHashValue.slice("sha256:".length) };
}
async function _makeChallengeHandoff(tabId, steps, nextStep, completed, challenge) {
  // Fresh current-tab observations are intentional: never reuse B2 stableCapture
  // or a prior screenshot-cache ref for handoff evidence.
  const screenshotDataUrl = await captureScreenshotDataUrl(tabId);
  const screenshotRef = cacheScreenshot(screenshotDataUrl);
  const treePayload = await elementTree(tabId, { max: 200, viewport: "visible", frames: "all", shadow: true });
  const evidence = {
    screenshot: _handoffEvidenceEnvelope("screenshot", screenshotDataUrl, screenshotRef),
    elementTree: _handoffEvidenceEnvelope("dom", treePayload),
  };
  return {
    ok: false,
    code: "HANDOFF_REQUIRED",
    challenge: { type: challenge.type, ref: challenge.ref || null },
    evidence,
    checkpoint: DragonChallenge.makeHandoffCheckpoint({ tabId, steps, nextStep, completed }),
    completed: false,
  };
}
async function _makeNestedChallengeHandoff(tabId, challenge) {
  const screenshotDataUrl = await captureScreenshotDataUrl(tabId);
  const screenshotRef = cacheScreenshot(screenshotDataUrl);
  const treePayload = await elementTree(tabId, { max: 200, viewport: "visible", frames: "all", shadow: true });
  return {
    ok: false,
    code: "HANDOFF_NESTED_RESUME_UNSUPPORTED",
    challenge: { type: challenge.type, ref: challenge.ref || null },
    evidence: {
      screenshot: _handoffEvidenceEnvelope("screenshot", screenshotDataUrl, screenshotRef),
      elementTree: _handoffEvidenceEnvelope("dom", treePayload),
    },
    completed: false,
  };
}
function _handoffEvidenceFailure(error) {
  return { ok: false, code: "HANDOFF_EVIDENCE_FAILED", completed: false,
    error: String((error && error.message) || error) };
}
// ── raw trusted input (1.6.11) ───────────────────────────────────────────────
// The agent's own way around a verb that is missing or fails: before 1.6.11 a QA run that needed
// a double-click had no path but BLOCKED until a release. {raw:[...]} sends a bounded list of
// trusted CDP input events exactly as given. Anything still pressed, held or touching when the
// list ends (or fails) is released, so the page is never left mid-gesture.
const RAW_MAX_EVENTS = 200, RAW_MAX_WAIT_MS = 2000, RAW_MAX_TOTAL_WAIT_MS = 10000, RAW_MAX_TEXT = 2000;
const _RAW_BUTTON_BITS = Object.freeze({ left: 1, right: 2, middle: 4, back: 8, forward: 16 });
const _RAW_KINDS = Object.freeze(["mouse", "wheel", "keyDown", "keyUp", "touch", "text", "wait"]);

function _rawEventKind(ev) {
  if (!ev || typeof ev !== "object" || Array.isArray(ev)) return null;
  // 1.8.1: text beside keyDown/keyUp is that key's character, as help documents ({keyDown:"Enter",text:"\r"});
  // only on its own is it a text event. Before, {keyDown,text} was RAW_INVALID ("exactly one of …").
  const keyed = Object.prototype.hasOwnProperty.call(ev, "keyDown") || Object.prototype.hasOwnProperty.call(ev, "keyUp");
  const kinds = _RAW_KINDS.filter((k) => Object.prototype.hasOwnProperty.call(ev, k) && !(keyed && k === "text"));
  return kinds.length === 1 ? kinds[0] : null;
}

function _rawPoint(ev, required) {
  if (ev && typeof ev.selector === "string" && ev.selector) return { ok: true, selector: ev.selector, nth: Number(ev.nth) || 0 };
  const x = Number(ev && ev.x), y = Number(ev && ev.y);
  const given = ev && (ev.x != null || ev.y != null);
  if (!given) return required ? { ok: false, hint: "needs x,y (CSS px) or a selector" } : { ok: true, none: true };
  if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || x > 100000 || y > 100000) return { ok: false, hint: "x,y are CSS pixels from 0 to 100000" };
  return { ok: true, x, y };
}

// Validate the whole list before any input is sent: a bad event 5 never leaves events 0-4 half done.
function _rawPlan(events) {
  if (!Array.isArray(events) || !events.length) return { ok: false, code: "RAW_INVALID", hint: "raw takes a non-empty list of events" };
  if (events.length > RAW_MAX_EVENTS) return { ok: false, code: "RAW_TOO_LONG", hint: "at most " + RAW_MAX_EVENTS + " events per raw step; split it into several steps" };
  const plan = [];
  let totalWait = 0;
  for (let index = 0; index < events.length; index++) {
    const ev = events[index];
    const kind = _rawEventKind(ev);
    const bad = (hint) => ({ ok: false, code: "RAW_INVALID", index, hint: "raw event " + index + ": " + hint });
    if (!kind) return bad("each event has exactly one of " + _RAW_KINDS.join(", "));
    if (kind === "wait") {
      const ms = Number(ev.wait);
      if (!Number.isFinite(ms) || ms < 0 || ms > RAW_MAX_WAIT_MS) return bad("wait is 0-" + RAW_MAX_WAIT_MS + " ms");
      totalWait += ms;
      if (totalWait > RAW_MAX_TOTAL_WAIT_MS) return { ok: false, code: "RAW_TOO_LONG", index, hint: "raw waits add up to at most " + RAW_MAX_TOTAL_WAIT_MS + " ms" };
      plan.push({ index, kind, ms });
    } else if (kind === "mouse") {
      const type = ({ down: "mousePressed", up: "mouseReleased", move: "mouseMoved" })[ev.mouse];
      if (!type) return bad("mouse is down, up or move");
      const button = ev.button == null || ev.button === "" ? (type === "mouseMoved" ? "none" : "left") : String(ev.button);
      if (button !== "none" && !_RAW_BUTTON_BITS[button]) return bad("button is left, right, middle, back or forward");
      if (type !== "mouseMoved" && button === "none") return bad("a press or release needs a button");
      const clickCount = ev.clickCount == null ? (type === "mouseMoved" ? 0 : 1) : Number(ev.clickCount);
      if (!Number.isInteger(clickCount) || clickCount < 0 || clickCount > 3) return bad("clickCount is 0-3");
      const buttons = ev.buttons == null ? null : Number(ev.buttons);
      if (buttons != null && !(Number.isInteger(buttons) && buttons >= 0 && buttons <= 31)) return bad("buttons is a 0-31 bit mask");
      const at = _rawPoint(ev, true);
      if (!at.ok) return bad(at.hint);
      plan.push({ index, kind, type, button, clickCount, buttons, modifiers: _modifierMask(ev.modifiers), ...at });
    } else if (kind === "wheel") {
      const w = ev.wheel && typeof ev.wheel === "object" ? ev.wheel : null;
      if (!w) return bad("wheel is {x,y|selector,dx?,dy?}");
      const dx = Number(w.dx || 0), dy = Number(w.dy || 0);
      if (!Number.isFinite(dx) || !Number.isFinite(dy) || Math.abs(dx) > 10000 || Math.abs(dy) > 10000) return bad("wheel dx/dy are numbers up to 10000");
      const at = _rawPoint(w, true);
      if (!at.ok) return bad(at.hint);
      plan.push({ index, kind, dx, dy, modifiers: _modifierMask(w.modifiers), ...at });
    } else if (kind === "keyDown" || kind === "keyUp") {
      const key = _canonicalKey(ev[kind]);
      if (!key) return bad(kind + " names a key (Enter, F2, a, …)");
      if (ev.code != null && !(typeof ev.code === "string" && ev.code.length <= 40)) return bad("code is a DOM code string (KeyA, F13, MediaPlayPause, …)");
      const keyCode = ev.keyCode == null ? null : Number(ev.keyCode);
      if (keyCode != null && !(Number.isInteger(keyCode) && keyCode >= 0 && keyCode <= 255)) return bad("keyCode is 0-255");
      if (ev.text != null && !(typeof ev.text === "string" && Array.from(ev.text).length <= 20)) return bad("text is up to 20 characters");
      const modifiers = _modifierMask(ev.modifiers);
      const base = _keyDescriptor(key, modifiers);
      if (ev.code != null) base.code = ev.code;
      if (keyCode != null) { base.windowsVirtualKeyCode = keyCode; base.nativeVirtualKeyCode = keyCode; }
      if (kind === "keyDown") {
        if (ev.text != null) { if (ev.text) base.text = ev.text; }
        else if (!modifiers && Array.from(key).length === 1) base.text = key;
      }
      plan.push({ index, kind, key, base });
    } else if (kind === "touch") {
      const type = ({ start: "touchStart", move: "touchMove", end: "touchEnd", cancel: "touchCancel" })[ev.touch];
      if (!type) return bad("touch is start, move, end or cancel");
      let points = [];
      if (Array.isArray(ev.points)) {
        if (ev.points.length > 5) return bad("at most 5 touch points");
        for (const pt of ev.points) { const at = _rawPoint(pt, true); if (!at.ok) return bad("touch point: " + at.hint); points.push(at); }
      } else {
        const at = _rawPoint(ev, type === "touchStart" || type === "touchMove");
        if (!at.ok) return bad(at.hint);
        if (!at.none) points = [at];
      }
      if ((type === "touchStart" || type === "touchMove") && !points.length) return bad("touch " + ev.touch + " needs a point");
      plan.push({ index, kind, type, points, modifiers: _modifierMask(ev.modifiers) });
    } else if (kind === "text") {
      if (typeof ev.text !== "string" || !ev.text || ev.text.length > RAW_MAX_TEXT) return bad("text is a non-empty string up to " + RAW_MAX_TEXT + " characters");
      plan.push({ index, kind, text: ev.text });
    }
  }
  return { ok: true, events: plan };
}

function _rawRec(tabId, ev) {
  const r = _rec[tabId];
  if (!r) return;
  const t = Date.now() - r.startedAt;
  // C2 — positions keep the cursor track; key names and typed text never leave the page as text.
  if (ev.kind === "mouse") _wsPush({ type: "recEvent", recId: r.recId, ev: { t, kind: ev.type === "mousePressed" ? "down" : ev.type === "mouseReleased" ? "up" : "move", x: Math.round(ev.x), y: Math.round(ev.y) } });
  else if (ev.kind === "keyDown") { const k = DragonRedaction.redactRecordingKey(ev.key); _wsPush({ type: "recEvent", recId: r.recId, ev: { t, kind: "key", key: k, ...(k === ev.key ? {} : { redacted: true }) } }); }
  else if (ev.kind === "text") _wsPush({ type: "recEvent", recId: r.recId, ev: { t, kind: "key", key: "", redacted: true } });
}

// 1.9 M1 (FR-M1.6): touch gestures as verbs. Each one is planned into a raw touch list and sent
// through trustedRaw, so it shares raw's validation, limits and release-everything-on-failure.
const _clampTo = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
async function _gestureFrame(tabId) {
  const prof = _mobileProfile[tabId];
  if (prof) return { w: prof.w, h: prof.h };
  const r = await chrome.scripting.executeScript({ target: { tabId }, func: () => ({ w: innerWidth, h: innerHeight }) });
  return (r && r[0] && r[0].result) || { w: 390, h: 844 };
}
const _GESTURE_OPTS = ["at", "selector", "nth", "from", "to", "distance", "durationMs", "scale"];
function _gestureSpec(value, step) {
  const spec = value && typeof value === "object" && !Array.isArray(value) ? { ...value } : { direction: value };
  for (const k of _GESTURE_OPTS) if (spec[k] == null && step && step[k] != null) spec[k] = step[k];
  return spec;
}
async function trustedGesture(tabId, kind, spec) {
  if (!(_mobileTouch[tabId] && _mobileTouch[tabId] === _dbg[tabId])) return { ok: false, code: "TOUCH_NEEDS_MOBILE_VIEWPORT",
    hint: 'gestures need a phone: set {device:"iphone-16"} or {viewport:{w,h,mobile:true}} first' };
  const o = typeof spec === "string" ? { direction: spec } : spec && typeof spec === "object" && !Array.isArray(spec) ? spec : {};
  const bad = (hint) => ({ ok: false, code: "GESTURE_INVALID", gesture: kind, hint });
  const frame = await _gestureFrame(tabId);
  const W = frame.w, H = frame.h, M = 8;
  let center = { x: W / 2, y: H / 2 };
  const at = o.at != null ? o.at : o.selector != null ? o.selector : null;
  if (typeof at === "string") {
    const pt = await _pointOf(tabId, at, Number(o.nth) || 0);
    if (!pt.ok) return { ok: false, code: (pt.matched || 0) > 0 ? "CLICK_TARGET_NOT_VISIBLE" : "CLICK_TARGET_NOT_FOUND", gesture: kind, target: at };
    center = { x: pt.x, y: pt.y };
  } else if (Array.isArray(at) && at.length === 2) center = { x: Number(at[0]), y: Number(at[1]) };
  else if (at != null) return bad("at is a selector or [x,y]");
  const durationMs = _clampTo(Math.round(Number(o.durationMs) || (kind === "pullToRefresh" ? 600 : kind === "pinch" ? 400 : 250)), 50, 3000);
  const moves = 10, dt = Math.max(1, Math.round(durationMs / moves));
  let fingers; // [[from,to], ...]
  if (kind === "swipe") {
    const pt = (v) => Array.isArray(v) && v.length === 2 && v.every((n) => Number.isFinite(Number(n))) ? { x: Number(v[0]), y: Number(v[1]) } : null;
    let from = pt(o.from), to = pt(o.to);
    if (!(from && to)) {
      const dir = String(o.direction || "").toLowerCase();
      if (!["left", "right", "up", "down"].includes(dir)) return bad('swipe is "left"|"right"|"up"|"down", or {from:[x,y], to:[x,y]}');
      const horiz = dir === "left" || dir === "right";
      const d = Number(o.distance) > 0 ? Number(o.distance) : (horiz ? W * 0.6 : H * 0.5);
      const s = dir === "left" || dir === "up" ? -1 : 1; // the finger moves the way the swipe is named
      from = horiz ? { x: center.x - s * d / 2, y: center.y } : { x: center.x, y: center.y - s * d / 2 };
      to = horiz ? { x: center.x + s * d / 2, y: center.y } : { x: center.x, y: center.y + s * d / 2 };
    }
    fingers = [[from, to]];
  } else if (kind === "pullToRefresh") {
    const x = center.x, y0 = Math.round(H * 0.15);
    fingers = [[{ x, y: y0 }, { x, y: y0 + Math.round(H * 0.5) }]];
  } else if (kind === "pinch") {
    const dir = String(o.direction || o.pinch || "").toLowerCase();
    if (dir !== "in" && dir !== "out") return bad('pinch is "in" (zoom out) or "out" (zoom in), or {direction, scale?, at?}');
    const scale = Number(o.scale) > 0 ? Number(o.scale) : (dir === "out" ? 2 : 0.5);
    const r0 = dir === "out" ? 40 : 120, r1 = r0 * scale;
    fingers = [[{ x: center.x - r0, y: center.y }, { x: center.x - r1, y: center.y }], [{ x: center.x + r0, y: center.y }, { x: center.x + r1, y: center.y }]];
  } else return bad("unknown gesture");
  const clampPt = (p) => ({ x: Math.round(_clampTo(p.x, M, W - M)), y: Math.round(_clampTo(p.y, M, H - M)) });
  fingers = fingers.map(([a, b]) => [clampPt(a), clampPt(b)]);
  const at_ = (i) => fingers.map(([a, b]) => ({ x: Math.round(a.x + (b.x - a.x) * i / moves), y: Math.round(a.y + (b.y - a.y) * i / moves) }));
  const events = [{ touch: "start", points: at_(0) }];
  for (let i = 1; i <= moves; i++) events.push({ wait: dt }, { touch: "move", points: at_(i) });
  if (kind === "pullToRefresh") events.push({ wait: 150 });
  events.push({ touch: "end" });
  const r = await trustedRaw(tabId, events);
  const path = fingers.map(([a, b]) => ({ from: a, to: b }));
  return r && r.ok === false ? { ...r, gesture: kind, path } : { ok: true, gesture: kind, path, durationMs };
}

async function trustedRaw(tabId, events) {
  const plan = _rawPlan(events);
  if (!plan.ok) return plan;
  await ensureDbg(tabId); await _foreground(tabId);
  const heldButtons = new Map(); // button -> {x,y}
  const heldKeys = new Map();    // key -> descriptor
  let touching = null;           // last touch points
  let last = { x: 0, y: 0 };
  let sent = 0, failure = null;
  const bitsHeld = () => { let b = 0; for (const name of heldButtons.keys()) b |= _RAW_BUTTON_BITS[name] || 0; return b; };
  for (const ev of plan.events) {
    try {
      if (ev.kind === "wait") { await _nap(ev.ms); continue; }
      let x = ev.x, y = ev.y;
      const resolve = async (pt) => {
        if (pt.selector == null) return { x: pt.x, y: pt.y };
        const at = await _pointOf(tabId, pt.selector, pt.nth);
        if (!at.ok) throw Object.assign(new Error("selector " + pt.selector), { rawCode: (at.matched || 0) > 0 ? "CLICK_TARGET_NOT_VISIBLE" : "CLICK_TARGET_NOT_FOUND" });
        return { x: at.x, y: at.y };
      };
      if (ev.kind === "mouse" || ev.kind === "wheel") ({ x, y } = await resolve(ev));
      if (ev.kind === "mouse") {
        let buttons = ev.buttons;
        if (buttons == null) {
          const bit = _RAW_BUTTON_BITS[ev.button] || 0;
          buttons = ev.type === "mousePressed" ? (bitsHeld() | bit) : ev.type === "mouseReleased" ? (bitsHeld() & ~bit) : bitsHeld();
        }
        await _cmdRetry(tabId, "Input.dispatchMouseEvent", { type: ev.type, x: Math.round(x), y: Math.round(y), button: ev.button, buttons, clickCount: ev.clickCount, modifiers: ev.modifiers });
        if (ev.type === "mousePressed") heldButtons.set(ev.button, { x, y });
        if (ev.type === "mouseReleased") heldButtons.delete(ev.button);
        last = { x, y };
        const dbg = _dbg[tabId]; if (dbg) dbg.cursor = { x, y };
        _rawRec(tabId, { ...ev, x, y });
      } else if (ev.kind === "wheel") {
        await _cmdRetry(tabId, "Input.dispatchMouseEvent", { type: "mouseWheel", x: Math.round(x), y: Math.round(y), deltaX: ev.dx, deltaY: ev.dy, modifiers: ev.modifiers });
        last = { x, y };
      } else if (ev.kind === "keyDown") {
        await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyDown", ...ev.base });
        heldKeys.set(ev.key, ev.base);
        _rawRec(tabId, ev);
      } else if (ev.kind === "keyUp") {
        await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...ev.base });
        heldKeys.delete(ev.key);
      } else if (ev.kind === "touch") {
        const touchPoints = [];
        for (let i = 0; i < ev.points.length; i++) { const at = await resolve(ev.points[i]); touchPoints.push({ x: Math.round(at.x), y: Math.round(at.y), id: i, radiusX: 1, radiusY: 1, force: 1 }); }
        await _cmdRetry(tabId, "Input.dispatchTouchEvent", { type: ev.type, touchPoints, modifiers: ev.modifiers });
        touching = ev.type === "touchStart" || ev.type === "touchMove" ? touchPoints : null;
        if (touchPoints.length) last = { x: touchPoints[0].x, y: touchPoints[0].y };
      } else if (ev.kind === "text") {
        await _cmdRetry(tabId, "Input.insertText", { text: ev.text });
        _rawRec(tabId, ev);
      }
      sent++;
    } catch (e) {
      failure = { index: ev.index, code: e && e.rawCode ? e.rawCode : "RAW_INPUT_FAILED", cause: String((e && e.message) || e).slice(0, 160) };
      break;
    }
  }
  // Release whatever is still down, in reverse: keys, then buttons, then an active touch.
  const released = { keys: 0, buttons: 0, touch: false };
  for (const [key, base] of Array.from(heldKeys.entries()).reverse()) {
    const { text, ...up } = base;
    try { await _cmdRetry(tabId, "Input.dispatchKeyEvent", { type: "keyUp", ...up }); released.keys++; } catch (_) {}
    heldKeys.delete(key);
  }
  for (const [button, at] of Array.from(heldButtons.entries()).reverse()) {
    heldButtons.delete(button);
    try { await _cmdRetry(tabId, "Input.dispatchMouseEvent", { type: "mouseReleased", x: Math.round(at.x), y: Math.round(at.y), button, buttons: bitsHeld(), clickCount: 1, modifiers: 0 }); released.buttons++; } catch (_) {}
  }
  if (touching) { try { await _cmdRetry(tabId, "Input.dispatchTouchEvent", { type: "touchCancel", touchPoints: [] }); released.touch = true; } catch (_) {} }
  _bumpDbg(tabId);
  const releasedAny = released.keys || released.buttons || released.touch;
  if (failure) return { ok: false, code: failure.code, index: failure.index, sent, ...(releasedAny ? { released } : {}), cause: failure.cause,
    hint: failure.code === "RAW_INPUT_FAILED" ? "the browser refused raw event " + failure.index + "; events before it were sent" : "raw event " + failure.index + ": the selector found no visible target; events before it were sent" };
  return { ok: true, trusted: true, sent, x: Math.round(last.x), y: Math.round(last.y), ...(releasedAny ? { released } : {}) };
}

function _containsNestedDoSteps(steps) {
  return Array.isArray(steps) && steps.some((step) => step && typeof step === "object" &&
    (step.if != null || step.repeat != null || _containsNestedDoSteps(step.then) ||
      _containsNestedDoSteps(step.else) || _containsNestedDoSteps(step.steps)));
}
async function qaDo(tabId, p) {
  await p0SecurityReady;
  checkFirewall({ method: "do", step: null, lane: "A", session: {}, inputKind: null, syntheticRequested: false });
  const requestedSteps = Array.isArray(p.steps) ? p.steps : [];
  let resumeAt = 0;
  let completedSteps = [];
  if (p.resume != null) {
    if (_containsNestedDoSteps(requestedSteps)) return { ok: false, code: "HANDOFF_NESTED_RESUME_UNSUPPORTED", completed: false, results: [], receipts: [] };
    try {
      const validated = DragonChallenge.validateHandoffCheckpoint(p.resume.checkpoint, { tabId, steps: requestedSteps });
      resumeAt = validated.nextStep;
      completedSteps = validated.completed.slice();
    } catch (error) {
      return { ok: false, code: error && error.code || "HANDOFF_CHECKPOINT_INVALID", error: String(error && error.message || error), completed: false, results: [], receipts: [] };
    }
  }
  const gate = challengeGate(tabId, p, requestedSteps);
  let challengeSeen = null;
  try {
    const challengeBefore = await detectChallenge(tabId);
    if (challengeStops(challengeBefore, gate))
      return await _makeChallengeHandoff(tabId, requestedSteps, resumeAt, completedSteps, challengeBefore); // HANDOFF_REQUIRED before trustedClick or any other input
    if (challengeBefore.detected) challengeSeen = challengeNote(challengeBefore);
  } catch (error) {
    return _handoffEvidenceFailure(error);
  }
  const results = [];
  const receipts = [];
  const policyAudit = [];
  const asserts = [];
  const reads = {};
  let stopped = null;
  const netBefore = (_net[tabId] || []).length;
  const dlgT0 = _dialogs[tabId] ? _dialogs[tabId].t : 0; // detect a native dialog opened DURING this run
  async function runSteps(steps, parentStepIndex) {
    const sequence = steps || [];
    const firstStep = parentStepIndex == null ? resumeAt : 0;
    for (let stepIndex = firstStep; stepIndex < sequence.length; stepIndex++) {
      const s = sequence[stepIndex];
      const reportedStepIndex = parentStepIndex == null ? stepIndex : parentStepIndex;
      const stepStartedAt = Date.now();
      // captureClipboard / permissions / readClipboard run page-world code: a forbidSyntheticDOM session refuses them like read.
      const evalRequested = !!(s && (s.read != null || s.eval != null || s.captureClipboard === true || s.permissions != null || s.readClipboard != null));
      const critical = criticalDoStep(s) || syntheticRequested(p, s) || evalRequested;
      const ctx = firewallCtx("do", { ...p, tabId }, s, "A");
      ctx.evalRequested = evalRequested;
      const firewallVerdict = checkFirewall(ctx);
      if (!firewallVerdict.allow) {
        const denied = await firewallDenied(firewallVerdict, "do", { ...p, tabId }, s, stepStartedAt);
        results.push({ step: Object.keys(s || {})[0] || "?", ...denied }); receipts.push(denied.receipt);
        if (Array.isArray(denied.policyAudit)) policyAudit.push(...denied.policyAudit);
        if (s.assert != null) { stopped = { stoppedAtStep: reportedStepIndex, reason: "assert-denied", failedAssert: (s.assert && typeof s.assert === "object" && (s.assert.label || s.assert.text || s.assert.selector)) || String(s.assert) }; return false; }
        if (p.stopOnError) return false;
        continue;
      }
      const stepActionId = critical ? newActionId() : null;
      if (critical) policyAudit.push(...policyEventsForAllowed(ctx, "do", { ...p, tabId }, s, stepActionId));
      const fileChooserArmedAt = await _armFileChooser(tabId, ctx.inputKind);
      const clipboardArmed = s && s.captureClipboard === true ? await _armClipboard(tabId) : false;
      try {
        if (s.click != null) {
          // P1 (2026-06-27 CASE): {click:{x,y}} now behaves like clickXY (previously the
          // object was passed as `text` → matched:0). Removes the coord-vs-text foot-gun.
          if (s.click && typeof s.click === "object" && typeof s.click.x === "number" && typeof s.click.y === "number")
            results.push({ step: "click", ...(await trustedClickXY(tabId, s.click.x, s.click.y, s)) });
          else
            results.push({ step: "click", ...(await qaClickText(tabId, { text: s.click, role: s.role, exact: s.exact, fidelity: s.fidelity, clickCount: s.clickCount, input: s.input, hold: s.hold })) });
        }
        else if (s.clickXY) results.push({ step: "clickXY", ...(await trustedClickXY(tabId, s.clickXY[0], s.clickXY[1], s)) });
        else if (s.clickSelector) results.push({ step: "clickSelector", ...(await trustedClickSelector(tabId, s.clickSelector, s.nth, s)) });
        else if (s.contextClick || s.rightClick) { const contextClick = s.contextClick || s.rightClick;
          results.push({ step: "contextClick", ...(await trustedContextClick(tabId, typeof contextClick === "object" ? contextClick : { text: contextClick })) }); }
        else if (s.contextSelect) results.push({ step: "contextSelect", ...(await trustedContextMenuSelect(tabId, typeof s.contextSelect === "object" ? s.contextSelect : { item: s.contextSelect })) });
        else if (s.hover) results.push({ step: "hover", ...(await trustedHover(tabId, { ...(typeof s.hover === "object" ? s.hover : { text: s.hover }), fidelity: s.fidelity })) });
        else if (s.chord) results.push({ step: "chord", ...(await trustedChord(tabId, typeof s.chord === "object" ? s.chord : { chord: s.chord })) });
        else if (s.scroll) results.push({ step: "scroll", ...(await trustedScroll(tabId, { ...s.scroll, fidelity: s.fidelity })) });
        else if (s.drag) results.push({ step: "drag", ...(await trustedDrag(tabId, s.drag)) });
        else if (s.clear && s.type == null) { const clearSpec = typeof s.clear === "object" ? s.clear : { selector: s.selector, nth: s.nth };
          results.push({ step: "clear", ...(await trustedClear(tabId, clearSpec)) }); }
        else if (s.fill != null && s.fill !== false) {
          // {fill:{selector,value,...}} is canonical. Two string shapes are accepted by
          // their companion key: {fill: selector, value} (the skill/Lane B grammar) and
          // {fill: value, selector} (mirrors {type: value, selector}). Anything else,
          // including a string fill with both or neither companion, is refused, typed.
          const hasValue = Object.prototype.hasOwnProperty.call(s, "value"), hasSelector = s.selector != null;
          const fillSpec = typeof s.fill === "object" ? s.fill
            : (hasValue && !hasSelector) ? { selector: s.fill, nth: s.nth, value: s.value, date: s.date }
              : (hasSelector && !hasValue && typeof s.selector === "string") ? { selector: s.selector, nth: s.nth, value: s.fill, date: s.date }
                : null;
          results.push({ step: "fill", ...(fillSpec
            ? await qaFillField(tabId, fillSpec)
            : { ok: false, code: "FILL_INVALID", error: "fill needs exactly one of a CSS selector string or a value beside it",
              hint: "use {fill:{selector,value}}, {fill:selector, value} or {fill:value, selector}" }) });
        }
        else if (s.select) results.push({ step: "select", ...(await qaSelectOption(tabId, s.select)) });
        else if (s.menuSelect) results.push({ step: "menuSelect", ...(await qaMenuSelect(tabId, s.menuSelect)) });
        else if (s.type != null) results.push({ step: "type", ...(await trustedType(tabId, String(s.type), { selector: s.selector, nth: s.nth, clear: s.clear, keystroke: s.keystroke, slow: s.slow, fidelity: s.fidelity })) });
        else if (s.key) results.push({ step: "key", ...(await trustedKey(tabId, s.key, s.modifiers)) });
        else if (s.permissions != null) results.push({ step: "permissions", ...(await applyPermissions(tabId, s.permissions)) });
        else if (s.readClipboard != null) results.push({ step: "readClipboard", ok: true, clipboard: await _readClipboardCapture(tabId) });
        else if (s.raw != null) {
          // A raw list may carry pointer AND key events: every modality it uses must be allowed.
          let rawDenied = null;
          for (const kind of DragonFirewall.rawModalities(s.raw)) {
            if (kind === ctx.inputKind) continue;
            const verdict = checkFirewall({ ...ctx, inputKind: kind });
            if (!verdict.allow) { rawDenied = verdict; break; }
          }
          if (rawDenied) {
            const denied = await firewallDenied(rawDenied, "do", { ...p, tabId }, { ...s }, stepStartedAt);
            results.push({ step: "raw", ...denied }); receipts.push(denied.receipt);
            if (Array.isArray(denied.policyAudit)) policyAudit.push(...denied.policyAudit);
            if (p.stopOnError) return false;
            continue;
          }
          results.push({ step: "raw", ...(await trustedRaw(tabId, s.raw)) });
        }
        else if (s.waitFor) { const r = await _waitForStep(tabId, s); results.push(r); if (!r.ok && s.required) return false; }
        else if (s.wait) { await _nap(Math.min(s.wait, 8000)); results.push({ step: "wait", ok: true, waited: s.wait }); }
        else if (s.goto != null) {
          const targetUrl = String(s.goto);
          const isBlankTarget = targetUrl.trim().toLowerCase() === "about:blank";
          let ready = false;
          if (isBlankTarget) {
            await ensureDbg(tabId);
            await _cmd(tabId, "Page.navigate", { url: "about:blank" });
            const dl = Date.now() + Math.min(Number(s.timeoutMs) || 4000, 10000);
            await _nap(50);
            while (Date.now() < dl) {
              const blank = await _verifyBlankTabViaCdp(tabId);
              if (blank && blank.ready === "complete") { ready = true; break; }
              await _nap(100);
            }
          } else {
            await chrome.tabs.update(tabId, { url: targetUrl });
            const dl = Date.now() + Math.min(Number(s.timeoutMs) || 8000, 20000);
            await _nap(300);
            while (Date.now() < dl) { try { const inj = await chrome.scripting.executeScript({ target: { tabId }, func: () => document.readyState }); if (inj && inj[0] && inj[0].result === "complete") { ready = true; break; } } catch (e) {} await _nap(250); }
          }
          if (_activeViewport[tabId]) { try { await _reapplyActiveViewport(tabId, { clearFirst: true }); } catch (_) {} }
          results.push({ step: "goto", ok: true, url: redactCapturedUrl(s.goto, SECRET_FIELD_RE), ready });
        }
        else if (s.assert) { const present = await _present(tabId, s.assert); const ok = present !== !!s.assert.absent;
          const label = s.assert.label || s.assert.text || s.assert.selector || String(s.assert);
          const a = { step: "assert", label, ok }; asserts.push(a); results.push(a);
          if (!ok && (!p.continueOnAssertFail || s.assert.required)) {
            stopped = { stoppedAtStep: reportedStepIndex, reason: "assert-failed", failedAssert: label };
            return false;
          } }
        else if (s.dismiss) { results.push({ step: "dismiss", ...(await dismissObstacle(tabId, {})) }); }
        else if (s.dialog) { results.push({ step: "dialog", ...(await armDialog(tabId, s.dialog.accept, (s.dialog.text != null ? s.dialog.text : s.dialog.promptText))) }); }
        else if (s.viewport) { const v = s.viewport; const r = await applyViewportOverride(tabId, { ...v, w: v.w != null ? v.w : v.width, h: v.h != null ? v.h : v.height, dpr: v.dsf != null ? v.dsf : v.deviceScaleFactor, mobile: v.mobile }, { sessionId: p.sessionId }); results.push(r.ok ? { step: "viewport", ok: true, w: r.viewport.w, h: r.viewport.h, ...(r.applied && r.applied.mobile ? { orientation: r.applied.orientation, identity: r.applied.identity, device: r.applied.device ? r.applied.device.id : null, engine: r.applied.engine, fidelity: r.applied.fidelity, safeArea: r.applied.safeArea } : {}) } : { step: "viewport", ok: false, error: r.error || "viewport needs {w,h}" }); }
        else if (s.clearViewport) { await clearViewportOverride(tabId); results.push({ step: "clearViewport", ok: true }); }
        else if (s.rotate != null) { const r = await rotateViewport(tabId, s.rotate, { sessionId: p.sessionId }); results.push(r.ok ? { step: "rotate", ok: true, orientation: r.applied.orientation, w: r.viewport.w, h: r.viewport.h, safeArea: r.applied.safeArea } : { step: "rotate", ...r }); }
        else if (s.swipe != null) results.push({ step: "swipe", ...(await trustedGesture(tabId, "swipe", _gestureSpec(s.swipe, s))) });
        else if (s.pinch != null) results.push({ step: "pinch", ...(await trustedGesture(tabId, "pinch", _gestureSpec(s.pinch, s))) });
        else if (s.pullToRefresh) results.push({ step: "pullToRefresh", ...(await trustedGesture(tabId, "pullToRefresh", _gestureSpec(s.pullToRefresh === true ? {} : s.pullToRefresh, s))) });
        else if (s.if) { const cond = await _present(tabId, s.if); results.push({ step: "if", cond }); const branch = cond ? s.then : s.else; if (Array.isArray(branch)) { if ((await runSteps(branch, reportedStepIndex)) === false) return false; } }
        else if (s.repeat && Array.isArray(s.steps)) { for (let k = 0; k < Math.min(Number(s.repeat) || 0, 50); k++) { if ((await runSteps(s.steps, reportedStepIndex)) === false) return false; } }
        else if (s.read != null) { const v = await _evalRead(tabId, s.read); results.push({ step: "read", as: s.as || null, value: v }); if (s.as) reads[s.as] = v; }
        else if (s.focusCycle != null) { const ms = typeof s.focusCycle === "number" ? s.focusCycle : ((s.focusCycle && s.focusCycle.ms) || s.dwell); results.push({ step: "focusCycle", ...(await _focusCycle(tabId, ms)) }); }
        else if (s.switchTab != null) { const ms = typeof s.switchTab === "number" ? s.switchTab : ((s.switchTab && s.switchTab.ms) || s.dwell); results.push({ step: "switchTab", ...(await _switchTab(tabId, ms)) }); }
        else if (s.expectNet) {
          const spec = typeof s.expectNet === "string" ? { pattern: s.expectNet } : s.expectNet;
          const pat = new RegExp(spec.pattern || ".", "i");
          const dl = Date.now() + Math.min(Number(spec.timeoutMs) || 8000, 20000);
          let m = null;
          while (Date.now() < dl) { await _nap(200); const arr = _net[tabId] || []; for (let i = netBefore; i < arr.length; i++) { const e = arr[i]; if (pat.test(e.url || "") && (e.status || e.failed) && (!spec.method || String(e.method || "").toUpperCase() === String(spec.method).toUpperCase())) { m = e; break; } } if (m) break; }
          const ok = !!m && !m.failed && (!spec.status || m.status === spec.status);
          results.push({ step: "expectNet", matched: m, ok });
          asserts.push({ step: "expectNet", label: spec.pattern, ok, status: m && m.status });
          if (!ok && spec.required) return false;
        }
        else results.push({ step: "?", ok: false, code: "STEP_UNKNOWN", error: "unknown step",
          hint: "keys of this step match no do verb: " + Object.keys(s || {}).slice(0, 6).join(",") + "; see help (do grammar); a gesture no verb covers can be sent as {raw:[...]} trusted events" });
        const lastResult = results[results.length - 1];
        if (fileChooserArmedAt) {
          const chooser = await _takeFileChooser(tabId, fileChooserArmedAt, s.filesResolved || s.files != null ? 1000 : 80);
          if (chooser && lastResult && typeof lastResult === "object") lastResult.fileChooser = await _answerFileChooser(tabId, chooser, s);
          else if (!chooser && (s.filesResolved || s.files != null) && lastResult && typeof lastResult === "object" && lastResult.ok !== false)
            Object.assign(lastResult, { ok: false, code: "FILE_CHOOSER_NOT_OPENED", fileChooser: { opened: false },
              hint: "the step ran but no file chooser opened within 1 s; click the control that opens it, or use uploadFile with its input selector" });
          _disarmFileChooserLater(tabId);
        }
        if (clipboardArmed && lastResult && typeof lastResult === "object") lastResult.clipboard = await _readClipboardCapture(tabId);
        const recReveal = _rec[tabId] && _rec[tabId].revealTestData;
        if (recReveal && (s.type != null || s.fill != null) && lastResult && lastResult.ok !== false) {
          const typedValue = s.type != null ? s.type : (s.fill && typeof s.fill === "object" ? s.fill.value : (Object.prototype.hasOwnProperty.call(s, "value") ? s.value : s.fill));
          const typed = String(typedValue == null ? "" : typedValue).trim();
          if (typed && typed.length <= 200 && !recReveal.values.includes(typed)) {
            recReveal.values.push(typed);
            if (recReveal.values.length > 200) recReveal.values.shift();
            await _syncRevealValues(tabId, recReveal.values.slice());
          }
        }
        if (critical) {
          const receipt = await makeReceipt("do", { ...p, tabId }, s, stepStartedAt, "allow", !(results[results.length - 1] && results[results.length - 1].ok === false), stepActionId);
          if (s.click != null) setDispatchedClickPoint(receipt, results[results.length - 1]);
          if (results[results.length - 1] && typeof results[results.length - 1] === "object") results[results.length - 1].receipt = receipt;
          receipts.push(receipt);
        }
        if (s.after) await _nap(Math.min(s.after, 8000));
        if (parentStepIndex == null) {
          if (!completedSteps.includes(stepIndex)) completedSteps.push(stepIndex);
          try {
            const challengeAfter = await detectChallenge(tabId);
            if (challengeStops(challengeAfter, gate)) {
              stopped = await _makeChallengeHandoff(tabId, requestedSteps, stepIndex + 1, completedSteps, challengeAfter);
              return false;
            }
          } catch (challengeError) {
            // A failed post-step probe or evidence capture must never be swallowed as an
            // ordinary step error (which would `continue` the loop into another dispatch).
            // Whether or not a challenge is actually present, halt here — fail closed.
            stopped = _handoffEvidenceFailure(challengeError);
            return false;
          }
        } else {
          try {
            const nestedChallenge = await detectChallenge(tabId);
            if (challengeStops(nestedChallenge, gate)) {
              stopped = await _makeNestedChallengeHandoff(tabId, nestedChallenge);
              return false;
            }
          } catch (challengeError) {
            stopped = _handoffEvidenceFailure(challengeError);
            return false;
          }
        }
      } catch (e) {
        const failed = { ok: false, error: String((e && e.message) || e) };
        if (critical) { failed.receipt = await makeReceipt("do", { ...p, tabId }, s, stepStartedAt, "allow", false, stepActionId); receipts.push(failed.receipt); }
        results.push(failed); if (p.stopOnError) return false;
      }
    }
    return true;
  }
  const completed = await runSteps(requestedSteps);
  if (stopped && (stopped.code === "HANDOFF_REQUIRED" || stopped.code === "HANDOFF_EVIDENCE_FAILED" ||
      stopped.code === "HANDOFF_NESTED_RESUME_UNSUPPORTED")) return stopped;
  let net = null;
  if (p.waitNet) {
    const pat = new RegExp(p.waitNet, "i");
    const deadline = Date.now() + Math.min(Number(p.netTimeoutMs) || 6000, 20000);
    while (Date.now() < deadline) {
      await _nap(200);
      const arr = _net[tabId] || [];
      for (let i = netBefore; i < arr.length; i++) { const e = arr[i]; if (pat.test(e.url || "") && (e.status || e.failed)) { net = e; break; } }
      if (net) break;
    }
  }
  const out = { completed, results, receipts };
  if (policyAudit.length) out.policyAudit = policyAudit;
  if (stopped) Object.assign(out, stopped);
  if (_dialogs[tabId] && _dialogs[tabId].t > dlgT0) out.dialogHandled = _dialogs[tabId]; // a native dialog opened + was auto-handled during this run (message/type/action)
  if (Object.keys(reads).length) out.reads = reads;
  if (asserts.length) out.asserts = asserts;
  if (challengeSeen) out.challenge = challengeSeen;   // 1.8 A1: present but not blocking
  if (p.snapshot !== false) out.snapshot = await pageSnapshot(tabId, { max: p.max || 80 });
  if (p.form) out.form = await qaReadForm(tabId, {});
  if (p.waitNet) out.net = net;
  return out;
}

// ── 1.8 A2: the window and tab the user is looking at ──
const _isWebTab = (t) => /^https?:/i.test((t && (t.url || t.pendingUrl)) || "");
const _hostOf = (u) => { try { return new URL(u).hostname.replace(/^www\./, ""); } catch (_) { return ""; } };
async function _windowView() {
  let lf = null;
  try { lf = await chrome.windows.getLastFocused({ windowTypes: ["normal"] }); } catch (_) {}
  let ws = [];
  try { ws = await chrome.windows.getAll({ windowTypes: ["normal"] }); } catch (_) {}
  const byId = {}; for (const w of ws) byId[w.id] = w;
  return { lastFocused: lf ? lf.id : null, byId };
}
async function _tabView(t) {
  const view = await _windowView();
  return { tabId: t.id, windowId: t.windowId, title: t.title, url: t.url, active: t.active, lastAccessed: t.lastAccessed || null,
    windowFocused: view.lastFocused === t.windowId, windowState: (view.byId[t.windowId] || {}).state || null };
}
// Order: a preferred host that is showing; the active tab of the last-focused normal window if it is a web page; the most
// recently used web tab that is showing in a window that is not minimized; the most recently used web tab.
async function _userTabPick(prefer) {
  const view = await _windowView();
  const tabs = await chrome.tabs.query({});
  const open = (t) => view.byId[t.windowId] && view.byId[t.windowId].state !== "minimized";
  const byRecent = (a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0);
  const want = prefer && prefer.host ? String(prefer.host).replace(/^www\./, "").toLowerCase() : "";
  if (want) {
    const m = tabs.filter((t) => _isWebTab(t) && t.active && _hostOf(t.url) === want);
    if (m.length) return { tab: m.find((t) => t.windowId === view.lastFocused) || m.sort(byRecent)[0], reason: "the preferred site, showing" };
  }
  const front = view.lastFocused != null ? tabs.find((t) => t.windowId === view.lastFocused && t.active) : null;
  if (front && _isWebTab(front)) return { tab: front, reason: "active tab of the window used last" };
  const showing = tabs.filter((t) => _isWebTab(t) && t.active && open(t)).sort(byRecent);
  if (showing.length) return { tab: showing[0], reason: front ? "the window used last shows a browser page; most recent web page that is showing" : "most recent web page that is showing" };
  const any = tabs.filter(_isWebTab).sort(byRecent);
  if (any.length) return { tab: any[0], reason: "most recently used web page" };
  return { tab: null, reason: "no web page" };
}
// goBack, goForward, reloadTab, showTab without a tabId act on the tab the user is looking at
const _USER_TAB_DEFAULT = new Set(["goBack", "goForward", "reloadTab", "showTab"]);

// >>> update-reload (1.9 FR-M6.4)
// Chrome downloads a new Dragon version but only installs it when the extension restarts, which a
// service worker kept busy may never do (1.8.0 sat on an old version). When an update is waiting,
// Dragon restarts itself at the first quiet moment: no RPC running or in the last 10 s, no recording.
let _rpcInFlight = 0, _lastRpcAt = 0, _updatePending = null, _updateTimer = null;
function _updateQuiet(now) {
  const recording = typeof _rec !== "undefined" && _rec && Object.keys(_rec).length > 0;
  return _rpcInFlight === 0 && !recording && now - _lastRpcAt >= 10000;
}
function _scheduleUpdateReload() {
  if (!_updatePending || _updateTimer) return;
  _updateTimer = setTimeout(() => {
    _updateTimer = null;
    if (_updatePending && _updateQuiet(Date.now())) { try { chrome.runtime.reload(); } catch {} return; }
    _scheduleUpdateReload();
  }, 15000);
}
try { chrome.runtime.onUpdateAvailable.addListener((details) => { _updatePending = (details && details.version) || "unknown"; _scheduleUpdateReload(); }); } catch {}
// <<< update-reload

async function dispatchRpc(method, params) {
  await p0SecurityReady;
  if (_USER_TAB_DEFAULT.has(method) && (params == null || params.tabId == null)) {
    const r = await _userTabPick(params && params.prefer);
    if (!r.tab) return { ok: false, code: "NO_WEB_TAB", error: "no web page is open" };
    params = { ...(params || {}), tabId: r.tab.id };
  }
  if (CRITICAL_RPC_METHODS.includes(method)) {
    const ctx = firewallCtx(method, params, null, "A");
    const firewall = checkFirewall(ctx);
    if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
    // executeJs is an OBSERVE tool: it returns the raw script value (string, number,
    // object, array, or null) and must NOT be merged with a receipt — merging injects a
    // spurious `receipt` key into objects and destroys arrays (Array.isArray -> false).
    // It still passes the firewall above (so forbidSyntheticDOM can deny it); per D0-1
    // receipts are for MUTATING actions, not observe reads, so an allowed read emits none.
    if (method === "executeJs") return await dispatchRpcFramed(method, params);
    const actionId = newActionId();
    const events = policyEventsForAllowed(ctx, method, params, null, actionId);
    const fidelityStep = params && params.fidelity != null
      ? { action: method, fidelity: params.fidelity }
      : null;
    return attachPolicyAudit(await withReceipt(method, params, () => dispatchRpcFramed(method, params), fidelityStep, actionId), events);
  }
  return await dispatchRpcFramed(method, params);
}

// The device frame (FR-M1.8) wraps the plain dispatcher, which keeps its name and contract.
async function dispatchRpcFramed(method, params) {
  const out = await dispatchRpcInner(method, params);
  // 1.9 FR-M1.8: {frame:true} draws the phone around an already-masked capture.
  return method === "captureTab" && params && params.frame ? _frameCapture(params.tabId, out, params.frame) : out;
}

// ── 1.9 FR-M1.8: device frame ──────────────────────────────────────────────────
// Draws a phone body, a status bar (time + island / punch-hole) and a home indicator around the
// page capture. The page pixels are copied untouched (privacy masks already applied), so the
// frame never hides page content: the page sits at frame.screen inside the framed image.
// Shape comes from the profile's optional `frame` object, else from its platform.
async function _frameCapture(tabId, out, frameOpt) {
  if (!out || typeof out.dataUrl !== "string" || out.ok === false) return out;
  const prof = _mobileProfile[tabId];
  if (!prof) return { ...out, framed: false, frameSkipped: "no phone viewport on this tab: set {device} first" };
  try {
    const f = await _drawDeviceFrame(out.dataUrl, prof, frameOpt && typeof frameOpt === "object" ? frameOpt : {});
    const framed = { ...out, dataUrl: f.dataUrl, framed: true, frame: f.meta };
    if (framed.sha256 || framed.bytes) {
      const bytes = Uint8Array.from(atob(f.dataUrl.split(",")[1]), (c) => c.charCodeAt(0));
      framed.bytes = bytes.length;
      framed.sha256 = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (b) => b.toString(16).padStart(2, "0")).join("");
    }
    return framed;
  } catch (error) {
    return { ...out, framed: false, frameError: String((error && error.message) || error).slice(0, 200) };
  }
}
async function _drawDeviceFrame(dataUrl, prof, opts) {
  const shot = await createImageBitmap(await (await fetch(dataUrl)).blob());
  const scale = shot.width / prof.w;
  const platform = (prof.device && prof.device.platform) || (prof.identity && prof.identity.kind === "safari-ios" ? "ios" : "android");
  const ios = platform === "ios";
  const spec = { bezel: 12, radius: ios ? 50 : 34, statusBar: true, cutout: ios ? "island" : "punch", homeIndicator: ios, color: "#121212", ...(prof.frame || {}), ...opts };
  const land = prof.orientation === "landscape";
  const sa = prof.safeArea || {};
  const statusH = spec.statusBar && !land ? Math.max(24, Number(sa.top) || 0) : 0;
  const homeH = spec.homeIndicator ? Math.max(land ? 21 : 20, Number(sa.bottom) || 0) : 0;
  const b = Math.max(0, Number(spec.bezel) || 0);
  const W = prof.w + 2 * b, H = prof.h + statusH + homeH + 2 * b;
  const canvas = new OffscreenCanvas(Math.round(W * scale), Math.round(H * scale));
  const g = canvas.getContext("2d");
  g.scale(scale, scale);
  const rr = (x, y, w, h, r) => { g.beginPath(); g.roundRect(x, y, w, h, r); };
  g.fillStyle = spec.color; rr(0, 0, W, H, spec.radius + b); g.fill();
  g.save(); rr(b, b, W - 2 * b, H - 2 * b, spec.radius); g.clip();
  g.fillStyle = "#ffffff"; g.fillRect(b, b, W - 2 * b, H - 2 * b);
  g.drawImage(shot, b, b + statusH, prof.w, prof.h);
  if (statusH) {
    g.fillStyle = "#000000"; g.textBaseline = "middle"; g.font = "600 15px system-ui, -apple-system, sans-serif";
    try { g.fillText("9:41", b + 30, b + statusH / 2 + 2); } catch (_) {}
    if (spec.cutout === "island") { rr(b + (prof.w - 122) / 2, b + Math.max(6, statusH / 2 - 17), 122, 34, 17); g.fill(); }
    if (spec.cutout === "punch") { g.beginPath(); g.arc(b + prof.w / 2, b + statusH / 2, 6, 0, Math.PI * 2); g.fill(); }
  }
  if (homeH && spec.homeIndicator) { g.fillStyle = "#000000"; rr(b + (prof.w - 134) / 2, b + statusH + prof.h + homeH - 12, 134, 5, 2.5); g.fill(); }
  g.restore();
  const type = /^data:image\/jpeg/.test(dataUrl) ? "image/jpeg" : "image/png";
  const blob = await canvas.convertToBlob(type === "image/jpeg" ? { type, quality: 0.9 } : { type });
  const buf = new Uint8Array(await blob.arrayBuffer());
  let bin = ""; for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  return { dataUrl: "data:" + type + ";base64," + btoa(bin),
    meta: { device: prof.device ? prof.device.id : null, platform, orientation: prof.orientation, scale,
      screen: { x: b, y: b + statusH, w: prof.w, h: prof.h }, size: { w: W, h: H }, statusBar: statusH, homeIndicator: homeH } };
}

async function dispatchRpcInner(method, params) {
  switch (method) {
    case "ping":
      return { pong: true, version: chrome.runtime.getManifest().version };

    case "reloadExtension": {
      // Self-reload the unpacked extension to pick up new background.js (dev convenience).
      // After this lands once (via a manual reload), future code updates can self-reload.
      setTimeout(() => { try { chrome.runtime.reload(); } catch (_) {} }, 100);
      return { ok: true, reloading: true };
    }

    case "resetDebugger": {
      // Recover from an ORPHANED chrome.debugger attach without opening a fresh tab.
      // Symptom (Dragon lesson 2026-06-08): after repeated reloadExtension the CDP session
      // wedges — `Input.dispatchMouseEvent` times out (trusted mouse dead) while
      // executeScript/snapshot still work. Root cause: our `_dbg[tabId].attached` stays
      // `true`, so ensureDbg's fast-path `if (s && s.attached) return s` keeps reusing the
      // dead session. Fix = force-detach + DELETE the stale state so the next ensureDbg does
      // a genuine fresh attach + re-enables Runtime/Log/Network domains.
      //
      // Targets: explicit {tabId} · {all:true} = every attached/tracked tab · else the
      // active tab of the front window. {reattach:false} to only detach+clear.
      const reattach = params.reattach !== false;
      let targets = [];
      if (typeof params.tabId === "number") {
        targets = [params.tabId];
      } else if (params.all) {
        try {
          const tg = await _to("debugger.getTargets", chrome.debugger.getTargets(), 3000);
          targets = (tg || []).filter((x) => x.attached && x.tabId != null).map((x) => x.tabId);
        } catch {}
        for (const k of Object.keys(_dbg)) { const id = Number(k); if (!targets.includes(id)) targets.push(id); }
      } else {
        let w = null; try { w = await chrome.windows.getLastFocused({ windowTypes: ["normal"] }); } catch {}
        const q = w ? { windowId: w.id, active: true } : { active: true };
        const tabs = await chrome.tabs.query(q);
        if (tabs && tabs[0] && tabs[0].id != null) targets = [tabs[0].id];
      }
      if (targets.length === 0) targets = Object.keys(_dbg).map(Number);

      const reset = [];
      for (const tabId of targets) {
        let detached = false, reattached = false, error = null;
        // 1) force-detach — best-effort, timeout-guarded (detach can hang on a wedged
        //    session). "not attached" counts as success (already clean).
        try {
          await _to("debugger.detach", chrome.debugger.detach({ tabId }), 3000);
          detached = true;
        } catch (e) {
          const msg = String(e && e.message || e);
          if (/not attached/i.test(msg)) detached = true;
          else { try { chrome.debugger.detach({ tabId }).catch(() => {}); } catch {} } // fire-and-forget fallback
        }
        // 2) clear OUR tracked state — the actual unwedge (kills the stale attached:true
        //    that ensureDbg short-circuits on).
        if (_dbg[tabId]) { try { clearTimeout(_dbg[tabId].idleTimer); } catch {} delete _dbg[tabId]; }
        await _nap(150); // let Chrome settle the detach before reattaching
        // 3) reattach + re-enable domains (proves recovery; a clean error here = tab truly
        //    stuck → caller falls back to a fresh tab).
        if (reattach) {
          try { await ensureDbg(tabId); reattached = true; }
          catch (e) { error = String(e && e.message || e); }
        }
        reset.push({ tabId, detached, reattached, error });
      }
      return { ok: reset.length > 0 && reset.every((r) => r.error == null), reset };
    }

    case "getFrontWindow": {
      // "Normal" windows only (skip devtools/popup). Falls back to any window.
      let w = null;
      try { w = await chrome.windows.getLastFocused({ windowTypes: ["normal"] }); } catch {}
      if (!w) {
        try { w = await chrome.windows.getLastFocused({}); } catch {}
      }
      return w ? { windowId: w.id, focused: w.focused } : null;
    }

    case "listWindows": {
      const ws2 = await chrome.windows.getAll({ windowTypes: ["normal"], populate: true });
      const view = await _windowView();
      // 1.8 A2: bounds (the agent maps them to its displays) and which window the user used last
      return ws2.map((w) => ({ windowId: w.id, focused: w.focused, state: w.state, tabCount: (w.tabs || []).length,
        left: w.left, top: w.top, width: w.width, height: w.height, lastFocused: view.lastFocused === w.id }));
    }
    // positionWindow — move/size/show a window WITHOUT focusing it (focused:false = no steal). Use to
    // make a session's recording window VISIBLE (not occluded) so Chrome composites it at full rate →
    // 30fps capture instead of the ~10fps of an occluded window — with zero focus-steal. (CASE 2026-07-14)
    case "positionWindow": {
      const { windowId } = params;
      const upd = {};
      if (params.focused != null) upd.focused = !!params.focused;
      if (params.state) upd.state = params.state;
      if (params.top != null) upd.top = Math.round(params.top);
      if (params.left != null) upd.left = Math.round(params.left);
      if (params.width != null) upd.width = Math.round(params.width);
      if (params.height != null) upd.height = Math.round(params.height);
      const w = await chrome.windows.update(windowId, upd);
      return { ok: true, windowId: w.id, focused: w.focused, state: w.state, top: w.top, left: w.left, width: w.width, height: w.height };
    }

    case "openTab": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      const startedAt = Date.now();
      // NO-FOCUS-STEAL (2026-07-13): agent tabs open in the SESSION's dedicated BACKGROUND
      // window (created focused:false) — NOT the user's front window. `sessionId` is OPTIONAL
      // (default "default"). Escape hatch: windowMode:"current" opens into the user's window
      // (legacy). An explicit `windowId` (advanced/back-compat) still targets that exact window.
      const { url, windowId, sessionId, windowMode } = params;
      const active = params.active === true; // default background
      if (windowId != null && !sessionId && !windowMode) {
        const tab = await chrome.tabs.create({ url: "about:blank", active, windowId });
        try { await ensureDbg(tab.id); } catch {}
        if (url) await chrome.tabs.update(tab.id, { url });
        try {
          let groupId = await ensureCabinetGroupForWindow(tab.windowId);
          if (groupId == null) {
            groupId = await chrome.tabs.group({ tabIds: [tab.id], createProperties: { windowId: tab.windowId } });
            await chrome.tabGroups.update(groupId, { title: GROUP_TITLE, color: GROUP_COLOR, collapsed: false });
            cabinetGroupByWindow[tab.windowId] = groupId;
          } else { await chrome.tabs.group({ tabIds: [tab.id], groupId }); }
          agentTabIds[tab.id] = true; persistCache();
        } catch (e) { /* chrome:// etc. can't be grouped */ }
        scheduleBannerInject(tab.id);
        const result = { tabId: tab.id, windowId: tab.windowId };
        result.receipt = await makeReceipt(method, { ...params, tabId: tab.id }, null, startedAt, "allow", true);
        return result;
      }
      const result = await openTabInSession(sessionId, url, active, windowMode);
      result.receipt = await makeReceipt(method, { ...params, tabId: result.tabId }, null, startedAt, "allow", true);
      return result;
    }

    case "closeTab": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      const startedAt = Date.now();
      // R1a: the tab's forced conditions are set back (and read back) before it goes.
      const envReset = typeof _envEndTab === "function" ? await _envEndTab(params.tabId, "close-tab") : null;
      await chrome.tabs.remove(params.tabId);
      return { ok: true, ...(envReset ? { envReset } : {}), receipt: await makeReceipt(method, params, null, startedAt, "allow", true) };
    }

    case "reloadTab": {
      await chrome.tabs.reload(params.tabId);
      return { ok: true };
    }

    case "goBack": {
      await chrome.tabs.goBack(params.tabId);
      return { ok: true };
    }

    case "goForward": {
      await chrome.tabs.goForward(params.tabId);
      return { ok: true };
    }

    case "navigate":
    case "navigateTab": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      const startedAt = Date.now();
      const { tabId, url } = params;
      await chrome.tabs.update(tabId, { url });
      return { ok: true, receipt: await makeReceipt(method, params, null, startedAt, "allow", true) };
    }

    case "setActiveTab": {
      await chrome.tabs.update(params.tabId, { active: true });
      return { ok: true };
    }

    case "getTabInfo": {
      const t = await chrome.tabs.get(params.tabId);
      return {
        tabId: t.id, title: t.title, url: t.url,
        active: t.active, groupId: t.groupId, windowId: t.windowId,
        status: t.status,
      };
    }

    case "listTabs": {
      const query = {};
      if (params.windowId) query.windowId = params.windowId;
      let tabs = await chrome.tabs.query(query);
      if (params.groupId != null) tabs = tabs.filter((t) => t.groupId === params.groupId);
      if (params.sessionId) { const sid = params.sessionId, s = sessions[sid]; tabs = tabs.filter((t) => sessionOfTab[t.id] === sid || (s && t.windowId === s.windowId)); }
      // 1.8 A2: which window the user last used, window state, when each tab was last used, web page or not
      const view = await _windowView();
      return tabs.map((t) => ({
        tabId: t.id, title: t.title, url: t.url, active: t.active,
        groupId: t.groupId, windowId: t.windowId, sessionId: sessionOfTab[t.id] || null,
        lastAccessed: t.lastAccessed || null, web: _isWebTab(t), windowFocused: view.lastFocused === t.windowId,
        windowState: (view.byId[t.windowId] || {}).state || null,
      }));
    }

    // 1.8 A2: the tab the user is looking at (BA-1.8-Agent-Control §A2), with the reason. Never a chrome:// page.
    case "userTab": {
      const r = await _userTabPick(params.prefer);
      if (!r.tab) {
        const all = await chrome.tabs.query({});
        return { ok: false, code: "NO_WEB_TAB", error: "no web page is open", tabs: all.slice(0, 20).map((t) => ({ tabId: t.id, title: t.title, url: t.url })) };
      }
      return { ok: true, reason: r.reason, tab: await _tabView(r.tab) };
    }

    // 1.8 A2: make a tab the one showing, bring its window forward (focus, default true), set its window state/bounds
    // in one call (agents did this with AppleScript in ~4.7 s).
    case "showTab": {
      const tabId = params.tabId;
      const t0 = await chrome.tabs.get(tabId);
      await chrome.tabs.update(tabId, { active: true });
      const upd = {};
      if (params.focus !== false) upd.focused = true;
      const b = params.bounds || {};
      for (const k of ["left", "top", "width", "height"]) if (b[k] != null || params[k] != null) upd[k] = Math.round(Number(b[k] ?? params[k]));
      if (params.state) upd.state = params.state;
      else if (params.focus !== false || upd.left != null || upd.width != null) {
        const w0 = await chrome.windows.get(t0.windowId);
        if (w0.state === "minimized") upd.state = "normal";
      }
      const w = Object.keys(upd).length ? await chrome.windows.update(t0.windowId, upd) : await chrome.windows.get(t0.windowId);
      return { ok: true, tabId, windowId: w.id, focused: w.focused, state: w.state, left: w.left, top: w.top, width: w.width, height: w.height };
    }

    case "listAgentTabs": {
      // Tabs we track as agent-controlled.
      const ids = Object.keys(agentTabIds).map(Number);
      const out = [];
      for (const id of ids) {
        try {
          const t = await chrome.tabs.get(id);
          out.push({ tabId: t.id, title: t.title, url: t.url, windowId: t.windowId, groupId: t.groupId });
        } catch {}
      }
      return out;
    }

    // ── Sessions (multi-agent isolation) — CASE 2026-07-13 ─────────────────────
    case "session.create": {
      await p0SecurityReady;
      const sid = params.sessionId || ("s-" + Date.now().toString(36));
      const existingBinding = p0Security.bindings[sid];
      // SECURITY: re-creating an EXISTING session mutates its security binding — it must prove ownership
      // (the existing nonce), exactly like setPolicy/close. Otherwise anyone who knows the sessionId (e.g.
      // the well-known "default") could re-bind it: mint a fresh nonce, overwrite the policy, and lock the
      // real owner out. A genuine first-create (no existing binding) is unauthenticated by nature — it mints.
      if (existingBinding && existingBinding.nonce != null) {
        const _sup = bindingParams(params);
        if (_sup.nonce !== existingBinding.nonce || (_sup.browserInstanceId != null && _sup.browserInstanceId !== browserInstanceId))
          return { ok: false, code: "SESSION_MISMATCH", sessionId: sid, error: "session already exists — re-creating it requires the owner nonce", suggestedAction: "use the owning nonce, or choose a new sessionId" };
      }
      if (existingBinding && existingBinding.policy && existingBinding.policy.locked === true) {
        return { ok: false, code: "POLICY_LOCKED", sessionId: sid, suggestedAction: "a locked policy cannot be reset in place — close the window (release the tab) to end the task, or use a new sessionId" };
      }
      const openCircuit = p0Security.circuits[sid];
      if (openCircuit && openCircuit.open) {
        return { ok: false, code: "CIRCUIT_OPEN", sessionId: sid, actionId: openCircuit.actionId, suggestedAction: "session.acknowledge the open circuit (cite its actionId) before recreating this session" };
      }
      // SECURITY (TOCTOU): reserve this sessionId's binding SYNCHRONOUSLY — before the async ensureSession
      // yields the event loop — so a concurrent first-create for the same sessionId sees an existing binding
      // and is gated by the nonce check above. Otherwise two concurrent creates both pass "no existing
      // binding" and last-write-wins silently clobbers the first caller's policy/nonce (+ leaks a window).
      const nonce = p0Nonce(); const now = Date.now();
      const policy = storedPolicy(params.policy, typeof params.forbidSyntheticDOM === "boolean" ? params.forbidSyntheticDOM : undefined, now);
      p0Security.bindings[sid] = { nonce, browserInstanceId, createdAt: now, policy, forbidSyntheticDOM: policy.forbidSyntheticDOM };
      delete p0Security.circuits[sid]; persistP0Security();
      let s;
      try { s = await ensureSession(sid, { windowMode: params.windowMode }); }
      catch (e) { if (p0Security.bindings[sid] && p0Security.bindings[sid].nonce === nonce) { delete p0Security.bindings[sid]; persistP0Security(); } throw e; }
      if (params.label) { s.label = params.label; persistSessions(); }
      return { sessionId: sid, nonce, browserInstanceId, windowId: s.windowId, groupId: s.groupId, color: s.color, mode: s.mode, policy, locked: false, expired: false, forbidSyntheticDOM: policy.forbidSyntheticDOM };
    }
    case "session.setPolicy": {
      await p0SecurityReady;
      const sid = params.sessionId || sessionOfTab[params.tabId] || DEFAULT_SESSION;
      const binding = p0Security.bindings[sid];
      if (!binding) return { ok: false, code: "SESSION_NOT_FOUND", error: "unknown session: " + sid };
      // SECURITY: changing a session's input policy requires proving ownership (its nonce), exactly like a
      // trusted-input action — a bearer-token holder must not relax another session's policy (or the shared
      // default) by naming its sessionId alone.
      { const _sup = bindingParams(params);
        if (binding.nonce != null && (_sup.nonce !== binding.nonce || (_sup.browserInstanceId != null && _sup.browserInstanceId !== browserInstanceId)))
          return { ok: false, code: "SESSION_MISMATCH", sessionId: sid, error: "session nonce does not match — only the session owner may change its policy", suggestedAction: "use the nonce returned by session.create (session.list never returns nonces), or create a new sessionId" }; }
      if (binding.policy && binding.policy.locked === true) return { ok: false, code: "POLICY_LOCKED", suggestedAction: "a locked policy cannot be changed — close the window (release the tab) to end the task, or use a new sessionId" };
      const now = Date.now();
      binding.policy = storedPolicy(params.policy, typeof params.forbidSyntheticDOM === "boolean" ? params.forbidSyntheticDOM : undefined, now);
      binding.forbidSyntheticDOM = binding.policy.forbidSyntheticDOM;
      delete binding.policyExpiredAudited;
      persistP0Security();
      const actionId = newActionId();
      return { ok: true, sessionId: sid, policy: binding.policy, locked: false, expired: false, forbidSyntheticDOM: binding.forbidSyntheticDOM,
        policyAudit: [policyAuditEvent({ kind: "setPolicy", ts: now, sessionId: sid, actionId, code: "POLICY_SET", method: "session.setPolicy", inputKind: null, policy: binding.policy })] };
    }
    case "session.getPolicy": {
      await p0SecurityReady;
      const sid = params.sessionId || sessionOfTab[params.tabId] || DEFAULT_SESSION;
      const binding = p0Security.bindings[sid];
      if (!binding) return { ok: false, code: "SESSION_NOT_FOUND", error: "unknown session: " + sid };
      const resolved = resolvePolicy(binding, Date.now()); const events = [];
      if (resolved.expired && !binding.policyExpiredAudited) {
        binding.policyExpiredAudited = true; persistP0Security();
        events.push(policyAuditEvent({ kind: "expired", ts: Date.now(), sessionId: sid, actionId: newActionId(), code: "POLICY_EXPIRED", method: "session.getPolicy", inputKind: null, policy: resolved.policy }));
      }
      return { policy: resolved.policy, locked: !!(binding.policy && binding.policy.locked), expired: resolved.expired, ...(events.length ? { policyAudit: events } : {}) };
    }
    case "session.list": {
      await p0SecurityReady;
      const out = [];
      for (const sid in sessions) {
        const s = sessions[sid]; let alive = false, tabCount = 0;
        try { await chrome.windows.get(s.windowId); alive = true; } catch {}
        try { tabCount = (await chrome.tabs.query({ windowId: s.windowId })).length; } catch {}
        const binding = p0Security.bindings[sid] || {}; const resolved = resolvePolicy(binding, Date.now());
        // SECURITY: never expose a session's nonce here — it is the per-session ownership credential
        // that setPolicy/close/trusted-input compare against; a legit owner already holds it from
        // session.create. Leaking it would make session.list a targeting oracle (list -> replay).
        out.push({ sessionId: sid, browserInstanceId, policy: resolved.policy, locked: !!(binding.policy && binding.policy.locked), expired: resolved.expired, forbidSyntheticDOM: resolved.policy.forbidSyntheticDOM === true, circuitOpen: !!(p0Security.circuits[sid] && p0Security.circuits[sid].open), windowId: s.windowId, groupId: s.groupId, color: s.color, label: s.label, mode: s.mode, alive, tabCount });
      }
      return { sessions: out, browserInstanceId };
    }
    case "session.acknowledge": {
      await p0SecurityReady;
      // 1.7.1: sessions are never locked, so there is nothing to clear; kept so older callers still get ok.
      const sid = params.sessionId || DEFAULT_SESSION;
      if (p0Security.circuits[sid]) { delete p0Security.circuits[sid]; persistP0Security(); }
      return { ok: true, sessionId: sid, actionId: params.actionId || null, audited: true, acknowledgedAt: Date.now(), circuit: "none" };
    }
    case "session.close": {
      await p0SecurityReady;
      const sid = params.sessionId; const s = sessions[sid];
      if (!s) return { ok: false, error: "unknown session: " + sid };
      // SECURITY: closing a session requires proving ownership (its nonce) — otherwise a bearer-token holder
      // could close another session's binding and, if the tab is kept, strip its locked policy.
      { const _b = p0Security.bindings[sid]; const _sup = bindingParams(params);
        if (_b && _b.nonce != null && (_sup.nonce !== _b.nonce || (_sup.browserInstanceId != null && _sup.browserInstanceId !== browserInstanceId)))
          return { ok: false, code: "SESSION_MISMATCH", sessionId: sid, error: "session nonce does not match — only the session owner may close it", suggestedAction: "use the nonce returned by session.create (session.list never returns nonces), or create a new sessionId" }; }
      _cancelSessionWaits(sid);
      // B2: clear every viewport override owned by this session BEFORE the session
      // is deleted and BEFORE the keepWindow branch — a surviving window must not
      // keep a stale device-metrics override. This never touches the security
      // binding/circuit/tab-ownership below; on a closed tab the clear is a no-op.
      const viewportsReset = await resetSessionViewports(sid);
      // R1a: the same holds for forced environment conditions, sensors and frame windows.
      const envReset = typeof _envEndSession === "function" ? await _envEndSession(sid, "session-close", s.windowId) : null;
      let closed = 0;
      if (!params.keepWindow) {
        try { const tabs = await chrome.tabs.query({ windowId: s.windowId }); for (const t of tabs) { try { await chrome.tabs.remove(t.id); closed++; } catch {} } } catch {}
      }
      delete sessions[sid];
      // SECURITY: the security binding (policy+lock), the circuit breaker, and tab ownership belong to the
      // LIVE TAB. Only wipe them when the tabs are actually removed — keepWindow must not strip a locked
      // policy or silently clear an open circuit on a surviving, logged-in tab (the session.create bypass).
      if (!params.keepWindow) {
        delete p0Security.bindings[sid]; delete p0Security.circuits[sid];
        for (const tid in sessionOfTab) if (sessionOfTab[tid] === sid) delete sessionOfTab[tid];
      }
      persistP0Security();
      persistSessions();
      return { ok: true, sessionId: sid, closedTabs: closed, viewportsReset, ...(envReset ? { envReset } : {}), ...(params.keepWindow ? { securityBindingRetained: true } : {}) };
    }

    // ── Tab groups (first-class #3) ────────────────────────────────────────────
    case "tabGroups.list": {
      const q = {}; if (params.windowId != null) q.windowId = params.windowId;
      let groups = [];
      try { groups = await _to("tabGroups.query", Promise.resolve(chrome.tabGroups.query(q)), 5000); } catch (e) { return { groups: [], error: String((e && e.message) || e) }; }
      const out = [];
      for (const g of (groups || [])) {
        let tabIds = []; try { tabIds = (await _to("tabs.query", Promise.resolve(chrome.tabs.query({ groupId: g.id })), 3000)).map((t) => t.id); } catch {}
        out.push({ groupId: g.id, title: g.title, color: g.color, collapsed: g.collapsed, windowId: g.windowId, tabCount: tabIds.length, tabIds });
      }
      return { groups: out };
    }
    case "tabGroups.create": {
      const tabIds = Array.isArray(params.tabIds) ? params.tabIds : (params.tabId != null ? [params.tabId] : []);
      if (!tabIds.length) throw new Error("tabGroups.create: tabIds (or tabId) required");
      const gid = params.windowId != null
        ? await chrome.tabs.group({ tabIds, createProperties: { windowId: params.windowId } })
        : await chrome.tabs.group({ tabIds });
      const upd = {}; if (params.title != null) upd.title = params.title; if (params.color) upd.color = params.color; if (params.collapsed != null) upd.collapsed = params.collapsed;
      if (Object.keys(upd).length) await chrome.tabGroups.update(gid, upd);
      return { ok: true, groupId: gid };
    }
    case "tabGroups.update": {
      { const refused = _groupRefusal(params.groupId, params); if (refused) return refused; }
      const upd = {}; if (params.title != null) upd.title = params.title; if (params.color) upd.color = params.color; if (params.collapsed != null) upd.collapsed = params.collapsed;
      await chrome.tabGroups.update(params.groupId, upd);
      return { ok: true, groupId: params.groupId };
    }
    case "tabGroups.addTabs": {
      { const refused = _groupRefusal(params.groupId, params); if (refused) return refused; }
      const tabIds = Array.isArray(params.tabIds) ? params.tabIds : [params.tabId];
      await chrome.tabs.group({ tabIds, groupId: params.groupId });
      return { ok: true, groupId: params.groupId };
    }
    case "tabGroups.removeTabs": {
      const tabIds = Array.isArray(params.tabIds) ? params.tabIds : [params.tabId];
      { const caller = params.sessionId || DEFAULT_SESSION; const other = tabIds.find((t) => sessionOfTab[t] && sessionOfTab[t] !== caller);
        if (other != null) return { ok: false, code: "GROUP_NOT_OWNED", tabId: other, owner: sessionOfTab[other], error: "tab belongs to another session", suggestedAction: "a session may regroup only its own tabs" }; }
      await chrome.tabs.ungroup(tabIds);
      return { ok: true };
    }
    case "tabGroups.close": {
      { const refused = _groupRefusal(params.groupId, params); if (refused) return refused; }
      const tabs = await chrome.tabs.query({ groupId: params.groupId });
      let closed = 0; for (const t of tabs) { try { await chrome.tabs.remove(t.id); closed++; } catch {} }
      return { ok: true, closedTabs: closed };
    }

    case "captureTab": {
      // v1.1.5 — Capture a PNG/JPEG screenshot of a specific tab.
      //
      // KEY FIX vs iter3: detach is FIRE-AND-FORGET. Previously, `await
      // chrome.debugger.detach()` in the finally block could hang after a
      // successful screenshot — and because JS runs `finally` before `return`
      // actually returns, the captured image was held hostage by the detach.
      // Now we kick off detach and don't await it; the response goes out
      // immediately with the screenshot data.
      //
      // Also: "phase" checkpoints are stored on module-level `lastCaptureTrace`
      // so a follow-up `captureTrace` RPC can show us where a future hang
      // actually stalled.
      const withTimeout = (label, p, ms) =>
        Promise.race([
          p,
          new Promise((_, rej) =>
            setTimeout(() => rej(new Error(`${label} timed out after ${ms}ms`)), ms),
          ),
        ]);

      const { tabId } = params;
      // R1f: {evidence:true} = JPEG 70 at most 1280 px wide; {maxWidth} alone shrinks a wider image.
      // Both shape the bytes only after the mask checks below have passed on them.
      const evidenceShot = params.evidence === true;
      const fmt = params.format === "jpeg" || evidenceShot ? "jpeg" : "png";
      const quality = typeof params.quality === "number" ? params.quality : (evidenceShot ? 70 : undefined);
      const shape = { maxWidth: Number(params.maxWidth) > 0 ? Math.round(Number(params.maxWidth)) : (evidenceShot ? 1280 : null), quality };
      const shapeBytes = async (url) => (shape.maxWidth && typeof shapeCaptureDataUrl === "function" ? shapeCaptureDataUrl(url, shape) : { dataUrl: url, scaled: null });
      const extVer = chrome.runtime.getManifest().version;
      const buildTag = `v${extVer}/iter5`;
      const trace = [];
      const mark = (phase) => {
        trace.push({ phase, t: Date.now() });
        lastCaptureTrace = { buildTag, tabId, trace, startedAt: trace[0]?.t };
      };
      const wrapErr = (e) => {
        const base = String((e && e.message) || e);
        return new Error(`${base} | trace=${JSON.stringify(trace.map((t) => t.phase))}`);
      };

      mark("entry");
      let tab;
      try {
        tab = await withTimeout("chrome.tabs.get", chrome.tabs.get(tabId), 2000);
      } catch (e) {
        throw wrapErr(e);
      }
      if (!tab) throw wrapErr(new Error(`Tab not found (${buildTag}, tabId=${tabId})`));
      mark("tabs.get:ok");

      const rawMask = params && typeof params === "object" ? (params.maskMode !== undefined ? params.maskMode : params.mask) : undefined;
      const maskMode = rawMask === false || rawMask === "off" ? "off" : (rawMask === "secrets" ? "secrets" : "strict");
      const maskRequired = maskMode !== "off";
      // C2 — when masking is requested (secrets/strict), opaque masks go up BEFORE either pixel path
      // can read the page and come down in finally. When maskMode === "off" (bridge default — agent
      // decides), capture raw pixels directly with zero DOM mask injection.
      const lease = maskRequired ? beginRecordingMaskUse(tabId) : { rec: null, generation: 0, release() {} };
      const recHasMask = !!(lease.rec && lease.rec.maskRequired !== false);
      let attested = maskRequired ? null : { privacyMasked: false, maskedRects: [] };
      const attest = async () => {
        if (!maskRequired) return attested;
        attested = await attestPrivacyMasks(tabId, { hold: true });
        if (!attested.privacyMasked || (recHasMask && (lease.rec.maskNavigating || lease.rec.navigationGeneration !== lease.generation))) {
          const e = new Error('C2_MASK_FAILED: mask re-attestation failed (' + (attested.maskError || 'unknown') + '); capture refused');
          e.code = 'C2_MASK_FAILED';
          throw e;
        }
        mark(`privacy:attested=${attested.maskedCount}`);
        return attested;
      };
      const attestAfterShutter = async (before) => {
        if (!maskRequired) return;
        const after = await attestPrivacyMasks(tabId, { verifyOnly: true, expect: before });
        const documentChanged = !!(before.documentId && after.documentId !== before.documentId);
        const recordingMoved = !!(recHasMask && (lease.rec.maskNavigating || lease.rec.navigationGeneration !== lease.generation));
        if (!after.privacyMasked || documentChanged || recordingMoved) {
          const e = new Error('C2_MASK_FAILED: mask or document changed during capture; bytes refused'); e.code = 'C2_MASK_FAILED';
          // An intact mask that missed a control which moved under the shutter (an animation, a transition): the
          // bytes are dropped, and a later shutter may catch the control at rest.
          e.maskMoved = after.maskError === 'mask-moved' && !documentChanged && !recordingMoved;
          throw e;
        }
        attested = after;
      };
      // C2 — and the bytes themselves: every box attested across the shutter must show
      // as mask black in the captured image, or the image is refused (no fallback shutter).
      const assertMaskRendered = async (base64, mime) => {
        if (!maskRequired) return;
        const render = await maskRenderCheck(base64, mime, attested && attested.renderGeometry, quality);
        if (!render.ok) {
          const e = new Error('C2_MASK_FAILED: mask did not render in the captured image (' + render.reason +
            (render.overlap ? ', page top layer on screen' : '') + '); capture refused');
          e.code = 'C2_MASK_FAILED'; throw e;
        }
        mark(`privacy:rendered=${render.checked}`);
      };
      try {
        if (maskRequired) {
          const privacy = (recHasMask || (typeof _envMaskOwned === "function" && _envMaskOwned(tabId))) ? await attestPrivacyMasks(tabId) : await installPrivacyMasks(tabId, { maskMode });
          mark(`privacy:masked=${privacy.maskedCount}`);
          // C2 — refuse all byte paths when the mask is not attested.
          if (!privacy.privacyMasked) {
            const e = new Error('C2_MASK_FAILED: mask not attested; capture refused');
            e.code = 'C2_MASK_FAILED';
            throw wrapErr(e);
          }
        } else {
          mark("privacy:off");
        }
        // ── Path 1: chrome.debugger (preferred) ─────────────────────────────
        const hasDebugger = !!(chrome.debugger && chrome.debugger.attach);
        if (!hasDebugger) {
          throw new Error(
            `${buildTag}: chrome.debugger API unavailable — ` +
              `reload the Dragon Browser extension at chrome://extensions ` +
              `so the 'debugger' permission (manifest 1.1.3+) takes effect.`,
          );
        }

        const dbgTarget = { tabId };
        let dbgErrMsg = null;
        try {
          // v3 coexistence: reuse the SHARED persistent debugger session (the same one
          // trusted-input uses) instead of attach/detach per screenshot — so screenshots
          // and trusted clicks never collide on chrome.debugger ("already attached").
          mark("debugger.ensure:start");
          await ensureDbg(tabId);
          mark("debugger.ensure:ok");
          const shotParams = { format: fmt, captureBeyondViewport: false };
          if (fmt === "jpeg" && quality != null) shotParams.quality = quality;
          // QA state identity: the DOM is read just before the attest/shutter/attest
          // window and again just after it. Equal hashes mean the pixels were taken
          // from a DOM that did not change across the capture (domStable).
          const wantDom = params.domHash !== false;
          const domBefore = wantDom ? await measureDomStateSafe(tabId) : null;
          if (wantDom) mark("dom:before");
          const doCapture = async () => {
            for (let shutter = 1; ; shutter++) {
              const before = await attest(); // no shutter without a live, verified mask — retries re-attest too
              const image = await withTimeout(
                "Page.captureScreenshot",
                chrome.debugger.sendCommand(dbgTarget, "Page.captureScreenshot", shotParams),
                4000,
              );
              try { await attestAfterShutter(before); }
              catch (moved) {
                // A control that moved under the shutter: up to three shutters in all before refusing.
                if (moved && moved.maskMoved && shutter < CAPTURE_MASK_MOVED_SHUTTERS) { mark('privacy:moved-retry'); await _nap(CAPTURE_MASK_MOVED_NAP_MS); continue; }
                throw moved;
              }
              if (image && typeof image.data === "string" && image.data) await assertMaskRendered(image.data, fmt === "jpeg" ? "image/jpeg" : "image/png");
              return image;
            }
          };
          mark("captureScreenshot:start");
          let shotRes;
          try {
            shotRes = await doCapture();
            mark("captureScreenshot:ok");
          } catch (shotErr) {
            const shotErrMsg = String((shotErr && shotErr.message) || shotErr);
            mark(`captureScreenshot:err:${shotErrMsg.slice(0, 80)}`);
            // v1.4.0 fix: Chrome can invalidate the debugger session mid-navigation before
            // onDetach updates our _dbg[tabId].attached cache, so ensureDbg's fast-path
            // reuses a session Chrome already tore down. Recognize ONLY the two explicit
            // stale-detach CDP errors and self-heal once — arbitrary capture errors
            // (timeouts, unrelated CDP failures) still bubble straight to the outer catch.
            if (!DragonCaptureRetry.isStaleDetachError(shotErrMsg)) throw shotErr;
            mark("reattach:start");
            await _resetTab(tabId);
            mark("reattach:ok");
            mark("retry:start");
            shotRes = await doCapture();
            mark("retry:ok");
          }
          _bumpDbg(tabId); // keep the shared session alive; idle timer detaches later
          if (shotRes && typeof shotRes.data === "string" && shotRes.data.length > 0) {
            const mime = fmt === "jpeg" ? "image/jpeg" : "image/png";
            const shaped = await shapeBytes(`data:${mime};base64,${shotRes.data}`);
            const dataUrl = shaped.dataUrl;
            cacheScreenshot(dataUrl); // B2: make this screenshot resolvable by its B0 ref
            let dom = {};
            if (wantDom) {
              const domAfter = await measureDomStateSafe(tabId); mark("dom:after");
              dom = domIdentityFields(domBefore.state, domAfter.state, domAfter.error || domBefore.error);
            }
            return {
              dataUrl,
              via: `debugger/${buildTag}`,
              build: buildTag,
              trace,
              privacyMasked: attested.privacyMasked,
              maskMode,
              maskedRects: attested.maskedRects,
              ...(shaped.scaled ? { scaled: shaped.scaled } : {}),
              ...dom,
            };
          }
          dbgErrMsg = "Page.captureScreenshot returned empty data";
        } catch (dbgErr) {
          // A privacy refusal is final: a page that defeated the mask around this shutter
          // gets no second shutter through the fallback path, and the refusal stays typed.
          if (dbgErr && dbgErr.code === 'C2_MASK_FAILED') { mark('privacy:refused'); throw dbgErr; }
          dbgErrMsg = String((dbgErr && dbgErr.message) || dbgErr);
          mark(`debugger:err:${dbgErrMsg.slice(0, 80)}`);
          console.warn(`[dragon-browser ${buildTag}] debugger capture failed:`, dbgErrMsg);
        }

        // ── Path 2: captureVisibleTab — only when safe (won't hang) ─────────
        mark("fallback:start");
        const windowId = tab.windowId;
        const [activeInWindow, focusedWindow] = await Promise.all([
          chrome.tabs.query({ windowId, active: true }),
          chrome.windows.getLastFocused({}).catch(() => null),
        ]);
        const originalActiveId = activeInWindow.length ? activeInWindow[0].id : null;
        const tabIsActiveInWin = originalActiveId === tabId;
        const winIsFocused = focusedWindow && focusedWindow.id === windowId && focusedWindow.focused;
        mark(`fallback:eligible tabActive=${tabIsActiveInWin} winFocused=${!!winIsFocused}`);

        if (!tabIsActiveInWin || !winIsFocused) {
          throw wrapErr(
            new Error(
              `${buildTag}: debugger path failed (${dbgErrMsg}); ` +
                `captureVisibleTab not attempted (tabActive=${tabIsActiveInWin}, winFocused=${!!winIsFocused})`,
            ),
          );
        }

        const opts = { format: fmt };
        if (fmt === "jpeg" && quality != null) opts.quality = quality;
        const wantFallbackDom = params.domHash !== false;
        const fallbackDomBefore = wantFallbackDom ? await measureDomStateSafe(tabId) : null;
        const before = await attest(); // the fallback path is a byte path too — it re-attests as well
        let dataUrl;
        try {
          dataUrl = await withTimeout(
            "captureVisibleTab",
            chrome.tabs.captureVisibleTab(windowId, opts),
            4000,
          );
        } catch (e) {
          throw wrapErr(e);
        }
        await attestAfterShutter(before);
        const fallbackBytes = /^data:([^;,]+);base64,(.*)$/s.exec(String(dataUrl || ""));
        if (!fallbackBytes) throw wrapErr(new Error("captureVisibleTab returned no image data"));
        await assertMaskRendered(fallbackBytes[2], fallbackBytes[1]);
        mark("captureVisibleTab:ok");
        const fallbackShaped = await shapeBytes(dataUrl);
        dataUrl = fallbackShaped.dataUrl;
        cacheScreenshot(dataUrl); // B2: make this screenshot resolvable by its B0 ref
        let fallbackDom = {};
        if (wantFallbackDom) {
          const fallbackDomAfter = await measureDomStateSafe(tabId);
          fallbackDom = domIdentityFields(fallbackDomBefore.state, fallbackDomAfter.state, fallbackDomAfter.error || fallbackDomBefore.error);
        }
        return { dataUrl, via: `captureVisibleTab/${buildTag}`, build: buildTag, trace,
          privacyMasked: attested.privacyMasked, maskMode, maskedRects: attested.maskedRects, ...(fallbackShaped.scaled ? { scaled: fallbackShaped.scaled } : {}), ...fallbackDom };
      } finally {
        lease.release();
        const activeRecMasked = !!(_rec[tabId] && _rec[tabId].maskRequired !== false);
        if (maskRequired && !recHasMask && !activeRecMasked && !(typeof _envMaskOwned === "function" && _envMaskOwned(tabId))) await removePrivacyMasks(tabId);
      }
    }

    case "captureTrace": {
      // Diagnostic: returns the phase trace of the most recent captureTab call.
      return lastCaptureTrace || { info: "no capture yet" };
    }

    case "getPageText": {
      const { tabId } = params;
      const maxLength = Number(params.maxLength) || 50000;
      const injected = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => (document.body ? document.body.innerText : ""),
      });
      const text = String((injected && injected[0] && injected[0].result) || "");
      return text.length > maxLength ? text.slice(0, Number(maxLength)) + "\n…[truncated]" : text;
    }

    case "getPageHtml": {
      const { tabId } = params;
      const maxLength = Number(params.maxLength) || 200000;
      const injected = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => document.documentElement ? document.documentElement.outerHTML : "",
      });
      const html = String((injected && injected[0] && injected[0].result) || "").replace(/<link\b[^>]*\bid="__dragon_favicon"[^>]*>/g, ""); // 1.9.1: not the page's own markup
      return html.length > maxLength ? html.slice(0, Number(maxLength)) + "\n<!-- truncated -->" : html;
    }

    case "executeJs": {
      const { tabId, code } = params;
      // Run in MAIN world so the script can access the page's own globals.
      const injected = await chrome.scripting.executeScript({
        target: { tabId },
        world: "MAIN",
        func: (src) => {
          // P1 (2026-06-27 CASE): auto-return. Code is a Function BODY, so it needs a top-level
          // `return`. Try the snippet as an EXPRESSION first (`return (src)`) — handles bare
          // expressions, object literals AND IIFEs (whose own inner `return` fooled a naive
          // keyword check). If that's a syntax error (src is a statement block), fall back to
          // running the body as-is (it supplies its own `return`). The failed expression attempt
          // throws at PARSE time, so src is never executed twice (no double side-effects).
          const run = (body) => (new Function(body))();
          try { return run("return (" + src + ")"); }
          catch (e1) {
            try { return run(src); }
            catch (e2) { return { __cabinet_js_error: String((e2 && e2.message) || e2) }; }
          }
        },
        args: [String(code)],
      });
      const res = (injected && injected[0] && injected[0].result) ?? null;
      if (res && typeof res === "object" && typeof res.__cabinet_js_error === "string" && /unsafe-eval|Content Security Policy/i.test(res.__cabinet_js_error)) {
        return await _evalViaDebugger(tabId, String(code), "__cabinet_js_error");
      }
      return res;
    }

    case "clickSelector": {
      const { tabId, selector, nth } = params;
      try {
        return await trustedClickSelector(tabId, selector, nth, params);
      } catch (e) {
        return { ok: false, code: (e && e.code) || "TRUSTED_CLICK_FAILED", error: String((e && e.message) || e) };
      }
    }

    case "waitForElement": return await _waitForSelector(params.tabId, { ...params, state: "present" });

    // ── v3 Phase 1: trusted input + obstacle inspector ────────────────────
    case "trustedClick": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      const { tabId, selector, nth, x, y, autoClear } = params;
      return await withReceipt(method, params, async () => {
        if (autoClear) { try { await dismissObstacle(tabId, {}); } catch {} }
        if (typeof x === "number" && typeof y === "number") return await trustedClickXY(tabId, x, y, params);
        return await trustedClickSelector(tabId, selector, nth, params);
      }, { trustedClick: { selector: selector || null, x: typeof x === "number" ? x : null, y: typeof y === "number" ? y : null, modifiers: _modifierNames(params.modifiers), clickCount: params.clickCount == null ? 1 : params.clickCount }, ...(params.fidelity != null ? { fidelity: params.fidelity } : {}) });
    }
    case "rightClick": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, () => trustedContextClick(params.tabId, params), { contextClick: { selector: params.selector, text: params.text, x: params.x, y: params.y, modifiers: _modifierNames(params.modifiers) } });
    }
    case "contextClick": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, () => trustedContextClick(params.tabId, params), { contextClick: { selector: params.selector, text: params.text, x: params.x, y: params.y, modifiers: _modifierNames(params.modifiers) } });
    }
    case "contextMenuSelect": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, () => trustedContextMenuSelect(params.tabId, params), { contextSelect: { item: params.item, path: params.path, open: params.open } });
    }
    case "keyChord": {
      const parsedChord = _parseChord(params || {}); // blacklist determination precedes the firewall hook; dispatch remains inside trustedChord.
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, () => trustedChord(params.tabId, params), { chord: parsedChord.ok ? parsedChord.normalized : params.chord || params.keys, platform: _PLATFORM_NAME || "unknown" });
    }
    case "hover": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, () => trustedHover(params.tabId, params), { hover: { selector: params.selector, text: params.text, x: params.x, y: params.y, dwellMs: params.dwellMs }, expect: params.expect || null, ...(params.fidelity != null ? { fidelity: params.fidelity } : {}) });
    }
    case "trustedScroll": { const scrollSpec = params.scroll || params; const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedScroll(params.tabId, scrollSpec), { scroll: { axis: scrollSpec.axis, delta: scrollSpec.delta, toTarget: scrollSpec.toTarget, to: scrollSpec.to, container: scrollSpec.container, selector: scrollSpec.selector, budget: scrollSpec.budget, direction: scrollSpec.direction }, ...(scrollSpec.fidelity != null ? { fidelity: scrollSpec.fidelity } : {}) }); }
    case "scroll": { const scrollSpec = params.scroll || params; const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedScroll(params.tabId, scrollSpec), { scroll: { axis: scrollSpec.axis, delta: scrollSpec.delta, toTarget: scrollSpec.toTarget, to: scrollSpec.to, container: scrollSpec.container, selector: scrollSpec.selector, budget: scrollSpec.budget, direction: scrollSpec.direction }, ...(scrollSpec.fidelity != null ? { fidelity: scrollSpec.fidelity } : {}) }); }
    case "dragDrop": { const dragSpec = params.drag || params; const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedDrag(params.tabId, dragSpec), { drag: { from: dragSpec.from, to: dragSpec.to, hold: dragSpec.hold, path: dragSpec.path, steps: dragSpec.steps } }); }
    case "drag": { const dragSpec = params.drag || params; const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedDrag(params.tabId, dragSpec), { drag: { from: dragSpec.from, to: dragSpec.to, hold: dragSpec.hold, path: dragSpec.path, steps: dragSpec.steps } }); }
    case "clear": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedClear(params.tabId, params.clear || params)); }
    case "humanMove": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      await ensureDbg(params.tabId);
      return await withReceipt(method, params, async () => { await humanMove(params.tabId, params.x, params.y, params); return { ok: true, cursor: _dbg[params.tabId] && _dbg[params.tabId].cursor }; });
    }
    case "setCursorOverlay": {
      const { tabId, on, style, motion } = params;
      if (on === false) {
        _overlay[tabId] = false;
        try { await chrome.scripting.executeScript({ target: { tabId }, world: "MAIN", func: () => {
          const d = document.getElementById("__dragon_cursor"), r = document.getElementById("__dragon_ripple");
          if (d) d.remove(); if (r) r.remove(); try { delete window.__dragonCursor; delete window.__dragonSetStyle; } catch (_) {} } }); } catch (_) {}
        return { ok: true, overlay: false };
      }
      await ensureDbg(tabId); _overlay[tabId] = { style: style || "arrow", motion: motion || "arc" };
      await _overlayInstall(tabId, style, motion);
      return { ok: true, overlay: true, style: style || "arrow", motion: motion || "arc" };
    }
    case "setFastClick": {
      if (params.on != null) _fastClickOn = params.on !== false;
      if (Array.isArray(params.allow)) for (const p of params.allow) { try { _fastAllow.push(new RegExp(String(p), "i")); } catch (_) {} }
      return { ok: true, fastClick: _fastClickOn, patterns: _fastAllow.length };
    }
    case "setFocusMode": {
      // steal:false (default) = no-steal: drive a visible-but-unfocused tab without raising its
      // window (relies on focus emulation). steal:true = legacy, raise the window before input.
      if (params.focusPolicy === "never" || params.focusPolicy === "allow") { _focusPolicyNever = params.focusPolicy === "never"; if (_focusPolicyNever) _noFocusSteal = true; }
      if (params.steal != null && !(params.steal === true && _focusPolicyNever)) _noFocusSteal = !params.steal;
      return { ok: true, noFocusSteal: _noFocusSteal, focusPolicy: _focusPolicyNever ? "never" : "allow" };
    }
    // ── Responsive QA: override the tab's viewport (per-tab, via the debugger target) ──────────
    // setViewport → CDP Emulation.setDeviceMetricsOverride (drive a responsive matrix 360/768/1280).
    // Only affects THIS tab (its own debugger session). clearViewport restores the real size. (Phase D)
    case "emulateViewport": {
      // B2 typed, firewall-gated, receipted responsive-QA capability. Routes the
      // ONE shared viewport helper — no second engine.
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, () => applyViewportOverride(params.tabId, params, { sessionId: params.sessionId }));
    }
    case "setViewport": {
      // Legacy alias — same shared helper, backward-compatible return shape.
      return await applyViewportOverride(params.tabId, params, { sessionId: params.sessionId });
    }
    case "rotate": {
      return await rotateViewport(params.tabId, params.to != null ? params.to : params.orientation, { sessionId: params.sessionId });
    }
    case "clearViewport": {
      return await clearViewportOverride(params.tabId);
    }
    // ── R1a: forced environment states, isolated-world sensors, frame window, paint snapshot ──
    // Firewall-gated and receipted through CRITICAL_RPC_METHODS (except the observe reads); the
    // receipt carries env.conditions. The logic is env-controller.js.
    case "env.set": return await _envRun(params.tabId, "apply", params);
    case "env.get": return await _envRun(params.tabId, "get", params);
    case "env.release": return await _envRun(params.tabId, "release", params);
    case "env.reset": {
      if (typeof params.tabId !== "number" && params.sessionId) return { ok: true, ...(await _envEndSession(params.sessionId, "reset")) };
      return await _envRun(params.tabId, "reset", { ...params, readback: true });
    }
    case "sensors.start": return await _envRun(params.tabId, "sensorsStart", params);
    case "sensors.read": return await _envRun(params.tabId, "sensorsRead", params);
    case "sensors.stop": return await _envRun(params.tabId, "sensorsStop", params);
    case "frames.start": return await _envRun(params.tabId, "framesStart", params);
    case "frames.mark": return await _envRun(params.tabId, "framesMark", params);
    case "frames.stop": return await _envRun(params.tabId, "framesStop", params);
    case "frames.trial": return await _envTrial(params.tabId, params);
    case "paintSnapshot": return await _envRun(params.tabId, "paintSnapshot", params);
    case "visualDiff": {
      // B2 measurement primitive. resolveScreenshotInput accepts a B0 evidence ref
      // or an inline dataUrl; an omitted current captures the controlled tab once.
      // Core returns measurements only — no verdict, no macro policy.
      const baseline = await resolveScreenshotInput(params.tabId, params.baseline, { captureIfMissing: false, maskMode: params.maskMode, mask: params.mask });
      const current = await resolveScreenshotInput(params.tabId, params.current, { captureIfMissing: true, maskMode: params.maskMode, mask: params.mask });
      return await computeVisualDiff(baseline, current, params.threshold);
    }
    case "correlateRun": {
      // Observe-only typed label handle: echoes the sanitized taskId/variant/revision
      // axis. It never persists or evaluates anything.
      const correlation = DragonRedaction.normaliseRunCorrelation(params);
      return { correlation };
    }
    case "trustedType": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedType(params.tabId, params.text, params), { trustedType: { selector: params.selector || null, clear: !!params.clear }, ...(params.fidelity != null ? { fidelity: params.fidelity } : {}) }); }
    case "pressKey": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => trustedKey(params.tabId, params.key, params.modifiers)); }
    case "detectObstacles": return await detectObstacles(params.tabId);
    case "dismissObstacle": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => dismissObstacle(params.tabId, params)); }
    case "handleDialog": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => handleDialog(params.tabId)); }
    case "getDialog": return { dialog: _pendingDialog(params.tabId) };

    // ── v3 Phase 2 (vision) + Phase 3 (observability) ─────────────────────
    case "snapshot": return await pageSnapshot(params.tabId, params);
    case "elementTree":
    case "a11yTree": {
      // elementTree is canonical; a11yTree is the deprecated v1.5 alias, routed intact.
      if (method === "elementTree") return await elementTree(params.tabId, params);
      if (method === "a11yTree") return await a11yTree(params.tabId, params);
      return await elementTree(params.tabId, params);
    }
    case "resolveRef": return await resolveRef(params.tabId, params.ref, params);
    case "screenshotMarks": return await screenshotMarks(params.tabId, params);
    case "elementAtPoint": return await elementAtPoint(params.tabId, params.x, params.y);
    case "getConsole": return getConsole(params.tabId, params);
    case "getNetwork": return getNetwork(params.tabId, params);
    case "getFailedRequests": return getFailedRequests(params.tabId, params);
    case "getPageErrors": return getPageErrors(params.tabId, params);
    case "settle": return await settle(params.tabId, params);
    case "domHash": return await settledDomState(params.tabId, params);
    case "waitForNetworkIdle": return await settle(params.tabId, params);
    case "waitForSelector": return await _waitForSelector(params.tabId, params);
    case "waitForText": return await _waitForText(params.tabId, params);
    case "waitForState": return await _waitForState(params.tabId, params);
    case "sleepBounded": return await _sleepBounded(params.tabId, params);
    case "awaitDownload": {
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      return await withReceipt(method, params, async () => {
        try { return await awaitDownload(params.tabId, params); }
        catch (error) {
          return { ok: false, code: error && error.code || "DOWNLOAD_FAILED", error: String(error && error.message || error) };
        }
      });
    }

    // ── QA primitives (high-level GUI automation) ──────────────────────────
    case "clickText": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => qaClickText(params.tabId, params)); }
    case "fillField": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => qaFillField(params.tabId, params)); }
    case "selectOption": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => qaSelectOption(params.tabId, params)); }
    case "menuSelect": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => qaMenuSelect(params.tabId, params)); }
    case "readForm": return await qaReadForm(params.tabId, params);
    case "actAndWait": { const firewall = checkFirewall(firewallCtx(method, params, null, "A")); if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now()); return await withReceipt(method, params, () => qaActAndWait(params.tabId, params)); }
    case "do": return await qaDo(params.tabId, params);
    case "perceive": return { snapshot: await pageSnapshot(params.tabId, params), form: params.form ? await qaReadForm(params.tabId, {}) : undefined };

    // ── B1b Fast Page Intel — observe-only semantic scan + same-origin BFS ────
    case "scanPage": return await scanPage(params.tabId, params);
    case "scanSite": return await scanSite(params.tabId, params);

    // ── uploadFile — bridge-validated absolute files via DOM.setFileInputFiles ──
    case "uploadFile": {
      await p0SecurityReady;
      const firewall = checkFirewall(firewallCtx(method, params, null, "A"));
      if (!firewall.allow) return await firewallDenied(firewall, method, params, null, Date.now());
      const startedAt = Date.now();
      const { tabId, selector, path } = params;
      const waiting = _pendingChooser[tabId] || _fileChoosers[tabId] || null;
      const chooser = !selector && waiting && Date.now() - waiting.t < FILE_CHOOSER_PENDING_MS ? waiting : null;
      if (!selector && !chooser) throw new Error("uploadFile: selector is required (or first click the control that opens a file chooser)");
      if (!path) throw new Error("uploadFile: path is required");
      // The Node bridge has already resolved every handle/path through the upload
      // allowlist. The MV3 worker deliberately accepts only that resolved `path`.
      const files = Array.isArray(path) ? path : [path];
      if (files.length === 0) throw new Error("uploadFile: path must be non-empty");
      if (chooser) {
        await ensureDbg(tabId);
        // 1.6.11: the chooser a Dragon click opened (and intercepted) takes the files directly.
        if (chooser.mode === "selectSingle" && files.length > 1) return { ok: false, code: "FILE_CHOOSER_SINGLE", hint: "the waiting chooser takes one file", receipt: await makeReceipt(method, params, null, startedAt, "allow", false) };
        await _cmd(tabId, "DOM.setFileInputFiles", { files, backendNodeId: chooser.backendNodeId });
        delete _pendingChooser[tabId]; delete _fileChoosers[tabId];
        _bumpDbg(tabId);
        return { ok: true, fileChooser: { mode: chooser.mode, filled: files.length }, receipt: await makeReceipt(method, params, null, startedAt, "allow", true) };
      }

      await ensureDbg(tabId);

      // Enable DOM domain (idempotent — safe to call even if already enabled).
      await _cmd(tabId, "DOM.enable");

      // Get document root node.
      const docResult = await _cmd(tabId, "DOM.getDocument", { depth: -1 });
      const rootNodeId = docResult && docResult.root && docResult.root.nodeId;
      if (!rootNodeId) throw new Error("uploadFile: could not obtain DOM root nodeId");

      // Resolve the file input element.
      const queryResult = await _cmd(tabId, "DOM.querySelector", {
        nodeId: rootNodeId,
        selector: String(selector),
      });
      const nodeId = queryResult && queryResult.nodeId;
      if (!nodeId) throw new Error(`uploadFile: file input not found: ${selector}`);

      // Set files — the canonical debugger way (bypasses OS file-picker).
      await _cmd(tabId, "DOM.setFileInputFiles", { nodeId, files });

      _bumpDbg(tabId);
      return { ok: true, receipt: await makeReceipt(method, params, null, startedAt, "allow", true) };
    }

    // ── screen recording (internal — driven by the bridge's startRecording/stopRecording) ──
    case "_recStart": {
      const { recId, tabId } = params;
      if (typeof tabId !== "number") throw new Error("_recStart: tabId required");
      // R1a: a frame window owns this tab's mask and screencast until frames.stop.
      if (typeof _envCtl !== "undefined" && _envCtl[tabId] && _envCtl[tabId].framesOpen()) {
        const busy = new Error("REC_BUSY_FRAMES: a frame window is open on this tab; frames.stop it first"); busy.code = "REC_BUSY_FRAMES"; throw busy;
      }
      await ensureDbg(tabId);
      // ── Aspect/size: record STRAIGHT at the target shape (CASE 2026-07-14). setViewport
      // (Emulation.setDeviceMetricsOverride) overrides the RENDERED viewport; surface capture then
      // returns that exact visible shape without pinning recording to document origin after scroll.
      const REC_ASPECTS = { "1:1": [1080, 1080], "9:16": [1080, 1920], "16:9": [1920, 1080], "4:5": [1080, 1350] };
      let tw = 0, th = 0, viewportSetByRec = false;
      if (params.aspect && REC_ASPECTS[params.aspect]) { tw = REC_ASPECTS[params.aspect][0]; th = REC_ASPECTS[params.aspect][1]; }
      if (Number(params.width) > 0 && Number(params.height) > 0) { tw = Math.round(Number(params.width)); th = Math.round(Number(params.height)); }
      if (tw && th) {
        const dsf = Number(params.deviceScaleFactor) || 1; // 1 = footage exactly tw×th; 2 = retina-crisp
        try { await _cmd(tabId, "Emulation.setDeviceMetricsOverride", { width: tw, height: th, deviceScaleFactor: dsf, mobile: params.mobile === true }); viewportSetByRec = true; }
        catch (cause) {
          try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch {}
          const error = new Error("REC_VIEWPORT_SETUP_FAILED: requested recording viewport could not be applied");
          error.code = "REC_VIEWPORT_SETUP_FAILED"; throw error;
        }
      }
      // Anti-throttle: force "active" lifecycle so a background/occluded session window still renders.
      try { await _cmd(tabId, "Page.setWebLifecycleState", { state: "active" }); } catch {}
      // CSS viewport (== Input.dispatchMouseEvent space) — read AFTER any override so it reflects the target.
      let vw = tw || 1280, vh = th || 800;
      try {
        const inj = await chrome.scripting.executeScript({ target: { tabId }, func: () => ({ w: window.innerWidth, h: window.innerHeight }) });
        if (inj && inj[0] && inj[0].result) { vw = inj[0].result.w; vh = inj[0].result.h; }
      } catch {}
      const quality = typeof params.quality === "number" ? params.quality : 70;
      const rawMask = params && typeof params === "object" ? (params.maskMode !== undefined ? params.maskMode : params.mask) : undefined;
      const maskMode = rawMask === false || rawMask === "off" ? "off" : (rawMask === "secrets" ? "secrets" : "strict");
      const maskRequired = maskMode !== "off";
      const r = _rec[tabId] = { recId, startedAt: Date.now(), seq: 0, timer: null, hbTimer: null, vw, vh, tw, th, dsf: Number(params.deviceScaleFactor) || 1, mobile: params.mobile === true,
        busy: false, screencastOn: false, viewportSetByRec, lastFrameAt: 0,
        maskMode, maskRequired,
        // 1.6.11 revealTestData (opt-in): PII controls holding test data stay visible. The values
        // Dragon typed live here, in memory only, and die with the recording.
        revealTestData: params.revealTestData === true ? { values: [] } : null,
        // R1f: evidence-sized frames (startRecording {maxWidth} or {evidence:true} ≈ 960 px).
        maxWidth: Number(params.maxWidth) > 0 ? Math.round(Number(params.maxWidth)) : null, scaledFrames: 0,
        captureAttempts: 0, captureErrors: 0, pushAttempts: 0, pushErrors: 0, lastCaptureError: null, lastPushError: null };
      const s = _dbg[tabId]; if (s) clearTimeout(s.idleTimer); // don't idle-detach mid-recording
      if (maskRequired) {
        // C2 — the mask goes up BEFORE the first frame and stays up for the whole
        // recording (the in-page layer re-syncs itself as the page moves). Every pushed
        // frame carries the attestation; without it the bridge refuses to write it.
        let privacy;
        try { privacy = await installPrivacyMasks(tabId, { maskMode }); }
        catch (error) {
          delete _rec[tabId];
          if (viewportSetByRec) { try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch {} }
          try { await removePrivacyMasks(tabId); } catch {}
          throw error;
        }
        // C2 — refuse recording before the first frame when the mask is not attested.
        if (!privacy.privacyMasked) {
          delete _rec[tabId];
          if (viewportSetByRec) { try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch {} }
          await removePrivacyMasks(tabId);
          const e = new Error('C2_MASK_FAILED: mask not attested; recording refused');
          e.code = 'C2_MASK_FAILED';
          throw e;
        }
        r.privacyMasked = privacy.privacyMasked;
        r.maskedRects = privacy.maskedRects;
        r.lastMaskDocumentId = privacy.documentId || null;
      } else {
        r.privacyMasked = false;
        r.maskedRects = [];
        r.lastMaskDocumentId = null;
      }
      // grab() = a single frame from the CURRENT compositor surface. With an explicit size the
      // emulated surface is already tw×th, so an explicit (0,0) document clip is both unnecessary
      // and wrong after scroll: it keeps recording the top of the document while input/masks use
      // viewport coordinates. This also avoids racing a separately-read scrollY against capture.
      const grab = async (required = false) => {
        const rec = _rec[tabId]; if (!rec || rec.busy || rec.stopped || rec.maskNavigating) return false; rec.busy = true; rec.captureAttempts++;
        const lease = beginRecordingMaskUse(tabId);
        // The document this frame starts from. A navigation proof compares against this
        // snapshot, never the live field the mask restore rewrites mid-proof.
        const attestedAtGrabStart = rec.lastMaskDocumentId || null;
        try {
          await ensureDbg(tabId);
          if (rec.maskNavigating || rec.navigationGeneration !== lease.generation) {
            recordRecordingNavigationSkip(rec, 'before-shutter'); return false;
          }
          const recMasked = rec.maskRequired !== false;
          let live = recMasked ? await attestPrivacyMasks(tabId, { hold: true }) : { privacyMasked: false, maskedRects: [] };
          if (recMasked && !live.privacyMasked) {
            let tabStatus = 'unknown';
            try { tabStatus = (await chrome.tabs.get(tabId)).status || 'unknown'; } catch {}
            // Every failure reason gets the same browser-proven navigation check: a new
            // document reports mask-missing as readily as a torn-down one reports an
            // injection error. The frame is dropped either way.
            const proof = await recordingNavigationProof(rec, lease, attestedAtGrabStart, live);
            if (proof) {
              recordRecordingNavigationSkip(rec, proof === 'document' ? 'document-changed' : 'attestation-loading'); return false;
            }
            recordPrivacyMaskFailure(rec, live.maskError);
            const diagnostic = ['frame-removed', 'target-closed', 'page-inaccessible', 'context-invalidated', 'script-timeout', 'other'].includes(live.maskDiagnostic)
              ? live.maskDiagnostic : (PRIVACY_MASK_FAILURE_REASONS.has(live.maskError) ? live.maskError : 'injection-error');
            const documentId = /^[0-9a-f-]{8,}$/i.test(String(attestedAtGrabStart || ''))
              ? String(attestedAtGrabStart).slice(0, 8) : 'none';
            const error = new Error('C2_MASK_FAILED: live mask attestation failed t=' + (Date.now() - rec.startedAt) +
              'ms status=' + tabStatus + ' gen=' + (rec.navigationGeneration || 0) + '/' + (lease.generation || 0) +
              ' doc=' + documentId + ' cause=' + diagnostic);
            error.code = 'C2_MASK_FAILED'; throw error;
          }
          // Only a frame that is still in its starting navigation generation may move the
          // attested document forward; a late answer from the old document must never
          // overwrite the new document the mask restore attested in the meantime.
          if (recMasked && !rec.maskNavigating && rec.navigationGeneration === lease.generation) {
            rec.lastMaskDocumentId = live.documentId || rec.lastMaskDocumentId || null;
          }
          const shotParams = { format: "jpeg", quality, fromSurface: true, captureBeyondViewport: false };
          let shot;
          try { shot = await recorderShutter(tabId, shotParams, rec, lease); }
          catch (error) {
            const message = String((error && error.message) || error);
            const staleDetach = DragonCaptureRetry.isStaleDetachError(message);
            const shutterTimeout = message === 'Page.captureScreenshot timed out 5000ms';
            if (!staleDetach && !shutterTimeout) throw error;
            let tabStatus = 'unknown';
            try { tabStatus = (await chrome.tabs.get(tabId)).status || 'unknown'; } catch {}
            const loading = rec.maskNavigating || rec.navigationGeneration !== lease.generation;
            if (loading) { recordRecordingNavigationSkip(rec, shutterTimeout ? 'shutter-timeout-loading' : 'stale-detach-loading'); return false; }
            if (!staleDetach) throw error;
            await _resetTab(tabId);
            if (rec.maskNavigating || rec.navigationGeneration !== lease.generation) {
              recordRecordingNavigationSkip(rec, 'stale-detach-navigation'); return false;
            }
            if (recMasked) {
              const attestedBeforeReattach = live.documentId || attestedAtGrabStart;
              live = await attestPrivacyMasks(tabId, { hold: true });
              if (!live.privacyMasked) {
                const proof = await recordingNavigationProof(rec, lease, attestedBeforeReattach, live);
                if (proof) {
                  recordRecordingNavigationSkip(rec, proof === 'document' ? 'document-changed' : 'stale-detach-navigation'); return false;
                }
                recordPrivacyMaskFailure(rec, live.maskError);
                const retryError = new Error('C2_MASK_FAILED: mask unavailable after debugger reattach'); retryError.code = 'C2_MASK_FAILED'; throw retryError;
              }
            }
            shot = await recorderShutter(tabId, shotParams, rec, lease);
          }
          if (shot === REC_SHUTTER_ABANDONED) { recordRecordingNavigationSkip(rec, 'during-shutter'); return false; }
          if (!shot || !shot.data) {
            const error = new Error("REC_FRAME_CAPTURE_EMPTY: capture returned no bytes"); error.code = "REC_FRAME_CAPTURE_EMPTY"; throw error;
          }
          if (rec.maskNavigating || rec.navigationGeneration !== lease.generation) {
            recordRecordingNavigationSkip(rec, 'during-shutter'); return false;
          }
          if (recMasked) {
            const after = await attestPrivacyMasks(tabId, { verifyOnly: true, expect: live });
            // An intact mask that missed a control which moved under the shutter: those
            // bytes are dropped, and nothing was tampered with.
            if (!after.privacyMasked && after.maskError === 'mask-moved' && (!live.documentId || after.documentId === live.documentId)) {
              recordRecordingNavigationSkip(rec, 'mask-moved'); return false;
            }
            if (!after.privacyMasked || (live.documentId && after.documentId !== live.documentId)) {
              // The shutter's bytes are dropped in every branch here. A commit that
              // landed during the shutter (new documentId, or the generation bump that
              // trails it) is a navigation gap; the same document losing its mask is not.
              const proof = await recordingNavigationProof(rec, lease, live.documentId, after);
              if (proof) {
                recordRecordingNavigationSkip(rec, proof === 'document' ? 'document-changed' : 'after-shutter'); return false;
              }
              recordPrivacyMaskFailure(rec, after.maskError || 'mask-missing');
              const error = new Error('C2_MASK_FAILED: mask or document changed during frame capture'); error.code = 'C2_MASK_FAILED'; throw error;
            }
            if (rec.maskNavigating || rec.navigationGeneration !== lease.generation) {
              recordRecordingNavigationSkip(rec, 'after-shutter'); return false;
            }
            // The frame's own bytes: every box attested across the shutter must be mask black
            // in this very image. With nothing of the page's in the top layer and no view
            // transition on screen, a box that did not paint is a privacy failure; with one, the
            // page's own content may sit above an intact mask, so the frame is only dropped.
            const render = await maskRenderCheck(shot.data, "image/jpeg", after.renderGeometry, quality);
            if (!render.ok) {
              if (render.reason === "mask-not-rendered" && !render.overlap) {
                recordPrivacyMaskFailure(rec, "mask-not-rendered");
                const error = new Error("C2_MASK_FAILED: mask did not render in the captured frame (box " + render.box + ", " +
                  render.outliers + "/" + render.pixels + " px)");
                error.code = "C2_MASK_FAILED"; throw error;
              }
              recordRecordingNavigationSkip(rec, render.reason === "mask-not-rendered" ? "top-layer-overlap" : "render-unverified");
              return false;
            }
          }
          // R1f: shrunk only now, after this very byte passed the mask render check.
          let frameData = shot.data;
          if (rec.maxWidth) { try { const small = await shrinkImage(shot.data, "image/jpeg", rec.maxWidth, "image/jpeg", quality); if (small) { frameData = small.base64; rec.scaledFrames++; } } catch (_) {} }
          if (_rec[tabId] === rec && !rec.stopped) {
            rec.pushAttempts++;
            const pushed = _wsPush({ type: "recFrame", recId: rec.recId, seq: rec.seq, t: Date.now() - rec.startedAt,
              data: frameData, privacyMasked: recMasked, maskMode: rec.maskMode || (recMasked ? "strict" : "off"),
              ...(rec.seq === 0 || (live.maskedRects && live.maskedRects.length) ? { maskedRects: live.maskedRects || [] } : {}),
              meta: rec.seq === 0 ? { deviceWidth: rec.vw, deviceHeight: rec.vh } : undefined });
            if (!pushed || pushed.ok !== true) {
              rec.pushErrors++;
              rec.lastPushError = String((pushed && pushed.error) || "recording frame push failed").slice(0, 160);
              const error = new Error("REC_FRAME_PUSH_FAILED: " + rec.lastPushError); error.code = "REC_FRAME_PUSH_FAILED"; throw error;
            }
            rec.seq++; rec.lastFrameAt = Date.now();
          }
          return true;
        } catch (error) {
          rec.captureErrors++;
          rec.lastCaptureError = String((error && error.message) || error).slice(0, 160);
          if (required) throw error;
          return false;
        } finally { rec.busy = false; lease.release(); }
      };
      // MIN-FPS FLOOR (CASE 2026-07-14): a heartbeat fires grab() whenever no frame arrived within the floor
      // interval → guarantees ~minFps even on a STATIC / off-screen page (fixes the SQM ~0.2fps case).
      // C2 deliberately does NOT use unsolicited Page.screencastFrame bytes. Chrome can queue the first
      // screencast frame before the newly-installed DOM mask has reached the compositor; a later DOM
      // attestation cannot prove what was in that already-produced byte. Every persisted frame therefore
      // comes from grab(): attest the live mask first, then issue Page.captureScreenshot for that byte.
      const minFps = Math.min(Math.max(Number(params.minFps) || 20, 2), 30);
      const floorMs = Math.round(1000 / minFps);
      try {
        // Guarantee a delivered frame at t≈0. A first shutter that was only dropped (a control moving
        // under it, a document transition, page content over a box) is taken again for about a second;
        // an error still fails the start at once.
        for (let attempt = 0; attempt < REC_INITIAL_FRAME_ATTEMPTS && r.seq < 1 && _rec[tabId] === r; attempt++) {
          if (attempt) await _nap(REC_INITIAL_FRAME_RETRY_MS);
          await grab(true);
        }
        if (r.seq < 1) {
          const error = new Error("REC_INITIAL_FRAME_FAILED: first frame was not delivered"); error.code = "REC_INITIAL_FRAME_FAILED"; throw error;
        }
        r.hbTimer = setInterval(() => {
          const rec = _rec[tabId]; if (!rec) return;
          if (Date.now() - rec.lastFrameAt >= floorMs) grab();
        }, floorMs);
      } catch (startErr) {
        // A failed start must not leave the page wearing Dragon's mask.
        delete _rec[tabId];
        if (viewportSetByRec) { try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); } catch {} }
        if (maskRequired) await removePrivacyMasks(tabId);
        throw startErr;
      }
      return { ok: true, recId, tabId, minFps,
        mode: viewportSetByRec ? "surface-fixed" : "screenshot",
        privacyMasked: r.privacyMasked, maskMode, maskedRects: r.maskedRects,
        viewport: { deviceWidth: vw, deviceHeight: vh }, aspect: params.aspect || (viewportSetByRec ? (tw + "x" + th) : null) };
    }

    case "_recStop": {
      // A stop names its recording (recId) when the bridge knows it. The live recorder
      // of that recording is stopped once: concurrent stops share one promise, and a
      // repeated stop after it ended (a bridge retry whose first answer was lost) gets
      // the first verdict instead of an empty recorder's zeros. A stop never touches
      // another recording that is live on the same tab.
      const { tabId } = params;
      const recId = params.recId == null ? null : String(params.recId);
      const live = _rec[tabId];
      if (live && (!recId || String(live.recId) === recId)) {
        if (!live.stopPromise) live.stopPromise = _recStopRecorder(tabId, live);
        return await live.stopPromise;
      }
      if (recId && _recStopped.has(recId)) return await _recStopRepeated(tabId, recId, live);
      if (live) {
        return { ...REC_STOP_EMPTY_TELEMETRY(), unknownRecording: true,
          cleanup: { capturesStopped: false, masksRemoved: false, errors: [], ok: false,
            error: "another recording is live on this tab; it was left running" } };
      }
      const orphan = await _recStopRecorder(tabId, null);
      return recId ? { ...orphan, unknownRecording: true } : orphan;
    }

    default:
      throw new Error(`Unknown method: ${method}`);
  }
}

// Stop telemetry of recently stopped recorders, by recId (bounded). Kept so a repeated
// stop is answered with the first verdict; the page-cleanup facts ride along privately
// so a repeated stop can finish a cleanup the first one could not.
const _recStopped = new Map();
const REC_STOPPED_KEEP = 32;
function REC_STOP_EMPTY_TELEMETRY() {
  return { ok: true, frames: 0, maskFailures: 0, maskFailureReasons: {}, captureAttempts: 0, captureErrors: 0, pushAttempts: 0, pushErrors: 0,
    navigationSkips: 0, navigationSkipReasons: {}, lastCaptureError: null, lastPushError: null };
}
function _rememberRecStop(recId, result, page, rec, done) {
  if (recId == null) return;
  _recStopped.delete(recId);
  _recStopped.set(recId, { result, page, rec: done ? null : rec, done: done === true });
  while (_recStopped.size > REC_STOPPED_KEEP) _recStopped.delete(_recStopped.keys().next().value);
}
async function _recStopRepeated(tabId, recId, live) {
  let entry = _recStopped.get(recId);
  // The first stop of this recording is still restoring the page: share its outcome
  // (bounded, so a wedged cleanup cannot hold the retry hostage).
  if (!entry.done && entry.rec && entry.rec.stopPromise) {
    const settled = await Promise.race([entry.rec.stopPromise, _nap(5000).then(() => null)]);
    if (settled) return { ...settled, repeated: true };
    entry = _recStopped.get(recId) || entry;
  }
  const prior = entry.result;
  // The first stop restored the page, or another recording now owns this tab's masks:
  // answer with the first verdict and change nothing.
  if ((prior.cleanup && prior.cleanup.ok === true) || live) return { ...prior, repeated: true };
  const cleanup = await _recPageCleanup(tabId, entry.page);
  const result = { ...prior, cleanup };
  _rememberRecStop(recId, result, entry.page, null, true);
  return { ...result, repeated: true };
}
async function _recPageCleanup(tabId, page) {
  const cleanup = { capturesStopped: true, masksRemoved: false, errors: [] };
  if (page && page.screencastOn) {
    try { await _cmd(tabId, "Page.stopScreencast"); }
    catch (e) { cleanup.errors.push("stopScreencast: " + String((e && e.message) || e).slice(0, 80)); }
  }
  if (page && page.viewportSetByRec) {
    try { await _cmd(tabId, "Emulation.clearDeviceMetricsOverride"); }
    catch (e) { cleanup.errors.push("clearDeviceMetricsOverride: " + String((e && e.message) || e).slice(0, 80)); }
  }
  // C2 — stop restores the page when a mask was installed; unmasked recordings installed none.
  if (page && page.maskRequired === false) {
    cleanup.masksRemoved = true;
  } else {
    const removal = await removePrivacyMasks(tabId);
    cleanup.masksRemoved = removal.removed === true;
    if (!cleanup.masksRemoved) cleanup.errors.push("removePrivacyMasks: " + (removal.error || "not confirmed"));
  }
  _bumpDbg(tabId); // restore normal idle-detach lifecycle
  return { capturesStopped: cleanup.capturesStopped, masksRemoved: cleanup.masksRemoved,
    errors: cleanup.errors, ok: cleanup.masksRemoved && cleanup.errors.length === 0,
    error: cleanup.errors.length ? cleanup.errors.join("; ").slice(0, 200) : null };
}
async function _recStopRecorder(tabId, r) {
  // C2 — capture stops FIRST and unconditionally. `stopped` plus dropping the
  // record makes every in-flight grab/screencast callback a no-op, so nothing
  // can push another frame even if mask removal below fails.
  let telemetry = REC_STOP_EMPTY_TELEMETRY(), page = null;
  if (r) {
    r.stopped = true;
    if (r.timer) clearInterval(r.timer);
    if (r.hbTimer) clearInterval(r.hbTimer);
    if (r.maskWork) await r.maskWork;
    if (r.maskUsers) await new Promise((resolve) => (r.maskWaiters ||= []).push(resolve));
    if (_rec[tabId] === r) delete _rec[tabId];
    if (r.maskNavigating) {
      if (r.maskReadyForNewDocument) {
        if (r.maskNavigationFailure !== 'overlay') {
          r.captureErrors++;
          r.lastCaptureError = 'REC_NAVIGATION_RESTORE_INTERRUPTED';
        }
      } else {
        // Stopped inside a proven navigation, before the new document was masked.
        // grab() refuses every shutter while maskNavigating, so no byte of that
        // document exists: a short gap (a click that navigates, then stop) is a
        // navigation skip, not a mask failure. A navigation that never completed
        // froze the recording for longer than any QA step; that fails closed.
        const suspendedMs = Date.now() - (r.maskNavigatingSince || Date.now());
        if (suspendedMs <= RECORDING_STOP_NAVIGATION_MAX_MS) recordRecordingNavigationSkip(r, 'stop-during-navigation');
        else {
          r.captureErrors = (r.captureErrors || 0) + 1;
          r.lastCaptureError = 'REC_NAVIGATION_STALLED: frames suspended ' + suspendedMs + 'ms by a navigation that never completed';
        }
      }
    }
    telemetry = { ok: true, frames: r.seq, maskFailures: r.maskFailures || 0, maskFailureReasons: r.maskFailureReasons || {},
      captureAttempts: r.captureAttempts || 0, captureErrors: r.captureErrors || 0, pushAttempts: r.pushAttempts || 0, pushErrors: r.pushErrors || 0,
      navigationSkips: r.navigationSkips || 0, navigationSkipReasons: r.navigationSkipReasons || {},
      lastCaptureError: r.lastCaptureError || null, lastPushError: r.lastPushError || null };
    page = { screencastOn: !!r.screencastOn, viewportSetByRec: !!r.viewportSetByRec, maskRequired: r.maskRequired !== false };
    // The verdict exists from here on: a retry that arrives while the page cleanup
    // below is still running (or after it hung) gets it, and finishes the cleanup.
    _rememberRecStop(String(r.recId), { ...telemetry, cleanup: { capturesStopped: true, masksRemoved: false, errors: [], ok: false,
      error: "page cleanup did not finish" } }, page, r, false);
  }
  const cleanup = await _recPageCleanup(tabId, page);
  const result = { ...telemetry, cleanup };
  if (r) _rememberRecStop(String(r.recId), result, page, null, true);
  return result;
}
