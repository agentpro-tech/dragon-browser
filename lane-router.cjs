// Dragon Browser — Lane B router (bridge-side, CommonJS, zero-dep)
// ----------------------------------------------------------------------------
// Decides whether an /rpc call goes to Lane A (extension, normal pages) or
// Lane B (host-owned CDP Chrome: restricted surfaces / silent / no-focus-steal).
// Restricted surfaces (chrome://, web store) CANNOT be scripted by the extension
// at all — those MUST go to Lane B. `silent:true` / `lane:"B"` also force Lane B.
//
// Lane B Chrome is launched with anti-occlusion flags so input works while the
// window is unfocused -> NO _foreground() -> the user's focus is never stolen.
// Persistent within the bridge process; idle/max-runtime kill-switch; 127.0.0.1.
// Zero-dep: Node built-in global WebSocket + fetch + child_process.
// ----------------------------------------------------------------------------
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { containedPath } = require("./capabilities.cjs");
const { checkFirewall, CRITICAL_RPC_METHODS, resolvePolicy, classifyModality, policyRef, policyAuditEvent } = require("./firewall.cjs");
const { createReceipt } = require("./receipt.cjs");
const { makeEvidence } = require("./evidence.cjs");
const challengeCore = require("./extension/challenge-core.js");
const dangerCore = require("./danger-core.cjs");
const taxonomy = require("./taxonomy.cjs");
const EXT_VERSION = require("./extension/manifest.json").version;

let experience = null; try { experience = require("./experience.cjs"); } catch {}   // P5b auto-capture/retrieve
const ROOT = process.env.DRAGON_LANEB_ROOT || path.join(os.homedir(), ".dragon", "lane-b");
const OUT_DIR = process.env.DRAGON_OUT_DIR || path.join(os.homedir(), ".dragon", "out");
const PROFILE = path.join(ROOT, "profile-bridge");
const CHROME = process.env.DRAGON_CHROME ||
  (process.platform === "linux"
    ? (fs.existsSync("/usr/bin/chromium") ? "/usr/bin/chromium" : "/usr/bin/google-chrome")
    : "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
// 1.9.1: Lane B runs headless (Chrome's new headless) unless DRAGON_LANEB_HEADLESS=0. A visible Lane B
// launched a second Chrome that macOS brought to the front (consult 19/11). {method:'show'} still opens a
// visible window when a person must sign in.
const HEADLESS = process.env.DRAGON_LANEB_HEADLESS !== "0";
const MAX_RUNTIME_MS = Number(process.env.DRAGON_LANEB_MAX_MS) || 15 * 60 * 1000;   // P4 config knob
const IDLE_MS = Number(process.env.DRAGON_LANEB_IDLE_MS) || 3 * 60 * 1000;          // P4 config knob
const AUDIT = path.join(ROOT, "audit.log");                                          // P4 human-readable audit
const LANE_B_ENV = Object.freeze({ viewport: null, build: Object.freeze({ extVersion: EXT_VERSION, gitSha: null }) });
const LANE_B_NO_EVIDENCE = Object.freeze({ evidenceUnavailable: true, noEvidence: "LANE_B_NO_EVIDENCE" });
function audit(line) { try { fs.appendFileSync(AUDIT, new Date().toISOString() + " " + line + "\n"); } catch {} }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── routing decision ─────────────────────────────────────────────────────────
function isRestrictedSurface(url) {
  if (!url) return false;
  const u = String(url).toLowerCase();
  if (u.startsWith("chrome://") || u.startsWith("edge://") || u.startsWith("about:")) return true;
  if (u.includes("chrome.google.com/webstore")) return true;
  if (u.includes("chromewebstore.google.com")) return true;
  return false;
}
function firstGotoUrl(steps) {
  if (!Array.isArray(steps)) return null;
  for (const s of steps) { if (s && (s.goto || s.navigate)) return s.goto || s.navigate; }
  return null;
}
// 1.12: "stay on Lane B" is per session (it was one flag for the whole bridge, so one agent on
// Lane B pulled another agent's url-less calls there).
const stickyByKey = new Map();
// browser-global queries belong to the real browser (Lane A) — never inherit Lane B stickiness
const GLOBAL_METHODS = new Set(["listTabs", "openTab", "closeTab", "switchTab", "activateTab", "setActiveTab", "getTabInfo", "newTab",
  "userTab", "showTab", "listWindows", "getFrontWindow", "positionWindow",   // 1.8 A2: about the user's own browser windows
  "session.create", "session.setPolicy", "session.getPolicy", "session.list", "session.acknowledge"]);
function decideLane(method, p) {
  p = p || {};
  const key = laneKey(p);
  if (p.lane === "A") { stickyByKey.delete(key); return "A"; }            // explicit override
  if (p.lane === "B" || p.silent === true) { remember(stickyByKey, key, true, 500); return "B"; }
  const url = p.url || firstGotoUrl(p.steps);
  if (url) {
    if (isRestrictedSurface(url)) { remember(stickyByKey, key, true, 500); return "B"; } // extension literally cannot
    stickyByKey.delete(key); return "A";                                 // explicit normal nav leaves Lane B
  }
  if (GLOBAL_METHODS.has(method) || String(method).startsWith("session.")) return "A"; // browser-global + session mgmt stay on Lane A
  if (stickyByKey.get(key) && S) return "B";                             // no-url page-op sticks to this session's Lane B
  return "A";                                                    // default = unchanged
}

// ── minimal CDP over built-in WebSocket ──────────────────────────────────────
class CDP {
  constructor(wsUrl) { this.wsUrl = wsUrl; this.i = 0; this.pend = new Map(); this.h = {}; }
  connect() { return new Promise((res, rej) => {
    this.ws = new WebSocket(this.wsUrl);
    this.ws.addEventListener("open", () => res());
    this.ws.addEventListener("error", () => rej(new Error("lane-b ws error")));
    this.ws.addEventListener("message", (ev) => { const m = JSON.parse(ev.data);
      if (m.id && this.pend.has(m.id)) { const { res, rej } = this.pend.get(m.id); this.pend.delete(m.id); m.error ? rej(new Error(JSON.stringify(m.error))) : res(m.result); }
      else if (m.method && this.h[m.method]) this.h[m.method](m.params); }); }); }
  on(ev, fn) { this.h[ev] = fn; }
  send(method, params = {}) { const id = ++this.i; return new Promise((res, rej) => {
    this.pend.set(id, { res, rej }); this.ws.send(JSON.stringify({ id, method, params }));
    setTimeout(() => { if (this.pend.has(id)) { this.pend.delete(id); rej(new Error("lane-b CDP timeout " + method)); } }, 12000); }); }
  close() { try { this.ws.close(); } catch {} }
}

// ── persistent Lane B controller ─────────────────────────────────────────────
// 1.12 (Lane B v2): one Chrome, one tab per session. Before, every agent shared the first page of
// the Lane B Chrome, so one agent's navigate replaced another's page; showing the window for a
// sign-in restarted Chrome under everyone; and the "stay on Lane B" flag was global, so one agent on
// Lane B pulled another agent's url-less calls there too. Now:
//   - a session (sessionId, else the MCP client's agent key `_agent`, else "default") gets its own
//     tab(s); calls run on that session's current tab; a tab of another session is refused;
//   - openTab / closeTab / listTabs / getTabInfo / switchTab / hide work on Lane B;
//   - calls on one tab are serialized; different tabs run side by side;
//   - tabs are cleaned up: idle tabs close, each session keeps at most MAX_TABS_PER_SESSION, the
//     whole Lane B at most MAX_TABS_TOTAL, session.close closes the session's tabs;
//   - {method:'show'} brings the caller's tab up for a person. A headless Lane B is relaunched
//     visible once (Chrome cannot show a headless window); every other session's tab is reopened at
//     its URL and that session is told on its next call (LANE_B_RELAUNCHED). Once visible, show and
//     hide only move windows; the window goes back down by itself when the page leaves the sign-in.
const MAX_TABS_PER_SESSION = Number(process.env.DRAGON_LANEB_MAX_TABS) || 4;
const MAX_TABS_TOTAL = Number(process.env.DRAGON_LANEB_MAX_TABS_TOTAL) || 12;
const TAB_IDLE_MS = Number(process.env.DRAGON_LANEB_TAB_IDLE_MS) || 5 * 60 * 1000;
const SHOWN_TAB_IDLE_MS = Number(process.env.DRAGON_LANEB_SHOWN_IDLE_MS) || 20 * 60 * 1000;
const JANITOR_MS = Number(process.env.DRAGON_LANEB_JANITOR_MS) || 30 * 1000;
const LOGIN_URL = /accounts\.google\.com|\/(?:signin|login)(?:[/?#]|$)|\/sorry(?:[/?#]|$)/i;
const TAB_METHODS = new Set(["openTab", "newTab", "closeTab", "listTabs", "getTabInfo", "switchTab", "activateTab", "hide", "laneBHide"]);

let S = null;          // { child, pid, port, browser, headless, startedAt, lastUsed }
let idleTimer = null;
const tabs = new Map();          // tabId -> { tabId, key, targetId, cdp, url, createdAt, lastUsed, busy, queue }
const currentByKey = new Map();  // key -> tabId
const notices = new Map();       // key -> notice for the session's next answer
let nextTabId = 0;
let visibleKey = null;           // the session whose window is up for a person
let launching = null;            // one launch at a time
let lifecycle = Promise.resolve(); // show/hide/relaunch run one at a time

function laneKey(p) {
  p = p || {};
  const s = p.session && typeof p.session === "object" ? p.session : null;
  const fromSession = s && s.sessionId && s.sessionId !== "default" ? s.sessionId : null;
  return String(p.sessionId || fromSession || p._agent || "default").slice(0, 120);
}
function remember(map, key, value, cap) {
  map.delete(key); map.set(key, value);
  while (map.size > cap) map.delete(map.keys().next().value);
}

async function fetchJson(port, p) { return (await fetch(`http://127.0.0.1:${port}${p}`)).json(); }
function appBundleOf(bin) { const i = String(bin).indexOf(".app/"); return i > 0 ? String(bin).slice(0, i + 4) : null; }
function pidOfProfile() {
  try {
    const out = require("node:child_process").spawnSync("pgrep", ["-f", "--user-data-dir=" + PROFILE], { encoding: "utf8" }).stdout || "";
    const pids = out.split(/\s+/).map(Number).filter((n) => n > 0);
    return pids.length ? Math.min(...pids) : null;
  } catch { return null; }
}
async function launch(headless = HEADLESS) {
  // Reclaim only this profile; isolated bridges must not stop another runtime.
  const profilePattern = PROFILE.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "([ /]|$)";
  try { require("node:child_process").spawnSync("pkill", ["-f", profilePattern]); } catch {}
  await sleep(300);
  fs.mkdirSync(PROFILE, { recursive: true });
  const port = 9700 + Math.floor(Math.random() * 280);
  const flags = [
    ...(process.platform === "linux" ? ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu"] : []),
    `--user-data-dir=${PROFILE}`, `--remote-debugging-port=${port}`, "--remote-debugging-address=127.0.0.1",
    "--no-first-run", "--no-default-browser-check", "--disable-popup-blocking",
    "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
    "--disable-features=CalculateNativeWinOcclusion", "--disable-background-timer-throttling", "about:blank",
  ];
  let child = null; let pid = null; let spawnErr = null;
  const bundle = process.platform === "darwin" ? appBundleOf(CHROME) : null;
  if (headless) {
    flags.unshift("--headless=new");
    child = spawn(CHROME, flags, { detached: true, stdio: "ignore" }); child.on("error", (e) => { spawnErr = e; }); child.unref(); pid = child.pid;
  } else if (bundle && process.env.DRAGON_LANEB_OPEN !== "0") {
    // 1.11 harness lesson: `open -g` starts the visible Chrome without bringing it to the front;
    // show() raises only the window a person needs.
    const opener = spawn("open", ["-g", "-n", "-a", bundle, "--args", ...flags], { detached: true, stdio: "ignore" }); opener.on("error", (e) => { spawnErr = e; }); opener.unref();
  } else {
    child = spawn(CHROME, flags, { detached: true, stdio: "ignore" }); child.on("error", (e) => { spawnErr = e; }); child.unref(); pid = child.pid;
  }
  let version = null;
  const t0 = Date.now();
  while (Date.now() - t0 < 15000 && !spawnErr) { try { const v = await fetchJson(port, "/json/version"); if (v.Browser) { version = v; break; } } catch {} await sleep(200); }
  if (!version) throw new Error("lane-b: Chrome did not start on port " + port + (spawnErr ? " (" + spawnErr.message + ")" : ""));
  if (!pid) pid = pidOfProfile();
  const browser = new CDP(version.webSocketDebuggerUrl); await browser.connect();
  audit("launch port=" + port + (headless ? " headless" : " visible"));
  return { child, pid, port, browser, headless, startedAt: Date.now(), lastUsed: Date.now() };
}
async function ensure(headless) {
  if (S && (!S.child || !S.child.killed)) { S.lastUsed = Date.now(); return S; }
  if (launching) return launching;
  launching = (async () => {
    try { S = await launch(headless == null ? HEADLESS : headless); armIdle(); return S; }
    finally { launching = null; }
  })();
  return launching;
}
async function openTarget(tab, url) {
  const { targetId } = await S.browser.send("Target.createTarget", { url: "about:blank", newWindow: !S.headless, background: true });
  const cdp = new CDP(`ws://127.0.0.1:${S.port}/devtools/page/${targetId}`); await cdp.connect();
  await cdp.send("Page.enable"); await cdp.send("Runtime.enable");
  tab.targetId = targetId; tab.cdp = cdp;
  if (!S.headless && tab.key !== visibleKey) await setWindowState(tab, "minimized");
  if (url && url !== "about:blank") { try { await gotoLoaded(cdp, url); } catch {} }
}
function sessionTabs(key) { return [...tabs.values()].filter((t) => t.key === key); }
function lru(list) { return list.slice().sort((a, b) => a.lastUsed - b.lastUsed); }
async function createTab(key, url) {
  await ensure();
  const closed = [];
  // Caps: the session first, then the whole Lane B (never a tab that is mid-call).
  for (const t of lru(sessionTabs(key)).filter((x) => !x.busy)) {
    if (sessionTabs(key).length < MAX_TABS_PER_SESSION) break;
    closed.push(t.tabId); await closeTabObj(t, "session-cap");
  }
  for (const t of lru([...tabs.values()]).filter((x) => !x.busy && Date.now() - x.lastUsed > 60000)) {
    if (tabs.size < MAX_TABS_TOTAL) break;
    closed.push(t.tabId); await closeTabObj(t, "total-cap");
  }
  const tab = { tabId: ++nextTabId, key, targetId: null, cdp: null, url: url || "about:blank", createdAt: Date.now(), lastUsed: Date.now(), busy: 0, queue: Promise.resolve() };
  await openTarget(tab, url);
  tabs.set(tab.tabId, tab); currentByKey.set(key, tab.tabId);
  audit("tab open id=" + tab.tabId + " key=" + key);
  return { tab, closed };
}
async function closeTabObj(tab, reason) {
  tabs.delete(tab.tabId);
  if (currentByKey.get(tab.key) === tab.tabId) {
    const rest = lru(sessionTabs(tab.key)); if (rest.length) currentByKey.set(tab.key, rest[rest.length - 1].tabId); else currentByKey.delete(tab.key);
  }
  if (visibleKey === tab.key && !sessionTabs(tab.key).length) visibleKey = null;
  try { tab.cdp && tab.cdp.close(); } catch {}
  try { if (S && S.browser && tab.targetId) await S.browser.send("Target.closeTarget", { targetId: tab.targetId }); } catch {}
  audit("tab close id=" + tab.tabId + " key=" + tab.key + " reason=" + reason);
}
function laneTabError(code, error) { const e = new Error(error); e.code = code; return e; }
// The tab a call runs on. An unknown tabId (a Lane A tab sent here by the danger gate, the legacy 0)
// means "this session's current tab"; a tab of another session is refused.
async function resolveTab(key, p) {
  const want = Number.isInteger(p && p.tabId) && p.tabId > 0 ? tabs.get(p.tabId) : null;
  if (want) {
    if (want.key !== key) throw laneTabError("LANE_B_TAB_NOT_IN_SESSION", "lane-b: tab " + want.tabId + " belongs to another session");
    return want;
  }
  const cur = tabs.get(currentByKey.get(key));
  if (cur) return cur;
  return (await createTab(key, null)).tab;
}
function runOnTab(tab, fn) {
  const go = async () => { tab.busy++; tab.lastUsed = Date.now(); if (S) S.lastUsed = Date.now();
    try { return await fn(tab.cdp); } finally { tab.busy--; tab.lastUsed = Date.now(); } };
  const next = tab.queue.then(go, go);
  tab.queue = next.catch(() => {});
  return next;
}
async function windowOf(tab) {
  const w = await S.browser.send("Browser.getWindowForTarget", { targetId: tab.targetId });
  return w && w.windowId;
}
async function setWindowState(tab, state) {
  try { const windowId = await windowOf(tab); if (windowId != null) await S.browser.send("Browser.setWindowBounds", { windowId, bounds: { windowState: state } }); } catch {}
}
function raiseApp() {
  // A person asked for this window (show): only now may Lane B come to the front.
  if (process.platform !== "darwin" || !S || !S.pid) return;
  try { require("node:child_process").spawnSync("osascript", ["-e", `tell application "System Events" to set frontmost of (first process whose unix id is ${S.pid}) to true`], { timeout: 4000 }); } catch {}
}
function serialLifecycle(fn) { const next = lifecycle.then(fn, fn); lifecycle = next.catch(() => {}); return next; }
async function showFor(key, p) {
  return serialLifecycle(async () => {
    await ensure();
    if (S.headless) {
      // Chrome cannot show a headless window: relaunch visible once and reopen every session's tab.
      const keep = [...tabs.values()].map((t) => ({ t, url: t.url }));
      for (const { t } of keep) {
        try { t.url = (await ev(t.cdp, "location.href")) || t.url; } catch {}
        try { t.cdp.close(); } catch {}
      }
      shutdownBrowser();
      visibleKey = key;
      S = await launch(false); armIdle();
      for (const { t } of keep) {
        await openTarget(t, t.url);
        if (t.key !== key) remember(notices, t.key, { notice: "LANE_B_RELAUNCHED", say: "Lane B restarted visible so a person could sign in; your tab was reopened at " + String(t.url).slice(0, 200) + " and its page state was lost." }, 500);
      }
    }
    visibleKey = key;
    let tab = tabs.get(currentByKey.get(key));
    if (!tab) tab = (await createTab(key, null)).tab;
    if (p && p.url) await runOnTab(tab, (cdp) => gotoLoaded(cdp, p.url));
    await setWindowState(tab, "normal");
    try { await S.browser.send("Target.activateTarget", { targetId: tab.targetId }); } catch {}
    raiseApp();
    return { visible: true, tabId: tab.tabId, url: await runOnTab(tab, (cdp) => ev(cdp, "location.href")),
      note: "Lane B is now visible — log in / solve the challenge once (it persists in the Lane B profile), then retry your call. The window goes back down by itself when the page leaves the sign-in." };
  });
}
async function hideFor(key) {
  const tab = tabs.get(currentByKey.get(key));
  if (S && !S.headless && tab) await setWindowState(tab, "minimized");
  if (visibleKey === key) visibleKey = null;
  return { visible: false };
}
async function maybeAutoHide(key, tab) {
  if (!S || S.headless || visibleKey !== key || !tab) return;
  let url = ""; try { url = String(await ev(tab.cdp, "location.href") || ""); } catch { return; }
  if (!LOGIN_URL.test(url)) { await setWindowState(tab, "minimized"); visibleKey = null; audit("auto-hide key=" + key); }
}
function janitor() {
  if (!S) return;
  const now = Date.now();
  for (const t of [...tabs.values()]) {
    if (t.busy) continue;
    const limit = t.key === visibleKey ? SHOWN_TAB_IDLE_MS : TAB_IDLE_MS;
    if (now - t.lastUsed > limit) closeTabObj(t, "idle").catch(() => {});
  }
  const quiet = [...tabs.values()].every((t) => !t.busy && now - t.lastUsed > 30000);
  if ((!tabs.size && now - S.lastUsed > IDLE_MS) || (now - S.startedAt > MAX_RUNTIME_MS && quiet)) shutdown();
}
function armIdle() {
  if (idleTimer) clearInterval(idleTimer);
  idleTimer = setInterval(janitor, Math.min(JANITOR_MS, 20000));
  if (idleTimer.unref) idleTimer.unref();
}
function shutdownBrowser() {
  if (S) {
    try { S.browser.close(); } catch {}
    const pid = (S.child && S.child.pid) || S.pid;
    if (pid) { try { process.kill(pid, "SIGTERM"); } catch {} }
  }
  S = null;
}
function shutdown() {
  for (const t of tabs.values()) { try { t.cdp && t.cdp.close(); } catch {} }
  tabs.clear(); currentByKey.clear(); visibleKey = null;
  shutdownBrowser(); stickyByKey.clear();
  if (idleTimer) { clearInterval(idleTimer); idleTimer = null; }
}
// session.close in the bridge closes the session's Lane B tabs too.
async function closeSession(sessionId) {
  const key = String(sessionId || ""); if (!key) return 0;
  const mine = sessionTabs(key);
  for (const t of mine) await closeTabObj(t, "session-close");
  stickyByKey.delete(key); notices.delete(key);
  return mine.length;
}
async function tabTitle(t) { try { return String(await ev(t.cdp, "document.title") || ""); } catch { return ""; } }
async function tabUrl(t) { try { const u = String(await ev(t.cdp, "location.href") || ""); t.url = u || t.url; } catch {} return t.url; }
async function handleTabMethod(method, key, p) {
  if (method === "hide" || method === "laneBHide") return hideFor(key);
  if (method === "openTab" || method === "newTab") {
    const { tab, closed } = await createTab(key, p.url || null);
    return { tabId: tab.tabId, url: await tabUrl(tab), lane: "B", sessionKey: key, ...(closed.length ? { closedTabs: closed } : {}) };
  }
  if (method === "listTabs") {
    const cur = currentByKey.get(key); const out = [];
    for (const t of sessionTabs(key)) out.push({ tabId: t.tabId, url: await tabUrl(t), title: await tabTitle(t), current: t.tabId === cur, lane: "B", idleMs: Date.now() - t.lastUsed });
    return out;
  }
  const target = Number.isInteger(p.tabId) && p.tabId > 0 ? tabs.get(p.tabId) : tabs.get(currentByKey.get(key));
  if (!target) {
    if (method === "getTabInfo") { const tab = await resolveTab(key, p); return { tabId: tab.tabId, url: await tabUrl(tab), title: await tabTitle(tab), lane: "B" }; }
    throw laneTabError("LANE_B_TAB_NOT_FOUND", "lane-b: no such tab " + String(p.tabId));
  }
  if (target.key !== key) throw laneTabError("LANE_B_TAB_NOT_IN_SESSION", "lane-b: tab " + target.tabId + " belongs to another session");
  if (method === "closeTab") { await closeTabObj(target, "closeTab"); return { ok: true, closed: target.tabId }; }
  if (method === "switchTab" || method === "activateTab") { currentByKey.set(key, target.tabId); return { ok: true, tabId: target.tabId }; }
  return { tabId: target.tabId, url: await tabUrl(target), title: await tabTitle(target), lane: "B" };
}
process.on("exit", shutdown);

const ev = async (cdp, expr) => (await cdp.send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true })).result?.value;
const CHALLENGE_PROBE = `(()=>{try{
const iframeUrls=[...document.querySelectorAll('iframe')].map(f=>f.src||'');
const candidates=['div.g-recaptcha','[data-sitekey][data-callback]','[data-hcaptcha-widget-id]','.h-captcha','.cf-turnstile','#challenge-form','.cf-challenge','input[autocomplete="one-time-code"]','input[name*="otp" i]','input[id*="otp" i]','input[name*="verification-code" i]','input[id*="verification-code" i]','input[name*="mfa" i]'];
const selectors=candidates.filter(s=>{try{return !!document.querySelector(s)}catch(_){return false}});
return JSON.stringify({iframeUrls,selectors,text:String(document.body&&document.body.innerText||'').slice(0,4000)});
}catch(e){return JSON.stringify({iframeUrls:[],selectors:[],text:''})}})()`;
async function detectChallenge(cdp) {
  try {
    const markers = JSON.parse(await ev(cdp, CHALLENGE_PROBE));
    return { ...challengeCore.classifyChallenge(markers), ref: null };
  } catch (cause) {
    const error = new Error("lane-b: challenge probe failed: " + String(cause && cause.message || cause));
    error.code = "HANDOFF_EVIDENCE_FAILED";
    throw error;
  }
}
function laneBProbeFailure(error) {
  return {
    ok: false,
    code: "HANDOFF_EVIDENCE_FAILED",
    completed: false,
    error: String(error && error.message || error),
  };
}
// The one bounded evidence envelope pair Lane B hands a human. C3 reuses it as
// is — it does not add a live extension elementTree path.
async function laneBEvidence(cdp) {
  const shot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
  const screenshotPayload = "data:image/png;base64," + String(shot && shot.data || "");
  const treeRaw = await ev(cdp, `(()=>JSON.stringify([...document.querySelectorAll('button,a,input,select,textarea,[role],iframe')].slice(0,200).map((e,i)=>({i,role:e.getAttribute('role')||e.tagName.toLowerCase(),name:String(e.getAttribute('aria-label')||e.innerText||e.value||'').replace(/\\s+/g,' ').trim().slice(0,160)}))))()`);
  let treePayload = [];
  try { treePayload = JSON.parse(treeRaw); } catch {}
  return {
    screenshot: makeEvidence({ kind: "screenshot", payload: screenshotPayload }),
    elementTree: makeEvidence({ kind: "dom", payload: treePayload }),
  };
}
async function laneBHandoff(cdp, opts, steps, nextStep, completed, challenge) {
  const tabId = Number.isInteger(opts.tabId) ? opts.tabId : 0;
  return {
    ok: false,
    code: "HANDOFF_REQUIRED",
    challenge: { type: challenge.type, ref: challenge.ref || null },
    evidence: await laneBEvidence(cdp),
    checkpoint: challengeCore.makeHandoffCheckpoint({ tabId, steps, nextStep, completed }),
    completed: false,
  };
}

// ---- C3 dangerous-step gate ------------------------------------------------
// C3.1 — one door. EVERY Lane-B dispatch is gated here; what differs between
// dispatch paths is only the identity the handoff is bound to. That identity is
// decided in this module, never accepted from the caller: a saved-Skill replay's
// gate is derived by experience.cjs from the stored Skill and written last by
// server.js, while a named flow and a raw `do` get theirs from the dispatch
// envelope. No shape of `opts` produces "no gate", so omitting or forging
// `dangerGate` cannot opt a caller out of the C3 detector.
function resolveDangerGate(opts) {
  if (opts.dispatchKind === "runFlow") {
    const flowName = typeof opts.flowName === "string" && opts.flowName ? opts.flowName : "unnamed";
    return { v: 1, kind: "runFlow", skillId: "flow:" + flowName, skillVersion: null };
  }
  const supplied = opts.dangerGate && typeof opts.dangerGate === "object" && !Array.isArray(opts.dangerGate)
    ? opts.dangerGate : null;
  // A raw `do` is the barest dispatch path, so it never inherits a caller's
  // skill identity — a forged `dangerGate` buys nothing but its own binding.
  if (opts.dispatchKind !== "do" && supplied) return { ...supplied, kind: "skill" };
  return { v: 1, kind: "do", skillId: null, skillVersion: null };
}
async function laneDangerHandoff(cdp, opts, gate, steps, stepIndex, completed) {
  const tabId = Number.isInteger(opts.tabId) ? opts.tabId : 0;
  const skillId = gate.skillId == null ? null : gate.skillId;
  const skillVersion = gate.skillVersion == null ? null : gate.skillVersion;
  const base = challengeCore.makeHandoffCheckpoint({ tabId, steps, nextStep: stepIndex, completed });
  let evidence;
  try { evidence = await laneBEvidence(cdp); }
  catch (error) { return laneBProbeFailure(error); }
  // Issue the process-local identity only after evidence exists. A failed
  // screenshot/DOM capture therefore cannot leave a spendable leaked handoff.
  const handoffId = dangerCore.issueHandoff({ sessionId: opts.session && opts.session.sessionId,
    tabId, skillId, skillVersion, stepsDigest: base.stepsDigest, nextStep: stepIndex });
  audit("destructive_handoff step=" + stepIndex + " via=" + gate.kind + " skill=" + String(skillId));
  return {
    ok: false,
    code: "DESTRUCTIVE_HANDOFF_REQUIRED",
    step: stepIndex,
    evidence,
    checkpoint: { ...base, skillId, skillVersion, handoffId },
    completed: false,
  };
}
function laneResumeInvalid(reason, code) {
  return { ok: false, code: code || "DESTRUCTIVE_HANDOFF_RESUME_INVALID", error: reason,
    completed: false, results: [], receipts: [] };
}
// A manual-continuation claim is not authorization: it must name the step the
// handoff actually stopped at and present that handoff's single-use identity,
// still bound to the same tab, skill, version and substituted-steps digest.
function consumeManualContinuation(resume, validated, gate) {
  // An identity the lifecycle already revoked gets its own typed answer, so a
  // human who stepped away for 15 minutes is told to re-run rather than left
  // guessing at a generic "invalid". It is still a refusal, before any input.
  const handoffId = resume.checkpoint && resume.checkpoint.handoffId;
  if (dangerCore.handoffStatus(handoffId) === "expired") {
    return laneResumeInvalid("handoff expired; re-run the skill to obtain a new one", "HANDOFF_EXPIRED");
  }
  if (!Number.isInteger(resume.manualStepCompleted) || resume.manualStepCompleted !== validated.nextStep) {
    return laneResumeInvalid("manualStepCompleted must name the step the handoff stopped at");
  }
  const expected = {
    tabId: validated.tabId,
    nextStep: validated.nextStep,
    stepsDigest: validated.stepsDigest,
    skillId: gate.skillId == null ? null : gate.skillId,
    skillVersion: gate.skillVersion == null ? null : gate.skillVersion,
  };
  const record = dangerCore.consumeHandoff(handoffId, expected);
  if (!record) return laneResumeInvalid("handoff is unknown, already used, or does not match this tab and skill");
  return null;
}
async function gotoLoaded(cdp, url) {
  let loaded = false;
  const canObserveLoad = typeof cdp.on === "function";
  if (canObserveLoad) cdp.on("Page.loadEventFired", () => { loaded = true; });
  await cdp.send("Page.navigate", { url });
  // Injected CDP stubs deliberately need only send(); the exported step loop is
  // regression-testable without pretending to launch Chrome.
  if (!canObserveLoad) return;
  for (let i = 0; i < 60 && !loaded; i++) await sleep(100);
  for (let i = 0; i < 30; i++) { try { if ((await ev(cdp, "document.readyState")) === "complete") break; } catch {} await sleep(100); }
}
async function clickXY(cdp, x, y) {
  for (const type of ["mouseMoved", "mousePressed", "mouseReleased"])
    await cdp.send("Input.dispatchMouseEvent", { type, x, y, button: "left", buttons: type === "mouseMoved" ? 0 : 1, clickCount: type === "mouseMoved" ? 0 : 1 });
}
async function clickByText(cdp, text) {
  const raw = await ev(cdp, `(()=>{const N=${JSON.stringify(String(text))}.toLowerCase();let f=null;function w(r,d){if(f||d>60)return;let n;try{n=r.querySelectorAll('*')}catch(e){return}for(const el of n){if(f)return;let t='';try{t=(el.innerText||'').trim().toLowerCase()}catch(e){}if(t&&t.indexOf(N)>=0&&t.length<N.length+18&&el.getBoundingClientRect().width>0)f=el;if(el.shadowRoot)w(el.shadowRoot,d+1)}}w(document,0);if(!f)return JSON.stringify({found:false});const b=f.getBoundingClientRect();return JSON.stringify({found:true,x:Math.round(b.left+b.width/2),y:Math.round(b.top+b.height/2)})})()`);
  // A boolean true is a valid minimal response from an injected test transport;
  // real Chrome always returns the JSON string produced by the expression.
  if (typeof raw === "boolean") return { found: raw, injected: true };
  const r = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (!r.found) throw new Error("lane-b: text not found: " + text);
  await clickXY(cdp, r.x, r.y);
  return r;
}

// ---- C1 private Lane-B replay guard (text-click drift) ----------------------
// A narrower, Lane-B-only trust check: immediately before a trusted click that
// locates its target by TEXT, confirm the target is still uniquely present and
// (when anchored) unchanged in role. Zero / ambiguous / role-mismatch halts the
// flow with SKILL_STALE BEFORE any mouse dispatch. This does NOT expose B1a
// elementTree/resolveRef on Lane B — it is an internal option carried in
// opts.replayGuard between experience.cjs, server.js, and this module.
function _laneGuardProbeInPage(text) {
  const N = String(text == null ? "" : text).replace(/\s+/g, " ").trim().toLowerCase();
  const matches = [];
  const walk = (root, depth) => {
    if (depth > 60) return;
    let nodes; try { nodes = root.querySelectorAll("*"); } catch (e) { return; }
    for (const el of nodes) {
      let t = ""; try { t = (el.innerText || "").replace(/\s+/g, " ").trim().toLowerCase(); } catch (e) {}
      if ([Boolean(t), t.indexOf(N) >= 0, t.length < N.length + 18].every(Boolean)) {
        const b = el.getBoundingClientRect();
        const style = getComputedStyle(el);
        const visible = [b.width > 0, b.height > 0, style.display !== "none",
          style.visibility !== "hidden", style.visibility !== "collapse", Number(style.opacity) !== 0].every(Boolean);
        if (visible) matches.push(el);
      }
      if (el.shadowRoot) walk(el.shadowRoot, depth + 1);
    }
  };
  if (N) walk(document, 0);
  // Count only leaf-most matches so an ancestor that merely contains the text is
  // not double-counted as a second ambiguous target.
  const leaf = matches.filter((el) => !matches.some((other) => other === el ? false : el.contains(other)));
  const first = leaf.at(0) ?? null;
  const roleOf = (el) => el ? String(el.getAttribute("role") ?? el.tagName ?? "").toLowerCase() : null;
  const b = first ? first.getBoundingClientRect() : null;
  return {
    count: leaf.length, role: roleOf(first),
    x: b ? Math.round(b.left + b.width / 2) : 0,
    y: b ? Math.round(b.top + b.height / 2) : 0,
  };
}
async function laneGuardProbe(cdp, text) {
  const raw = await ev(cdp, "(" + _laneGuardProbeInPage.toString() + ")(" + JSON.stringify(String(text == null ? "" : text)) + ")");
  let parsed = raw;
  if (typeof raw === "string") { try { parsed = JSON.parse(raw); } catch { parsed = null; } }
  if (!parsed || typeof parsed !== "object") return { count: 0, role: null, x: 0, y: 0 };
  // The page owns every value below, so each one is coerced and clipped here.
  return {
    count: Number.isFinite(Number(parsed.count)) ? Number(parsed.count) : (Number(parsed.matches) || 0),
    role: parsed.role != null ? String(parsed.role).slice(0, 32) : null,
    x: Number(parsed.x) || 0, y: Number(parsed.y) || 0,
  };
}
function laneGuardAnchor(guard, stepIndex) {
  const anchors = guard && Array.isArray(guard.anchors) ? guard.anchors : [];
  return anchors.find((a) => a && a.stepIndex === stepIndex && a.kind === "click-text") || null;
}
function laneGuardDrift(probe, anchor, stepIndex) {
  const observed = { count: probe.count };
  if (probe.role != null) observed.role = probe.role;
  const base = { stepIndex, kind: "click-text" };
  if (probe.count === 0) return { ...base, reason: "no-visible-match", expected: { count: 1 }, observed };
  if (probe.count > 1) return { ...base, reason: "ambiguous-match", expected: { count: 1 }, observed };
  if (anchor && anchor.role != null && probe.role != null && String(anchor.role) !== String(probe.role)) {
    return { ...base, reason: "role-mismatch", expected: { count: 1, role: anchor.role }, observed };
  }
  return null;
}

function _laneScrollProbeInPage(spec) {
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
  const targetSpec = spec.toTarget;
  const target = targetSpec == null ? null : (typeof targetSpec === "object"
    ? (targetSpec.selector ? bySelector(targetSpec.selector) : byText(targetSpec.text))
    : (bySelector(targetSpec) || byText(targetSpec)));
  let container = null;
  if (spec.container != null) {
    const selector = typeof spec.container === "object" ? spec.container.selector : spec.container;
    container = bySelector(selector);
    if (!container) return { ok: false, code: "SCROLL_CONTAINER_NOT_FOUND" };
  }
  const root = !container || container === document.body || container === document.documentElement || container === document.scrollingElement;
  const scroller = root ? (document.scrollingElement || document.documentElement) : container;
  const raw = root ? { left: 0, top: 0, right: innerWidth, bottom: innerHeight } : container.getBoundingClientRect();
  const clip = { left: Math.max(0, raw.left), top: Math.max(0, raw.top),
    right: Math.min(innerWidth, raw.right), bottom: Math.min(innerHeight, raw.bottom) };
  if (!(clip.right > clip.left && clip.bottom > clip.top)) return { ok: false, code: "SCROLL_CONTAINER_NOT_VISIBLE" };
  const offset = Math.round(Number(scroller.scrollTop) || 0);
  const maxOffset = Math.max(0, Math.round((Number(scroller.scrollHeight) || 0) - (Number(scroller.clientHeight) || 0)));
  let targetVisible = false, direction = 1;
  if (target) { const tr = target.getBoundingClientRect();
    targetVisible = tr.right > clip.left && tr.left < clip.right && tr.bottom > clip.top && tr.top < clip.bottom;
    if (!targetVisible) direction = tr.bottom <= clip.top ? -1 : 1;
  }
  return { ok: true, offset, maxOffset, atStart: offset <= 0, atEnd: offset >= maxOffset,
    x: Math.round((clip.left + clip.right) / 2), y: Math.round((clip.top + clip.bottom) / 2),
    viewportSize: Math.max(1, Math.round(clip.bottom - clip.top)), targetFound: !!target,
    targetVisible, direction };
}

async function laneScrollProbe(cdp, spec) {
  return await ev(cdp, "(" + _laneScrollProbeInPage.toString() + ")(" + JSON.stringify(spec || {}) + ")");
}

async function trustedScroll(cdp, spec) {
  spec = spec || {};
  const hasDelta = Number.isFinite(Number(spec.delta)) && Number(spec.delta) !== 0;
  const hasTarget = spec.toTarget != null;
  if (hasDelta === hasTarget) return { ok: false, code: "SCROLL_INVALID", error: "scroll requires exactly one of delta or toTarget" };
  const budget = Math.max(1, Math.min(Math.round(Number(spec.budget) || 12), 100));
  let state = await laneScrollProbe(cdp, spec);
  if (!state || !state.ok) return state || { ok: false, code: "SCROLL_PROBE_FAILED" };
  const beforeOffset = state.offset; let stepsUsed = 0, noProgress = 0, reachedBoundary = false;
  while (stepsUsed < budget && !(hasTarget && state.targetVisible)) {
    const direction = hasTarget && state.targetFound ? state.direction : (hasDelta ? Math.sign(Number(spec.delta)) : 1);
    if ((direction < 0 && state.atStart) || (direction > 0 && state.atEnd)) { reachedBoundary = true; break; }
    const deltaY = hasDelta ? Number(spec.delta) : direction * Math.max(120, Math.min(720, Math.round(state.viewportSize * 0.75)));
    const previousOffset = state.offset;
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseWheel", x: state.x, y: state.y, deltaX: 0, deltaY });
    stepsUsed++; await sleep(80); state = await laneScrollProbe(cdp, spec);
    if (!state || !state.ok) return { ...(state || { ok: false, code: "SCROLL_PROBE_FAILED" }), beforeOffset, afterOffset: previousOffset, stepsUsed };
    noProgress = state.offset === previousOffset ? noProgress + 1 : 0;
    if (noProgress >= 2) { reachedBoundary = true; break; }
    if (!hasTarget && state.offset !== previousOffset) break;
  }
  if (!reachedBoundary) { const direction = hasTarget && state.targetFound ? state.direction : (hasDelta ? Math.sign(Number(spec.delta)) : 1);
    reachedBoundary = !state.targetVisible && ((direction < 0 && state.atStart) || (direction > 0 && state.atEnd)); }
  return { ok: true, beforeOffset, afterOffset: state.offset, reachedBoundary,
    targetVisible: !!state.targetVisible, stepsUsed };
}
// ---- clickVision: vision-coordinate fallback (canvas/image/no-DOM UIs) ------
// Screenshot the renderer surface at deviceScaleFactor=1 (image px == CSS click
// px) -> Codex gpt-vision returns the element's center -> trusted click there.
// Used when DOM (getBoundingClientRect) can't find the target.
const CODEX_BIN = process.env.CODEX_BIN || "/Applications/Codex.app/Contents/Resources/codex";
function runCodex(args, timeoutMs) {
  return new Promise((resolve) => {
    let done = false; const child = require("node:child_process").spawn(CODEX_BIN, args, { stdio: ["ignore", "ignore", "pipe"] });
    let err = ""; child.stderr.on("data", (d) => { err += d.toString(); });
    const t = setTimeout(() => { if (!done) { done = true; try { child.kill("SIGKILL"); } catch {} resolve(false); } }, timeoutMs);
    child.on("exit", (c) => { if (done) return; done = true; clearTimeout(t); resolve(c === 0); });
    child.on("error", () => { if (done) return; done = true; clearTimeout(t); resolve(false); });
  });
}
async function clickVision(cdp, description, opts = {}) {
  if (!fs.existsSync(CODEX_BIN)) return { clicked: false, vision: "codex-missing" };
  const vw = 1280, vh = 900;
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: vw, height: vh, deviceScaleFactor: 1, mobile: false });
  await sleep(150);
  const s = await cdp.send("Page.captureScreenshot", { format: "png" });
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "dragon-vis-"));
  const png = path.join(dir, "shot.png"); fs.writeFileSync(png, Buffer.from(s.data, "base64"));
  const schema = path.join(dir, "schema.json");
  fs.writeFileSync(schema, JSON.stringify({ type: "object", additionalProperties: false, properties: { found: { type: "boolean" }, x: { type: "integer" }, y: { type: "integer" }, why: { type: "string" } }, required: ["found", "x", "y", "why"] }));
  const out = path.join(dir, "out.json");
  const prompt = "This is a " + vw + "x" + vh + " screenshot of a web page (origin top-left, units = CSS pixels). Find the UI element described as: \"" + description + "\". Return found=true and the CENTER pixel coordinates x,y of that element if visible; otherwise found=false with your best-guess x,y. Output ONLY JSON matching the schema.";
  const args = ["exec", "--skip-git-repo-check", "--image", png, "--output-schema", schema, "-o", out, "-s", "read-only", "--color", "never", prompt];
  const okc = await runCodex(args, opts.timeoutMs || 90000);
  let r = null; try { r = JSON.parse(fs.readFileSync(out, "utf8")); } catch {}
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  if (!okc || !r || typeof r.x !== "number") return { clicked: false, vision: "failed" };
  if (r.found === false && !opts.force) return { clicked: false, vision: "not_found", x: r.x, y: r.y, why: r.why };
  await clickXY(cdp, r.x, r.y);
  try { audit("clickVision '" + description + "' @" + r.x + "," + r.y); } catch {}
  return { clicked: true, vision: true, x: r.x, y: r.y, why: r.why };
}

// Exported executor: the transport is injected so stop-on-assert-fail can be
// proven with plain Node. Only handle() owns Chrome startup/lifecycle.
function laneFirewall(method, p, step) {
  p = p || {}; const supplied = p.session && typeof p.session === "object" ? p.session : p;
  const resolved = resolvePolicy(supplied, Date.now());
  return checkFirewall({ method, step: step || null, lane: "B", session: { sessionId: supplied.sessionId || "default", nonce: supplied.nonce, browserInstanceId: supplied.browserInstanceId, liveNonce: supplied.liveNonce, liveBrowserInstanceId: supplied.liveBrowserInstanceId, circuitOpen: supplied.circuitOpen, forbidSyntheticDOM: supplied.forbidSyntheticDOM, policy: resolved.policy }, inputKind: classifyModality(method, step),
    evalRequested: method === "do" && !!(step && (step.read != null || step.eval != null)),
    syntheticRequested: !!(p.synthetic || (step && (step.synthetic || step.setValue != null || (step.click && step.click.synthetic) || (step.drag && step.drag.synthetic)))) });
}
function laneActionId() { return "act-" + Date.now().toString(36) + "-" + Math.random().toString(16).slice(2, 14); }
function lanePolicyEvents(method, p, step, actionId, deniedCode) {
  p = p || {}; const supplied = p.session && typeof p.session === "object" ? p.session : p;
  const resolved = resolvePolicy(supplied, Date.now()); const inputKind = classifyModality(method, step); const events = [];
  const state = supplied.policyState && typeof supplied.policyState === "object" ? supplied.policyState : null;
  if (resolved.expired && (!state || !state.expiredAudited)) {
    if (state) state.expiredAudited = true;
    events.push(policyAuditEvent({ kind: "expired", ts: Date.now(), sessionId: supplied.sessionId || "default", actionId, code: "POLICY_EXPIRED", method, inputKind, policy: resolved.policy }));
  }
  if (deniedCode) {
    events.push(policyAuditEvent({ kind: "deny", ts: Date.now(), sessionId: supplied.sessionId || "default", actionId, code: deniedCode, method, inputKind, policy: resolved.policy }));
  } else if ((inputKind === "pointer" || inputKind === "key") && supplied.policy && supplied.policy.locked !== true) {
    supplied.policy.locked = true;
    events.push(policyAuditEvent({ kind: "lock", ts: Date.now(), sessionId: supplied.sessionId || "default", actionId, code: "POLICY_LOCKED", method, inputKind, policy: resolved.policy }));
  }
  return events;
}
function laneReceipt(method, p, step, startedAt, verdict, pass, actionId) {
  p = p || {}; const supplied = p.session && typeof p.session === "object" ? p.session : p;
  const resolved = resolvePolicy(supplied, Date.now());
  return createReceipt({ method, step: step || null, lane: "B", ts: startedAt, durMs: Date.now() - startedAt, verdict, pass,
    actionId, policyRef: policyRef(resolved.policy), inputKind: classifyModality(method, step),
    sessionId: supplied.sessionId || "default", nonce: supplied.nonce, browserInstanceId: supplied.browserInstanceId || supplied.liveBrowserInstanceId || "bi-lane-b", tabId: p.tabId,
    selector: p.selector, text: p.text, x: p.x, y: p.y, inputValue: p.text, correlation: p, env: LANE_B_ENV });
}
function laneDenied(verdict, method, p, step, startedAt) { const actionId = verdict.actionId || laneActionId(); const receipt = laneReceipt(method, p, step, startedAt, "deny", false, actionId); return { ok: false, code: verdict.code, error: verdict.reason, actionId: receipt.actionId, ...taxonomy.describe(verdict.code), receipt, policyAudit: lanePolicyEvents(method, p, step, actionId, verdict.code) }; }
function laneCriticalStep(step) { return !!step && classifyModality("do", step) !== null; }

async function runSteps(steps, cdp, opts) {
  opts = opts || {};
  checkFirewall({ method: "do", step: null, lane: "B", session: {}, inputKind: null, syntheticRequested: false });
  const results = []; const receipts = []; const policyAudit = []; let stopped = null;
  const guardObservations = [];   // C1: clean text-click observations for replay-trust bootstrap
  const sequence = Array.isArray(steps) ? steps : [];
  const gate = resolveDangerGate(opts);
  let firstStep = 0; let completedSteps = []; let inheritDangerAt = -1;
  if (opts.resume != null) {
    const resume = opts.resume && typeof opts.resume === "object" && !Array.isArray(opts.resume) ? opts.resume : {};
    let validated;
    try {
      validated = challengeCore.validateHandoffCheckpoint(resume.checkpoint, { tabId: Number.isInteger(opts.tabId) ? opts.tabId : 0, steps: sequence });
    } catch (error) {
      return { ok: false, code: error && error.code || "HANDOFF_CHECKPOINT_INVALID", error: String(error && error.message || error), completed: false, results: [], receipts: [] };
    }
    firstStep = validated.nextStep; completedSteps = validated.completed.slice();
    if (resume.manualStepCompleted != null) {
      const failure = consumeManualContinuation(resume, validated, gate);
      if (failure) return failure;                       // fails before any input
      // Skip only the one step the human performed; everything after it is gated
      // again, starting with a confirmation click that belongs to that action.
      firstStep = validated.nextStep + 1;
      inheritDangerAt = firstStep;
      completedSteps = Array.from({ length: firstStep }, (_, index) => index);
    }
  }
  // C3: the danger decision for one step, taken against the actual substituted
  // payload immediately before dispatch.
  const dangerousAtDispatch = (step, index) => {
    if (!dangerCore.enforcesHandoff()) return false;
    if (dangerCore.stepIsDangerous(step)) return true;
    if (index === inheritDangerAt && dangerCore.isConfirmationClick(step)) return true;
    return dangerCore.isMoneyCommitAction(step) && dangerCore.moneyContextBefore(sequence, index);
  };
  for (let stepIndex = firstStep; stepIndex < sequence.length; stepIndex++) {
    const st = sequence[stepIndex] || {};
    const startedAt = Date.now(); const critical = laneCriticalStep(st) || !!(st.synthetic || st.setValue != null); const verdict = laneFirewall("do", opts, st);
    if (!verdict.allow) { const denied = laneDenied(verdict, "do", opts, st, startedAt); results.push({ step: Object.keys(st)[0] || "?", ...denied }); receipts.push(denied.receipt); policyAudit.push(...denied.policyAudit); if (st.assert != null) { stopped = { stoppedAtStep: stepIndex, reason: "assert-denied", failedAssert: (st.assert && typeof st.assert === "object" && (st.assert.label || st.assert.expression || st.assert.expr || st.assert.js)) || String(st.assert) }; break; } continue; }
    let before;
    try {
      before = await detectChallenge(cdp);
      if (before.detected) return await laneBHandoff(cdp, opts, sequence, stepIndex, completedSteps, before);
    } catch (error) {
      return laneBProbeFailure(error);
    }
    // Preserve the pre-C3 firewall and B3 challenge precedence, then gate at
    // the last common point before any trusted step dispatch. C3.1: this point
    // is common to runSkill, runMatch, runFlow and raw `do` alike.
    const inheritedMoneyContext = dangerCore.moneyContextBefore(sequence, stepIndex);
    const nestedMoneyLeadsToCommit = dangerCore.nestedMoneyNavigation(st) &&
      sequence.slice(stepIndex + 1).some((later) => dangerCore.isMoneyCommitAction(later) || dangerCore.nestedMoneyCommit(later));
    if (dangerCore.enforcesHandoff() && dangerCore.hasNestedSteps(st) && (dangerCore.nestedDanger(st) ||
        (inheritedMoneyContext && dangerCore.nestedMoneyCommit(st)) || nestedMoneyLeadsToCommit)) {
      return { ok: false, code: "DESTRUCTIVE_HANDOFF_NESTED_UNSUPPORTED", step: stepIndex,
        completed: false, results, receipts, ...(policyAudit.length ? { policyAudit } : {}) };
    }
    if (dangerousAtDispatch(st, stepIndex)) {
      return await laneDangerHandoff(cdp, opts, gate, sequence, stepIndex, completedSteps);
    }
    const actionId = critical ? laneActionId() : null;
    if (critical) policyAudit.push(...lanePolicyEvents("do", opts, st, actionId));
    if (st.goto || st.navigate) {
      await gotoLoaded(cdp, st.goto || st.navigate);
      results.push({ step: "goto", ok: true, url: await ev(cdp, "location.href") });
    } else if (st.wait != null) {
      await sleep(Number(st.wait) || 0); results.push({ step: "wait", ok: true });
    } else if (st.click != null) {
      const c = st.click;
      if (typeof c === "object" && c.x != null) { await clickXY(cdp, c.x, c.y); results.push({ step: "click", ok: true }); }
      else if (typeof c === "object" && c.ref) {
        const refSel = `[data-dragon-ref="${String(c.ref).replace(/"/g, '')}"]`;
        const target = JSON.parse(await ev(cdp, `(()=>{const e=document.querySelector(${JSON.stringify(refSel)});if(!e)return JSON.stringify({f:0});const b=e.getBoundingClientRect();return JSON.stringify({f:1,x:Math.round(b.left+b.width/2),y:Math.round(b.top+b.height/2)})})()`));
        if (!target.f) {
          const failed = { step: "click", ok: false, code: "ELEMENT_NOT_FOUND", ref: c.ref };
          if (critical) { const receipt = laneReceipt("do", opts, st, startedAt, "allow", false, actionId); failed.receipt = receipt; receipts.push(receipt); }
          results.push(failed);
          return { ok: false, code: "ELEMENT_NOT_FOUND", completed: false, results, receipts, ...(policyAudit.length ? { policyAudit } : {}) };
        }
        await clickXY(cdp, target.x, target.y);
        results.push({ step: "click", ok: true, ref: c.ref });
      }
      else {
        const text = typeof c === "string" ? c : (c.text || "");
        const guard = opts.replayGuard;
        if (guard && guard.enabled === true && text) {
          // C1: verify target identity BEFORE the trusted mouse dispatch.
          const probe = await laneGuardProbe(cdp, text);
          const anchor = laneGuardAnchor(guard, stepIndex);
          const drift = laneGuardDrift(probe, anchor, stepIndex);
          if (drift) {
            return { ok: false, code: "SKILL_STALE", completed: false, driftAt: stepIndex,
              drift, results, receipts, ...(policyAudit.length ? { policyAudit } : {}) };
          }
          await clickXY(cdp, probe.x, probe.y);
          results.push({ step: "click", ok: true });
          guardObservations.push({ stepIndex, kind: "click-text", role: probe.role });
        } else {
          await clickByText(cdp, text);
          results.push({ step: "click", ok: true });
        }
      }
    } else if (st.clickSelector != null) {
      const selector = typeof st.clickSelector === "object"
        ? String(st.clickSelector.selector || "") : String(st.clickSelector);
      const target = JSON.parse(await ev(cdp, `(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e)return JSON.stringify({f:0});const b=e.getBoundingClientRect();return JSON.stringify({f:1,x:Math.round(b.left+b.width/2),y:Math.round(b.top+b.height/2)})})()`));
      if (!target.f) {
        const failed = { step: "clickSelector", ok: false, code: "SELECTOR_NOT_FOUND", selector };
        if (critical) {
          const receipt = laneReceipt("do", opts, st, startedAt, "allow", false, actionId);
          failed.receipt = receipt; receipts.push(receipt);
        }
        results.push(failed);
        return { ok: false, code: "SELECTOR_NOT_FOUND", completed: false, results, receipts,
          ...(policyAudit.length ? { policyAudit } : {}) };
      }
      await clickXY(cdp, target.x, target.y);
      results.push({ step: "clickSelector", ok: true, selector });
    } else if (st.scroll) {
      results.push({ step: "scroll", ...(await trustedScroll(cdp, st.scroll)) });
    } else if (st.drag) {
      results.push({ step: "drag", ok: false, code: "DRAG_UNSUPPORTED", reason: "not-supported-on-lane-b" });
    } else if (st.type != null) {
      await cdp.send("Input.insertText", { text: String(st.type) }); results.push({ step: "type", ok: true });
    } else if (st.eval != null || st.read != null) {
      const source = st.eval != null ? st.eval : st.read;
      results.push({ step: st.eval != null ? "eval" : "read", ok: true, value: await ev(cdp, String(source)) });
    } else if (st.assert != null) {
      const assertSpec = st.assert;
      const expression = typeof assertSpec === "object"
        ? String(assertSpec.expression || assertSpec.expr || assertSpec.js || "false") : String(assertSpec);
      const label = typeof assertSpec === "object"
        ? String(assertSpec.label || assertSpec.expression || assertSpec.expr || assertSpec.js || "assert") : expression;
      const value = await ev(cdp, expression); const ok = !!value;
      results.push({ step: "assert", ok, value, label });
      if (!ok && !opts.continueOnAssertFail) {
        stopped = { stoppedAtStep: stepIndex, reason: "assert-failed", failedAssert: label };
        break;
      }
    } else if (st.clickVision != null) {
      const cv = await clickVision(cdp, typeof st.clickVision === "string" ? st.clickVision : (st.clickVision.description || st.clickVision.target));
      results.push({ step: "clickVision", ok: !!cv.clicked, ...cv });
    } else {
      results.push({ step: Object.keys(st)[0] || "?", ok: false, error: "lane-b: step not supported" });
    }
    if (critical) { const receipt = laneReceipt("do", opts, st, startedAt, "allow", !(results[results.length - 1] && results[results.length - 1].ok === false), actionId); results[results.length - 1].receipt = receipt; receipts.push(receipt); }
    if (!completedSteps.includes(stepIndex)) completedSteps.push(stepIndex);
  }
  if (!stopped && completedSteps.length === sequence.length && sequence.length) {
    try {
      const after = await detectChallenge(cdp);
      if (after.detected) return await laneBHandoff(cdp, opts, sequence, sequence.length, completedSteps, after);
    } catch (error) {
      return laneBProbeFailure(error);
    }
  }
  return { completed: !stopped, results, receipts, destructivePolicy: dangerCore.decisionForSteps(sequence), ...(policyAudit.length ? { policyAudit } : {}), ...(stopped || {}),
    ...(guardObservations.length ? { replayTrust: { anchors: guardObservations } } : {}) };
}

// map bridge methods -> Lane B CDP. Returns the same shape the bridge expects.
async function handle(method, p, timeout) {
  p = p || {};
  const routedMethod = method === "screenshot" ? "captureTab" : method;
  const captureFile = routedMethod === "captureTab" && p.toFile
    ? containedPath(OUT_DIR, p.toFile)
    : null;
  const wantVisible = method === "show" || method === "laneBShow" || p.visible === true;
  const critical = ["do", "executeJs", "clickSelector", "clickVision"].includes(routedMethod) ||
    CRITICAL_RPC_METHODS.includes(routedMethod) || classifyModality(routedMethod, null) !== null;
  const startedAt = Date.now(); const verdict = laneFirewall(routedMethod, p, null);
  if (critical && !verdict.allow) return laneDenied(verdict, routedMethod, p, null, startedAt);
  const actionId = critical ? laneActionId() : null;
  const policyAudit = critical && routedMethod !== "do" ? lanePolicyEvents(routedMethod, p, null, actionId) : [];
  const finish = (result) => {
    result = result && typeof result === "object" ? result : { value: result };
    if (critical && routedMethod !== "do" && routedMethod !== "executeJs" && !result.receipt) result.receipt = laneReceipt(routedMethod, p, null, startedAt, "allow", result.ok !== false, actionId);
    if (policyAudit.length) result.policyAudit = [...(Array.isArray(result.policyAudit) ? result.policyAudit : []), ...policyAudit];
    return result;
  };
  const observeWithoutEvidence = (result) => ({ ...result, ...LANE_B_NO_EVIDENCE });
  const key = laneKey(p);
  const withNotice = (result) => {
    const notice = notices.get(key);
    if (notice && result && typeof result === "object" && !Array.isArray(result)) { notices.delete(key); result.laneBNotice = notice; }
    return result;
  };
  if (wantVisible) return withNotice(await showFor(key, p));
  await ensure();
  if (TAB_METHODS.has(routedMethod)) return withNotice(await handleTabMethod(routedMethod, key, p));
  const tab = await resolveTab(key, p);
  const result = await runOnTab(tab, (cdp) => dispatchOnTab(cdp));
  if (result && typeof result === "object" && !Array.isArray(result) && result.tabId == null && !["executeJs"].includes(routedMethod)) result.laneBTabId = tab.tabId;
  await maybeAutoHide(key, tab);
  if (routedMethod === "navigate" || routedMethod === "goto") { try { tab.url = result.url || tab.url; } catch {} }
  return withNotice(result);
  async function dispatchOnTab(cdp) {
  switch (routedMethod) {
    case "navigate": case "goto": {
      await gotoLoaded(cdp, p.url);
      const r = { url: await ev(cdp, "location.href") };
      try {
        const challenge = await detectChallenge(cdp);
        if (challenge.detected) {
          audit("handoff_required type=" + challenge.type + " url=" + r.url);
          return finish(await laneBHandoff(cdp, p, [], 0, [], challenge));
        }
      } catch (error) {
        return finish(laneBProbeFailure(error));
      }
      if (/accounts\.google\.com|\/(?:signin|login)(?:[/?#]|$)|\/sorry(?:[/?#]|$)/i.test(String(r.url || ""))) {
        r.human_needed = true;
        r.kind = "login";
        r.hint = "Lane B hit a login wall. Call {method:'show'} to bring Lane B visible, log in once, then retry.";
        audit("human_needed kind=login url=" + r.url);
      }
      try { const sk = experience && experience.findSkills({ url: r.url }); if (sk && sk.length) r.skillsAvailable = sk.map((s) => ({ id: s.id, oneLine: s.oneLine, confidence: s.confidence, risk: s.risk, reasonMatched: s.reasonMatched })); } catch {}
      return finish(r);
    }
    case "getPageText": { return observeWithoutEvidence({ text: await ev(cdp, "document.body && document.body.innerText || ''") }); }
    case "perceive": {
      const max = Math.max(10, Math.min(200, Number(p.max || 80)));
      const raw = await ev(cdp, `(() => {
        const els = [...document.querySelectorAll('a,button,input,textarea,select,[role="button"],[role="checkbox"],[role="dialog"] button,[onclick]')];
        const out = [];
        let idx = 0;
        for (const el of els) {
          if (out.length >= ${max}) break;
          const r = el.getBoundingClientRect();
          const cs = getComputedStyle(el);
          if (cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) <= 0.05 || (r.width < 2 && r.height < 2)) continue;
          idx += 1;
          const ref = 'e' + idx;
          el.setAttribute('data-dragon-ref', ref);
          const dlg = el.closest('[role="dialog"],[aria-modal="true"],.modal');
          const name = (el.getAttribute('aria-label') || el.innerText || el.value || el.getAttribute('placeholder') || el.getAttribute('name') || el.id || '').trim().replace(/\\s+/g, ' ').slice(0, 120);
          out.push({
            ref,
            role: el.getAttribute('role') || el.tagName.toLowerCase(),
            name,
            selector: el.id ? ('#' + el.id) : (el.getAttribute('data-action') ? ('[data-action="' + el.getAttribute('data-action') + '"]') : el.tagName.toLowerCase()),
            inDialog: Boolean(dlg),
            dialogLabel: dlg ? (dlg.getAttribute('aria-label') || (dlg.querySelector('h1,h2,h3') && dlg.querySelector('h1,h2,h3').innerText) || 'dialog').slice(0, 80) : null,
            x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height),
          });
        }
        return JSON.stringify({ url: location.href, title: document.title, text: (document.body && document.body.innerText || '').slice(0, 4000), elements: out, source: 'dom' });
      })()`);
      return observeWithoutEvidence(JSON.parse(raw));
    }
    case "getHtml": { return observeWithoutEvidence({ html: await ev(cdp, "document.documentElement.outerHTML") }); }
    case "executeJs": { return finish({ value: await ev(cdp, p.code || p.expression || p.js || "null") }); }
    case "trustedClick": { if (p.x != null) await clickXY(cdp, p.x, p.y); else if (p.text) await clickByText(cdp, p.text); return finish({ clicked: true }); }
    case "scroll": { return finish(await trustedScroll(cdp, p.scroll || p)); }
    case "drag": { return finish({ ok: false, code: "DRAG_UNSUPPORTED", reason: "not-supported-on-lane-b" }); }
    case "clickVision": { return finish(await clickVision(cdp, p.description || p.text || p.target, p)); }
    case "clickSelector": { const r = JSON.parse(await ev(cdp, `(()=>{const e=document.querySelector(${JSON.stringify(p.selector)});if(!e)return JSON.stringify({f:0});const b=e.getBoundingClientRect();return JSON.stringify({f:1,x:Math.round(b.left+b.width/2),y:Math.round(b.top+b.height/2)})})()`)); if (!r.f) throw new Error("selector not found"); await clickXY(cdp, r.x, r.y); return finish({ clicked: true }); }
    case "trustedType": { if (p.selector) await ev(cdp, `(()=>{const e=document.querySelector(${JSON.stringify(p.selector)});if(e){e.focus();}})()`); await cdp.send("Input.insertText", { text: p.text || "" }); return finish({ typed: true }); }
    case "uploadFile": {
      const files = [].concat(p.path);
      if (!files.length || files.some((f) => !fs.existsSync(f))) {
        const e = new Error("lane-b: upload file not found: " + files.join(", ")); e.code = "FILE_NOT_FOUND"; throw e;
      }
      const root = (await cdp.send("DOM.getDocument")).root;
      const nodeId = root?.nodeId && p.selector
        ? (await cdp.send("DOM.querySelector", { nodeId: root.nodeId, selector: String(p.selector) })).nodeId : 0;
      if (!nodeId) {
        const e = new Error("lane-b: file input not found: " + String(p.selector || "")); e.code = "INPUT_NOT_FOUND"; throw e;
      }
      await cdp.send("DOM.setFileInputFiles", { nodeId, files });
      return finish({ ok: true });
    }
    case "captureTab": {
      // Lane B captures are never evidence (no C2 masks, no attestation), so they carry no
      // DOM state identity either; the absence is typed instead of silent.
      const noDomIdentity = { domHash: null, domStable: false,
        domError: "DOM_HASH_UNAVAILABLE: Lane B captures are not evidence (LANE_B_NO_EVIDENCE); capture in Lane A for a state identity" };
      const s = await cdp.send("Page.captureScreenshot", { format: "jpeg", quality: 60 });
      if (captureFile) {
        const bytes = Buffer.from(s.data, "base64");
        fs.mkdirSync(path.dirname(captureFile), { recursive: true }); fs.writeFileSync(captureFile, bytes);
        return observeWithoutEvidence({ savedTo: captureFile, bytes: bytes.length,
          sha256: require("node:crypto").createHash("sha256").update(bytes).digest("hex"), ...noDomIdentity });
      }
      return observeWithoutEvidence({ dataUrl: "data:image/jpeg;base64," + s.data, ...noDomIdentity });
    }
    case "do": { const execution = await runSteps(p.steps, cdp, p);
      const capture = experience && experience.maybeCapture ? experience.maybeCapture(p.steps, execution, { remember: p.remember }) : null;
      return { ...execution, lane: "B", capture }; }
    default: throw new Error("lane-b: method not supported on Lane B: " + method);
  }
  }
}

module.exports = { decideLane, isRestrictedSurface, handle, runSteps, shutdown, closeSession, laneKey, GLOBAL_METHODS,
  _state: () => S, _tabs: () => tabs, _janitor: janitor,
  _limits: { MAX_TABS_PER_SESSION, MAX_TABS_TOTAL, TAB_IDLE_MS, SHOWN_TAB_IDLE_MS } };
