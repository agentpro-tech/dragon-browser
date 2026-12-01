#!/usr/bin/env node
// ─────────────────────────────────────────────────────────────────────────────
// Dragon Browser — MCP server (stdio).
// ─────────────────────────────────────────────────────────────────────────────
// Exposes Dragon Browser as first-class MCP tools so an MCP client (Claude Desktop,
// Cowork, Claude Code) can drive the browser via `mcp__dragon__*` instead of hand-rolled
// HTTP/osascript calls. Transport = newline-delimited JSON-RPC 2.0 over stdin/stdout
// (the MCP stdio transport). Zero dependencies — proxies every tool to the local
// Dragon Browser HTTP bridge at http://127.0.0.1:9233/rpc (pragmatic loopback link;
// the bridge still owns the WS connection to the Chrome extension).
//
// Packaged as a Desktop Extension (.mcpb): the client auto-spawns this process — no
// manual `node server.js`, no manual port. The bridge (server.js) must also be running
// and the extension loaded (that half drives the real browser).

const RPC = process.env.DRAGON_RPC || 'http://127.0.0.1:9233/rpc';
const SERVER_NAME = 'dragon-browser';
const SERVER_VERSION = '2.2.0';
const PROTOCOL = '2025-06-18';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';

function rpcToken() {
  if (process.env.DRAGON_RPC_TOKEN) return String(process.env.DRAGON_RPC_TOKEN);
  const dir = process.env.DRAGON_AUTH_DIR || path.join(os.homedir(), '.dragon-browser', 'auth');
  try { return fs.readFileSync(path.join(dir, 'token'), 'utf8').trim(); } catch { return ''; }
}

// P1 (2026-06-27 CASE): fold the single-source capability manifest into the tool
// descriptions every MCP client sees, so any agent grasps Dragon's full surface
// without trial-and-error. Robust CJS-in-ESM load with a no-op fallback.
import { createRequire } from 'node:module';
let cap = { doGrammarShort: () => '', rpcCatalogShort: () => '', gotchasShort: () => '', text: () => '', manifest: () => ({}), r1aSummary: () => undefined };
try { cap = createRequire(import.meta.url)('./capabilities.cjs'); } catch (e) {}
const CORRELATION_PROPERTIES = {
  taskId: { type: 'string', maxLength: 200, description: 'untrusted task label echoed in receipt.correlation' },
  coverageDimension: { type: 'string', maxLength: 200, description: 'untrusted coverage-dimension label echoed in receipt.correlation' },
  variant: { type: 'string', maxLength: 200, description: 'untrusted variant label echoed in receipt.correlation' },
  correlationId: { type: 'string', maxLength: 200, description: 'joins receipt actions to timestamped contentHash evidence' },
  revision: { type: 'string', maxLength: 200, description: 'caller-known app revision label; distinct from receipt.env.build' },
};
function correlationArgs(args) {
  const out = {};
  for (const key of Object.keys(CORRELATION_PROPERTIES)) if (args[key] !== undefined) out[key] = args[key];
  return out;
}

// 1.12: every MCP client process is one agent; its calls carry an agent key so Lane B gives it a tab
// of its own even when it passes no sessionId (before, all MCP agents shared one Lane B tab).
function agentKey() {
  const slug = String(clientName || 'agent').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'agent';
  return 'mcp-' + slug + '-' + process.pid;
}
async function rpc(method, params = {}, timeout) {
  const body = { method, params };
  if (timeout) body.timeout = timeout;
  const token = rpcToken();
  const r = await fetch(RPC, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Dragon-Agent': agentKey(), ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: JSON.stringify(body) })
    .then((x) => x.json())
    .catch((e) => ({ ok: false, error: 'Dragon bridge unreachable at ' + RPC + ' — is `node server.js` running? (' + String(e) + ')' }));
  return r;
}

// Observation RPCs a QA executor calls by name. In the 2026-10-27/28 Team QA canary, getPageText and getConsole
// called as MCP tools came back "No such tool available", which Team QA's attestation counts as TOOL_FAILED: the
// whole GUI Executor dispatch was ungraded. They are thin proxies of the bridge RPCs of the same name.
const OBSERVE_TOOLS = {
  getPageText: {
    description: 'Read the visible text of a tab (innerText, up to maxLength characters) with timestamped contentHash evidence. Same as dragon_rpc {method:"getPageText"}.',
    properties: { maxLength: { type: 'number' } },
  },
  getConsole: {
    description: 'Read the tab\'s console messages and page errors (errorsOnly, since a cursor, maxBytes) with timestamped contentHash evidence. Same as dragon_rpc {method:"getConsole"}.',
    properties: { errorsOnly: { type: 'boolean' }, since: { type: 'number' }, maxBytes: { type: 'number' } },
  },
  getNetwork: {
    description: 'Read the tab\'s network requests with timestamped contentHash evidence. Opt-in filters: types (CDP resource types, e.g. ["XHR","Fetch"] for API traffic), match (URL substring), methods, minStatus, failedOnly, since, maxBytes. summary:true returns counts per origin (ok 2xx/3xx with the latest time, failed, other) instead of the requests. Same as dragon_rpc {method:"getNetwork"}.',
    properties: { types: { type: 'array', items: { type: 'string' } }, match: { type: 'string' }, methods: { type: 'array', items: { type: 'string' } }, minStatus: { type: 'number' }, failedOnly: { type: 'boolean' }, since: { type: 'number' }, maxBytes: { type: 'number' }, summary: { type: 'boolean' } },
  },
  getPageIdentity: {
    description: 'Read what identifies the deployed build of a tab without the page: the HTML\'s sha256 and size, whether it runs uncut from <html to </html>, every <script> block\'s and <link>/<script> start tag\'s raw attributes in document order (and the buildId of a __NEXT_DATA__ block), with timestamped contentHash evidence. Same as dragon_rpc {method:"getPageIdentity"}.',
    properties: {},
  },
};
// R1a: forced environment states, isolated-world sensors, the native frame window and the paint-ordered
// snapshot, as tools named after their RPC (env.set → envSet). Thin proxies; the session triple
// (sessionId, nonce, browserInstanceId) passes through like every other trusted action.
const R1A_TOOLS = {
  envSet: { method: 'env.set', description: 'Force environment conditions on a tab for the current case (network/offline, cpu rate, timezone, locale, media dark/reduced-motion, request rules hold|delay|fail|respond by URL pattern; animation playbackRate on role:"evidence" tabs only). Read back in an isolated world; every receipt of the tab records them in env.conditions. Call envReset at the end of the case. Same as dragon_rpc {method:"env.set"}.',
    properties: { network: {}, cpu: {}, timezone: { type: ['string', 'null'] }, locale: { type: ['string', 'null'] }, media: {}, animation: {}, requests: {}, role: { type: 'string', enum: ['test', 'evidence'] }, caseId: { type: 'string' }, ttlMs: { type: 'number' } } },
  envGet: { method: 'env.get', description: 'Read a tab\'s forced conditions, a fresh readback, held requests and recent rule outcomes. Same as dragon_rpc {method:"env.get"}.', properties: { readback: { type: 'boolean' }, cpu: { type: 'boolean' } } },
  envRelease: { method: 'env.release', description: 'Let held requests continue (all, one ruleId, or one requestId). Same as dragon_rpc {method:"env.release"}.', properties: { ruleId: { type: 'string' }, requestId: { type: 'string' } } },
  envReset: { method: 'env.reset', description: 'End the case on a tab: release held requests, stop sensors and frame windows, restore every condition to its default and confirm it by readback (atDefault). Same as dragon_rpc {method:"env.reset"}.', properties: {} },
  sensorsStart: { method: 'sensors.start', description: 'Install isolated-world sensors (mutation, resize, visibility v2, long-animation-frame, event timing, input, focus, scroll) plus layout-shift and Animation events; page scripts cannot see or stop them. Same as dragon_rpc {method:"sensors.start"}.', properties: { kinds: { type: 'array', items: { type: 'string' } }, watch: { type: 'string' }, maxTargets: { type: 'number' }, stream: { type: 'string', enum: ['auto', 'page'] } } },
  sensorsRead: { method: 'sensors.read', description: 'Read sensor events after a cursor; every t is unix-epoch ms, the clock frames and input use. Same as dragon_rpc {method:"sensors.read"}.', properties: { since: { type: 'number' }, max: { type: 'number' }, kinds: { type: 'array', items: { type: 'string' } } } },
  sensorsStop: { method: 'sensors.stop', description: 'Stop the sensors of a tab (the events stay readable). Same as dragon_rpc {method:"sensors.stop"}.', properties: {} },
  framesStart: { method: 'frames.start', description: 'Open a native frame window (high-frequency, low-resolution screencast frames with compositor timestamps) just before an action. Default maskMode is "off"; pass maskMode:"secrets"|"strict" or mask:true when masking is desired. Same as dragon_rpc {method:"frames.start"}.', properties: { maxWidth: { type: 'number' }, quality: { type: 'number' }, everyNthFrame: { type: 'number' }, maxMs: { type: 'number' }, maxFrames: { type: 'number' }, maskMode: { type: 'string', enum: ['off', 'secrets', 'strict'] }, mask: { description: 'shorthand: false="off", true="strict", or "off"|"secrets"|"strict"' } } },
  framesMark: { method: 'frames.mark', description: 'Mark the open frame window (trusted actions mark it by themselves). Same as dragon_rpc {method:"frames.mark"}.', properties: { label: { type: 'string' } } },
  framesStop: { method: 'frames.stop', description: 'Close the frame window and keep only flagged frames (keep ranges in unix-epoch ms, plus clean edge frames); the rest is discarded, the kept frames are written to the bounded frame store. Same as dragon_rpc {method:"frames.stop"}.', properties: { keep: {}, edges: { type: 'boolean' }, maxKeep: { type: 'number' } } },
  framesTrial: { method: 'frames.trial', description: 'One probe trial in ONE call: open the sensors and the frame window, run `steps` (the action, through the do engine; its trusted input marks the window), read `sample` before and at each `at` offset after the mark, keep the window open to +afterMs (longer while the network or the DOM is busy, up to +maxMs), then keep the frames, close the window, read the trial\'s sensor events (maxEvents, the rest by sensorsRead from cursor) and stop what it started. No caller latency falls inside the window. Same as dragon_rpc {method:"frames.trial"}.',
    properties: { steps: { type: 'array', items: { type: 'object' } }, setup: { type: 'array', items: { type: 'object' } }, sample: { type: 'object' }, window: { type: 'object' }, extendWhile: { type: 'array', items: { type: 'string' } },
      sensors: { type: 'object' }, frames: { type: 'object' }, keep: {}, edges: { type: 'boolean' }, maxKeep: { type: 'number' }, maxEvents: { type: 'number' }, maskMode: { type: 'string', enum: ['off', 'secrets', 'strict'] }, mask: { description: 'shorthand: false="off", true="strict", or "off"|"secrets"|"strict"' } } },
  paintSnapshot: { method: 'paintSnapshot', description: 'Confirm an element is really shown: DOMSnapshot with paint order, its visibility chain, viewport and clipping, and whether a later-painted box covers it at five points. Same as dragon_rpc {method:"paintSnapshot"}.', properties: { selector: { type: 'string' }, nth: { type: 'number' }, all: { type: 'boolean' } } },
};
const R1A_SESSION_PROPERTIES = { sessionId: { type: 'string' }, nonce: { type: 'string' }, browserInstanceId: { type: 'string' } };
// R1a page helpers: code sent once, called by name in do / framesTrial steps ({call:"<name>", args?, as?}).
const HELPERS_DEFINE_TOOL = {
  name: 'helpersDefine',
  description: 'Define page helpers once: {helpers: {"<name>": "<function expression>"}}, or {pack: {path, sha256}} to have the bridge read them from a local helper pack (a JSON file under its pack roots; the hash must match). A do or framesTrial step {call:"<name>", args?:[...], as?:"<label>"} then runs (<body>)(...args) as a read; each such result names the code that ran (helper:{name,sha256}). A name ending in @<hex> must match the start of its body\'s sha-256. Same as dragon_rpc {method:"helpers.define"}.',
  inputSchema: { type: 'object', properties: { helpers: { type: 'object' }, pack: { type: 'object', properties: { path: { type: 'string' }, sha256: { type: 'string' } } } } },
};

// A number the model wrote as a string ("tabId": "1016851906") is read as the number it names.
const NUMERIC_ARGS = ['tabId', 'maxLength', 'maxBytes', 'since', 'minStatus'];
function observeParams(args) {
  const { timeout, ...params } = args;
  for (const key of NUMERIC_ARGS) if (typeof params[key] === 'string' && /^\d+$/.test(params[key].trim())) params[key] = Number(params[key].trim());
  return { params, timeout };
}

// ── tool catalog (schemas the client sees) ──────────────────────────────────
const TOOLS = [
  {
    name: 'do',
    description: 'Run a Dragon `do` macro: a chain of GUI steps in ONE round-trip. Receipt-emitting steps echo optional taskId/coverageDimension/variant/correlationId/revision and include receipt.env. Returns {completed, results, receipts, reads?, asserts?, snapshot?}. Primary QA tool — pack a whole test case into one call. Read the page with `perceive` first and click by its refs. Before building steps, check flowsAvailable from navigate/openTab and runFlow if one fits; a chain you will repeat on this site → saveFlow it. ' + cap.doGrammarShort(),
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, steps: { type: 'array', items: { type: 'object' } }, snapshot: { type: 'boolean' }, brief: { type: 'boolean', description: 'answer with brief receipts (the full ones are in the audit ledger), no duplicate receipts/reads, no snapshot' }, remember: { type: 'boolean', description: 'request skill capture, subject to the bridge safety and dedup gates' }, timeout: { type: 'number', description: 'ms, default 40000' }, ...CORRELATION_PROPERTIES }, required: ['tabId', 'steps'] },
  },
  {
    name: 'perceive',
    description: 'FIRST CHOICE for reading a page: fast and compact, with refs to click in one `do`; prefer it to getPageHtml/executeJs (slower, far more tokens). Read Page Intel: the live DOM element tree with geometry, element states, collision-safe refs, explicit truncation, and honest shadow/frame/canvas-region limits. source is always "dom". Legacy frames:"all" means same-origin frames only; inaccessible cross-origin frames are not read and are reported by crossOriginFrames.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, max: { type: 'number' }, viewport: { type: 'string', enum: ['visible', 'document'] }, frames: { type: 'string', enum: ['all', 'none'], description: '"all" traverses same-origin frames only and reports inaccessible frames in crossOriginFrames' }, shadow: { type: 'boolean' } }, required: ['tabId'] },
  },
  {
    name: 'elementTree',
    description: 'Canonical Page Intel tree: read the live DOM element tree with geometry, element states, and collision-safe stable refs. source is always "dom"; honest shadow/frame/canvas-region limits. Legacy frames:"all" means same-origin frames only; inaccessible cross-origin frames are reported by crossOriginFrames.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, max: { type: 'number' }, viewport: { type: 'string', enum: ['visible', 'document'] }, frames: { type: 'string', enum: ['all', 'none'], description: '"all" traverses same-origin frames only and reports inaccessible frames in crossOriginFrames' }, shadow: { type: 'boolean' } }, required: ['tabId'] },
  },
  {
    name: 'a11yTree',
    description: 'DEPRECATED v1.5 alias for elementTree — routes intact to elementTree; removal targeted no earlier than v1.6. Use elementTree. Returns the same DOM-only element tree with geometry and stable refs.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, max: { type: 'number' }, viewport: { type: 'string', enum: ['visible', 'document'] }, frames: { type: 'string', enum: ['all', 'none'], description: '"all" traverses same-origin frames only and reports inaccessible frames in crossOriginFrames' }, shadow: { type: 'boolean' } }, required: ['tabId'] },
  },
  {
    name: 'resolveRef',
    description: 'Resolve a stable Page Intel element ref after rerender; returns REF_STALE when gone or REF_AMBIGUOUS rather than silently choosing a collision.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, ref: { type: 'string' } }, required: ['tabId', 'ref'] },
  },
  {
    name: 'scanPage',
    description: 'B1b Fast Page Intel: read a page as semantic chunks (heading/section/article/list/table, bounded block fallback, never mid-sentence) under caller-owned time/byte/token budgets (default 5000ms/512KiB/8000 tokensEst). B1a scope: open shadow + same-origin frames only; cross-origin frames are counted in crossOriginFrames, never read. contentHash dedupe; pass a prior opaque revision as `since` to omit unchanged chunks and mark changed same-ref chunks stale. Observe-only; never auto-retries.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, budget: { type: 'object', properties: { timeMs: { type: 'number' }, bytes: { type: 'number' }, tokens: { type: 'number' } } }, scope: { type: 'object', properties: { viewport: { type: 'string', enum: ['document', 'visible'] }, frames: { type: 'string', enum: ['all', 'none'] }, shadow: { type: 'boolean' } } }, since: { type: 'string' }, cursor: { type: 'string' }, cancelToken: { type: 'string' } }, required: ['tabId'] },
  },
  {
    name: 'scanSite',
    description: 'B1b sequential same-tab BFS over one controlled tab. tabId required; optional startUrl navigates that tab. Same-origin is absolute; robots.txt is respected by default (skippedByRobots); a caller allowlist of regex strings matches pathname+query (skippedByAllowlist). Depth/page caps (default maxDepth=2, maxPages=10); a visited set breaks cycles. Page errors are recorded without automatic retry; returns a serializable checkpoint for caller-driven resume. Cancel by re-issuing with {cancelToken,cancel:true}.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, startUrl: { type: 'string' }, maxDepth: { type: 'number' }, maxPages: { type: 'number' }, budget: { type: 'object' }, allowlist: { type: 'array', items: { type: 'string' } }, respectRobots: { type: 'boolean' }, resume: { type: 'object' }, cancelToken: { type: 'string' }, cancel: { type: 'boolean' } }, required: ['tabId'] },
  },
  {
    name: 'screenshot',
    description: 'Capture a screenshot of a tab. Default maskMode is "off" (unmasked, never blacks out iframes or inputs — the agent decides when privacy masking is needed via maskMode:"secrets"|"strict" or mask:true). Without `toFile` it returns the image plus a JSON block; with `toFile` the bridge writes the image (path relative to DRAGON_OUT_DIR) and returns {savedTo, bytes, sha256, ...}. Both carry QA state identity: domHash = SHA-256 of the page DOM read right after the shutter, domStable = the DOM was unchanged across the capture window (re-capture when false for a settled-state receipt), and timestamped evidence with correlationId and contentHash. For a QA state receipt use screenshot.sha256 = sha256 (toFile) and domHash = domHash.',
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, toFile: { type: 'string', description: 'path to write PNG/JPEG, inside DRAGON_OUT_DIR' }, format: { type: 'string', enum: ['png', 'jpeg'] }, quality: { type: 'number' }, maxWidth: { type: 'number', description: 'shrink a wider image to this width' }, evidence: { type: 'boolean', description: 'evidence size: JPEG 70, at most 1280 px wide' }, domHash: { type: 'boolean', description: 'default true; false skips the DOM identity reads' }, maskMode: { type: 'string', enum: ['off', 'secrets', 'strict'], description: 'default "off"; "secrets" masks real secret fields without blacking out iframes; "strict" enables full C2 mask (secrets, PII, unreadable iframes)' }, mask: { description: 'shorthand for maskMode: false="off", true="strict", or "off"|"secrets"|"strict"' }, correlationId: CORRELATION_PROPERTIES.correlationId }, required: ['tabId'] },
  },
  {
    name: 'listTabs',
    description: 'List open browser tabs ({tabId,url,title,active,windowId,groupId,sessionId}). Optionally filter by windowId, sessionId, or groupId.',
    inputSchema: { type: 'object', properties: { windowId: { type: 'number' }, sessionId: { type: 'string' }, groupId: { type: 'number' } } },
  },
  {
    name: 'runFlow',
    description: 'Replay a saved named flow (a parameterised `do` sequence). Substitutes {{param}} placeholders, then runs `do`. navigate/openTab list the flows saved for that site in flowsAvailable; findFlows {url} via dragon_rpc does the same.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' }, tabId: { type: 'number' }, params: { type: 'object' } }, required: ['name', 'tabId'] },
  },
  {
    name: 'saveFlow',
    description: 'Save a reusable named flow = {name, steps:[...], defaults?, site?}. Use {{param}} placeholders in step strings; fill them at runFlow time. Save any sequence you expect to run again (a do result with reuseHint means you already have). site (URL or host; defaults to the first goto, else the tab\'s page via tabId) makes navigate list it in flowsAvailable.',
    inputSchema: { type: 'object', properties: { name: { type: 'string' }, steps: { type: 'array' }, defaults: { type: 'object' }, site: { type: 'string' }, tabId: { type: 'number' }, doOpts: { type: 'object' } }, required: ['name', 'steps'] },
  },
  ...Object.entries(OBSERVE_TOOLS).map(([name, t]) => ({
    name, description: t.description,
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, ...t.properties, correlationId: CORRELATION_PROPERTIES.correlationId }, required: ['tabId'] },
  })),
  HELPERS_DEFINE_TOOL,
  ...Object.entries(R1A_TOOLS).map(([name, t]) => ({
    name, description: t.description,
    inputSchema: { type: 'object', properties: { tabId: { type: 'number' }, ...t.properties, ...R1A_SESSION_PROPERTIES, ...CORRELATION_PROPERTIES }, required: name === 'paintSnapshot' ? ['tabId', 'selector'] : ['tabId'] },
  })),
  {
    name: 'dragon_rpc',
    description: 'Call ANY Dragon Browser RPC method directly. Read pages with perceive (tool) or getPageText rather than getPageHtml/executeJs; Lane B (restricted pages like the Web Store, or lane:"B"/silent) gives each agent its own tab: openTab/listTabs/closeTab with lane:"B" manage them; close tabs you no longer need; answers may carry `hints` (PREFER_PERCEIVE, SAVE_FLOW) — follow them. Receipt actions accept taskId/coverageDimension/variant/correlationId/revision; captureTab/getPageText/getPageHtml/getPageIdentity/getConsole/getNetwork return timestamped contentHash evidence. QA receipts: screenshot/captureTab return domHash + domStable (and sha256 with toFile); domHash {tabId} waits for a settled DOM hash; getNetwork takes {types:["XHR","Fetch"], match, methods, minStatus, maxBytes} to return only API traffic. ' + cap.rpcCatalogShort() + ' Use when no dedicated tool above fits.',
    inputSchema: { type: 'object', properties: { method: { type: 'string' }, params: { type: 'object', description: 'method parameters; see help.evidenceContract for coverage/evidence fields' }, timeout: { type: 'number' } }, required: ['method'] },
  },
  {
    name: 'runTask',
    description: 'Delegate an end-to-end web goal to Dragon 2.0 Native Agent (`dragon.task.start`): automatically chooses fastest safe lane (OAuth API -> WebMCP -> Network X-Ray -> Compiled 0-LLM Skill -> System-1 Reflex -> OAuth/BYOK LLM), enforces prompt-injection shield & C3, and opens 1-Tap Human Relay on CAPTCHA/2FA.',
    inputSchema: {
      type: 'object',
      properties: {
        goal: { type: 'string', description: 'Natural language goal to accomplish' },
        startUrl: { type: 'string', description: 'Optional starting URL' },
        authMode: { type: 'string', enum: ['auto', 'mixer_oauth', 'byok'] },
        engine: { type: 'string', description: 'Optional engine (codex, claude, openai, anthropic, gemini)' },
        maxSteps: { type: 'number' },
        maxUsd: { type: 'number' },
        allowedOrigins: { type: 'array', items: { type: 'string' } },
      },
      required: ['goal'],
    },
  },
  {
    name: 'handoffList',
    description: 'List active 1-Tap Human-in-the-Loop handoffs waiting for user completion (CAPTCHA, OTP, Passkey, C3 payment, Co-Browse).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workspaceManage',
    description: 'Manage Dragon 2.0 24/7 Living Workspaces (create, list, get, snapshot, fork, rollback, archive, coBrowse).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'list', 'get', 'snapshot', 'fork', 'rollback', 'archive', 'coBrowse'] },
        name: { type: 'string' },
        from: { type: 'string' },
        newName: { type: 'string' },
        snapshotId: { type: 'string' },
        label: { type: 'string' },
      },
      required: ['action'],
    },
  },
  {
    name: 'help',
    description: 'Return Dragon Browser\'s full capability manifest — every `do` step form, every RPC method, the gotchas, and the Lane A/B model. Call this ONCE at the start of any browser task to use Dragon to its full surface (single source of truth, never drifts from the code).',
    inputSchema: { type: 'object', properties: {} },
  },
];

// Large results go out as compact JSON: indentation alone can push a diagnostic page past an MCP client's
// tool-output limit (a Claude Code QA executor then cannot read it at all).
const MCP_PRETTY_LIMIT = 24000;
function textResult(obj) {
  if (typeof obj === 'string') return { content: [{ type: 'text', text: obj }] };
  const pretty = JSON.stringify(obj, null, 2);
  return { content: [{ type: 'text', text: pretty.length > MCP_PRETTY_LIMIT ? JSON.stringify(obj) : pretty }] };
}

async function callTool(name, args) {
  args = args || {};
  if (name === 'do') return textResult(await rpc('do', { tabId: args.tabId, steps: args.steps, ...(args.snapshot != null ? { snapshot: args.snapshot } : {}), ...(args.brief === true ? { brief: true } : {}), ...(args.remember !== undefined ? { remember: args.remember } : {}), ...correlationArgs(args) }, args.timeout));
  if (name === 'helpersDefine') return textResult(await rpc('helpers.define', { ...(args.helpers !== undefined ? { helpers: args.helpers } : {}), ...(args.pack !== undefined ? { pack: args.pack } : {}) }));
  if (name === 'perceive') return textResult(await rpc('perceive', { tabId: args.tabId, max: args.max || 80, ...(args.viewport ? { viewport: args.viewport } : {}), ...(args.frames ? { frames: args.frames } : {}), ...(args.shadow != null ? { shadow: args.shadow } : {}) }));
  if (name === 'elementTree') return textResult(await rpc('elementTree', { tabId: args.tabId, ...(args.max != null ? { max: args.max } : {}), ...(args.viewport ? { viewport: args.viewport } : {}), ...(args.frames ? { frames: args.frames } : {}), ...(args.shadow != null ? { shadow: args.shadow } : {}) }));
  if (name === 'a11yTree') return textResult(await rpc('a11yTree', { tabId: args.tabId, ...(args.max != null ? { max: args.max } : {}), ...(args.viewport ? { viewport: args.viewport } : {}), ...(args.frames ? { frames: args.frames } : {}), ...(args.shadow != null ? { shadow: args.shadow } : {}) }));
  if (name === 'resolveRef') return textResult(await rpc('resolveRef', { tabId: args.tabId, ref: args.ref }));
  if (name === 'scanPage') return textResult(await rpc('scanPage', { tabId: args.tabId, ...(args.budget ? { budget: args.budget } : {}), ...(args.scope ? { scope: args.scope } : {}), ...(args.since != null ? { since: args.since } : {}), ...(args.cursor != null ? { cursor: args.cursor } : {}), ...(args.cancelToken != null ? { cancelToken: args.cancelToken } : {}) }, args.timeout));
  if (name === 'scanSite') return textResult(await rpc('scanSite', { tabId: args.tabId, ...(args.startUrl != null ? { startUrl: args.startUrl } : {}), ...(args.maxDepth != null ? { maxDepth: args.maxDepth } : {}), ...(args.maxPages != null ? { maxPages: args.maxPages } : {}), ...(args.budget ? { budget: args.budget } : {}), ...(args.allowlist ? { allowlist: args.allowlist } : {}), ...(args.respectRobots != null ? { respectRobots: args.respectRobots } : {}), ...(args.resume ? { resume: args.resume } : {}), ...(args.cancelToken != null ? { cancelToken: args.cancelToken } : {}), ...(args.cancel != null ? { cancel: args.cancel } : {}) }, args.timeout));
  if (name === 'listTabs') return textResult(await rpc('listTabs', { windowId: args.windowId, sessionId: args.sessionId, groupId: args.groupId }));
  if (name === 'runFlow') return textResult(await rpc('runFlow', { name: args.name, tabId: args.tabId, params: args.params || {} }, args.timeout));
  if (name === 'saveFlow') return textResult(await rpc('saveFlow', { name: args.name, steps: args.steps, defaults: args.defaults || {}, ...(args.doOpts ? { doOpts: args.doOpts } : {}), ...(args.site ? { site: args.site } : {}), ...(args.tabId != null ? { tabId: args.tabId } : {}) }));
  if (name === 'runTask') return textResult(await rpc('dragon.task.start', { goal: args.goal, ...(args.startUrl ? { startUrl: args.startUrl } : {}), ...(args.authMode ? { authMode: args.authMode } : {}), ...(args.engine ? { engine: args.engine } : {}), ...(args.maxSteps != null ? { maxSteps: args.maxSteps } : {}), ...(args.maxUsd != null ? { maxUsd: args.maxUsd } : {}), ...(args.allowedOrigins ? { allowedOrigins: args.allowedOrigins } : {}) }, args.timeout || 120000));
  if (name === 'handoffList') return textResult(await rpc('handoff.list', {}));
  if (name === 'workspaceManage') return textResult(await rpc('workspace.' + args.action, args));
  if (name === 'help') return textResult(Object.assign({ r1a: cap.r1aSummary() }, { text: cap.text() }, cap.manifest()));
  if (name === 'dragon_rpc') return textResult(await rpc(args.method, await withAutoSession(args.method, args.params || {}), args.timeout));
  if (Object.prototype.hasOwnProperty.call(OBSERVE_TOOLS, name)) { const { params, timeout } = observeParams(args); return textResult(await rpc(name, params, timeout)); }
  if (Object.prototype.hasOwnProperty.call(R1A_TOOLS, name)) { const { params, timeout } = observeParams(args); return textResult(await rpc(R1A_TOOLS[name].method, params, timeout)); }
  if (name === 'screenshot') {
    const domOpt = args.domHash === false ? { domHash: false } : {};
    const maskOpt = { ...(args.maskMode !== undefined ? { maskMode: args.maskMode } : {}), ...(args.mask !== undefined ? { mask: args.mask } : {}) };
    const shapeOpt = { ...(args.maxWidth != null ? { maxWidth: args.maxWidth } : {}), ...(args.evidence === true ? { evidence: true } : {}) };
    if (args.toFile) return textResult(await rpc('screenshot', { tabId: args.tabId, toFile: args.toFile, format: args.format, quality: args.quality, ...shapeOpt, ...domOpt, ...maskOpt, correlationId: args.correlationId }));
    const r = await rpc('captureTab', { tabId: args.tabId, format: args.format || (args.evidence === true ? 'jpeg' : 'png'), quality: args.quality, ...shapeOpt, ...domOpt, ...maskOpt, correlationId: args.correlationId });
    const result = r && r.result;
    const url = result && result.dataUrl;
    const m = /^data:([^;]+);base64,(.*)$/s.exec(String(url || ''));
    if (m) {
      // The image for the model's eyes, plus the identity a QA receipt binds to it.
      const meta = {};
      for (const key of ['domHash', 'domStable', 'domHashBefore', 'dom', 'domError', 'privacyMasked', 'maskMode', 'maskedRects', 'scaled', 'evidence']) {
        if (result[key] !== undefined) meta[key] = result[key];
      }
      meta.sha256 = createHash('sha256').update(Buffer.from(m[2], 'base64')).digest('hex');
      return { content: [{ type: 'image', data: m[2], mimeType: m[1] }, { type: 'text', text: JSON.stringify(meta) }] };
    }
    return textResult(r);
  }
  return { content: [{ type: 'text', text: 'unknown tool: ' + name }], isError: true };
}

// ── JSON-RPC 2.0 over stdio (newline-delimited) ──────────────────────────────
function send(msg) { process.stdout.write(JSON.stringify(msg) + '\n'); }
function reply(id, result) { send({ jsonrpc: '2.0', id, result }); }
function replyErr(id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message } }); }

// 1.9.1: every MCP client process is one agent with a session of its own (consult 19/11: MCP passed no
// sessionId, so 48% of actions shared the "default" session and window). Tabs it opens land in its own
// background window and tab group, named after the client. DRAGON_MCP_AUTO_SESSION=0 turns this off.
let clientName = 'agent';
let autoSession = null;
const AUTO_SESSION_METHODS = new Set(['openTab', 'tabGroups.create', 'tabGroups.update', 'tabGroups.addTabs', 'tabGroups.removeTabs', 'tabGroups.close', 'listAgentTabs']);
async function ensureAutoSession() {
  if (process.env.DRAGON_MCP_AUTO_SESSION === '0') return null;
  if (autoSession) return autoSession.sessionId;
  const slug = String(clientName).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'agent';
  const sessionId = 'mcp-' + slug + '-' + process.pid;
  const created = await rpc('session.create', { sessionId, label: String(clientName).slice(0, 32) + ' ' + process.pid });
  const r = created && created.result;
  autoSession = { sessionId, nonce: r && r.nonce, ok: !!(r && r.sessionId) };
  return sessionId;
}
async function withAutoSession(method, params) {
  if (!AUTO_SESSION_METHODS.has(method)) return params;
  if (params.sessionId != null || (params.session && params.session.sessionId)) return params;
  if (method === 'openTab' && params.windowMode === 'current') return params;
  const sessionId = await ensureAutoSession();
  return sessionId ? { ...params, sessionId } : params;
}

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    if (params && params.clientInfo && params.clientInfo.name) clientName = String(params.clientInfo.name);
    return reply(id, { protocolVersion: (params && params.protocolVersion) || PROTOCOL, capabilities: { tools: {} }, serverInfo: { name: SERVER_NAME, version: SERVER_VERSION } });
  }
  if (method === 'notifications/initialized' || method === 'initialized') return; // notification, no reply
  if (method === 'ping') return reply(id, {});
  if (method === 'tools/list') return reply(id, { tools: TOOLS });
  if (method === 'tools/call') {
    try { const out = await callTool(params && params.name, params && params.arguments); return reply(id, out); }
    catch (e) { return reply(id, { content: [{ type: 'text', text: 'error: ' + String(e && e.message || e) }], isError: true }); }
  }
  if (id != null) return replyErr(id, -32601, 'method not found: ' + method);
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    let msg; try { msg = JSON.parse(line); } catch { continue; }
    Promise.resolve(handle(msg)).catch(() => {});
  }
});
// Don't force-exit on stdin end: let any in-flight tools/call finish writing its response,
// then Node exits naturally once the event loop drains. (A real MCP client keeps stdin open.)
