'use strict';
// BA-1.9 M3/M4 — phone lanes run in the bridge, not in the extension: a session created with
// {device, lane:"android"|"ios"} owns one emulator/simulator, and every page call of that
// session is answered here. The step grammar is the same as lane emu's `do`, so one scenario runs
// on every lane. What differs per platform lives in an adapter (lanes/android.cjs, lanes/ios.cjs)
// with one small interface: start, navigate, evaluate, touch, insertText, key, screenshot, rotate, stop.
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const devices = require('./devices.cjs');
const native = require('./native-lane.cjs');
const dangerCore = require('./danger-core.cjs');
// 1.10: the native driver of a session, made on first use (an app.* call or the native context).
const NATIVE_DRIVERS = {
  android: () => require('./lanes/native-android.cjs').AndroidNative,
  ios: () => require('./lanes/native-ios.cjs').IosNative,
};
// In a WebView context (N4) the web steps run as on a page, against the WebView's CDP adapter.
function viewOf(s) { if (!s.webview || !String(s.context || '').startsWith('webview')) return s; const v = Object.create(s); v.adapter = s.webview; return v; }
// Cross-process device locks (1.10): one file per emulator under the mobile folder, holding the
// owning bridge's pid; a lock whose pid is gone is stale and is taken over.
const deviceLock = {
  dir: () => path.join(process.env.DRAGON_MOBILE_DIR || path.join(os.homedir(), '.dragon-browser', 'mobile'), 'locks'),
  file(key) { return path.join(this.dir(), key.replace(/[^a-zA-Z0-9._-]/g, '_') + '.json'); },
  holder(key) {
    try { const j = JSON.parse(fs.readFileSync(this.file(key), 'utf8')); if (j.pid === process.pid) return null; try { process.kill(j.pid, 0); return j; } catch { return null; } } catch { return null; }
  },
  // Create-exclusive; a stale lock (its bridge is gone, or our own left over) is first moved aside by
  // rename, which only one bridge can win, then created again exclusively (Astra 19/11).
  take(key, sessionId) {
    try { fs.mkdirSync(this.dir(), { recursive: true }); } catch {}
    const f = this.file(key); const body = JSON.stringify({ pid: process.pid, sessionId, since: Date.now() });
    for (let i = 0; i < 3; i++) {
      try { fs.writeFileSync(f, body, { flag: 'wx' }); return true; } catch {}
      if (this.holder(key)) return false;
      try { fs.renameSync(f, f + '.stale-' + process.pid + '-' + Date.now()); } catch {}
      try { for (const n of fs.readdirSync(this.dir())) if (n.includes('.stale-')) fs.unlinkSync(path.join(this.dir(), n)); } catch {}
    }
    return false;
  },
  release(key, sessionId) { try { const j = JSON.parse(fs.readFileSync(this.file(key), 'utf8')); if (j.pid === process.pid && (!sessionId || j.sessionId === sessionId)) fs.unlinkSync(this.file(key)); } catch {} },
};
function nativeOf(s) {
  if (!s.native) { const D = NATIVE_DRIVERS[s.lane] && NATIVE_DRIVERS[s.lane](); if (D) s.native = new D(s.adapter); }
  return s.native || null;
}

const ADAPTERS = {
  android: () => require('./lanes/android.cjs').AndroidLane,
  ios: () => require('./lanes/ios.cjs').IosLane,
};
// A strict phone session (1.9.2): opened with forbidSyntheticDOM:true, or with a policy that says so.
// 1.9.0/1.9.1 checked executeJs against s.policy.forbidSyntheticDOM, a field session.create never
// sets, so strict sessions still ran page scripts; recordings checked s.policy === 'strict', which
// an object policy never equals, so CAPTURE_MASK_UNPROVEN never came back.
function isStrict(s) {
  if (s.forbidSyntheticDOM === true) return true;
  const pol = s.policy;
  return pol === 'strict' || !!(pol && typeof pol === 'object' && (pol.forbidSyntheticDOM === true || pol.mode === 'strict' || pol.privacy === 'strict'));
}
const IDLE_MS = Number(process.env.DRAGON_DEVICE_IDLE_MS) || 5 * 60 * 1000;
const MAX_MS = Number(process.env.DRAGON_DEVICE_MAX_MS) || 30 * 60 * 1000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sessions = new Map(); // sessionId -> { lane, params, adapter, policy, tabId, startedAt, lastUsed }

// ── in-page helpers (plain JS, run through the adapter's evaluate on Blink and WebKit alike) ──
const PAGE_HELPERS = String.raw`(() => {
  if (window.__dragonDL) return true;
  const norm = (s) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
  const visible = (el) => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0.05; };
  const role = (el) => el.getAttribute('role') || ({ A: 'link', BUTTON: 'button', INPUT: el.type === 'checkbox' ? 'checkbox' : el.type === 'radio' ? 'radio' : (el.type === 'submit' || el.type === 'button') ? 'button' : 'textbox', TEXTAREA: 'textbox', SELECT: 'combobox', IMG: 'img', H1: 'heading', H2: 'heading', H3: 'heading', LABEL: 'label' })[el.tagName] || null;
  const name = (el) => norm(el.getAttribute('aria-label') || (el.labels && el.labels[0] && el.labels[0].innerText) || el.getAttribute('placeholder') || el.getAttribute('alt') || el.getAttribute('title') || (el.tagName === 'INPUT' ? '' : el.innerText) || '').slice(0, 120);
  const center = (el) => { const r = el.getBoundingClientRect(); return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), w: Math.round(r.width), h: Math.round(r.height) }; };
  const interactive = 'a[href],button,input,textarea,select,[role=button],[role=link],[role=tab],[role=checkbox],[role=menuitem],[onclick],[contenteditable=true],summary,label';
  let seq = 0;
  window.__dragonDL = {
    elements(max) {
      const out = [];
      for (const el of document.querySelectorAll(interactive + ',h1,h2,h3')) {
        if (out.length >= (max || 200)) break; if (!visible(el)) continue;
        if (!el.__dragonRef) el.__dragonRef = 'd' + (++seq);
        const c = center(el);
        out.push({ role: role(el), name: name(el), x: c.x - Math.round(c.w / 2), y: c.y - Math.round(c.h / 2), w: c.w, h: c.h, ref: el.__dragonRef,
          state: { disabled: !!el.disabled, checked: el.checked === true, focused: document.activeElement === el, secure: el.type === 'password' },
          refStability: el.id ? 'strong' : 'heuristic' });
      }
      return { count: out.length, elements: out, source: 'dom', viewport: { w: innerWidth, h: innerHeight, dpr: devicePixelRatio, vv: window.visualViewport ? { w: visualViewport.width, h: visualViewport.height, top: visualViewport.offsetTop } : null } };
    },
    find(spec) {
      let el = null;
      if (spec.ref) el = [...document.querySelectorAll('*')].find((e) => e.__dragonRef === spec.ref) || null;
      if (!el && spec.selector) { try { el = document.querySelectorAll(spec.selector)[spec.nth || 0] || null; } catch (_) {} }
      if (!el && spec.text) {
        const want = norm(spec.text).toLowerCase(); let best = null, score = Infinity;
        for (const c of document.querySelectorAll('body *')) {
          if (!visible(c)) continue;
          const v = norm(c.innerText || c.value || c.getAttribute('aria-label') || c.getAttribute('placeholder') || '').toLowerCase();
          if (!v || !v.includes(want)) continue;
          const s = (v === want ? 0 : 100000) + v.length + (c.matches(interactive) ? 0 : 50);
          if (s < score) { best = c; score = s; }
        }
        el = best;
        if (el && !el.matches(interactive)) el = el.closest(interactive) || el;
      }
      if (!el) return { ok: false, code: 'CLICK_TARGET_NOT_FOUND' };
      el.scrollIntoView({ block: 'center', inline: 'center' });
      const c = center(el);
      if (!(c.w > 0 && c.h > 0)) return { ok: false, code: 'CLICK_TARGET_NOT_VISIBLE' };
      const r = el.getBoundingClientRect(), vv = window.visualViewport;
      const vl = vv ? vv.offsetLeft : 0, vt = vv ? vv.offsetTop : 0, vr = vl + (vv ? vv.width : innerWidth), vb = vt + (vv ? vv.height : innerHeight);
      const x0 = Math.max(r.left, vl), x1 = Math.min(r.right, vr), y0 = Math.max(r.top, vt), y1 = Math.min(r.bottom, vb);
      if (x1 - x0 < 1 || y1 - y0 < 1) return { ok: false, code: 'CLICK_TARGET_NOT_VISIBLE', hint: 'the element is outside the visible area (soft keyboard or screen edge)' };
      const mx = (x0 + x1) / 2, my = (y0 + y1) / 2, pts = [];
      for (let i = 0; i < 5; i++) for (let j = 0; j < 5; j++) pts.push([x0 + (x1 - x0) * (i + 0.5) / 5, y0 + (y1 - y0) * (j + 0.5) / 5]);
      pts.unshift([mx, my]); pts.sort((a, b) => Math.hypot(a[0] - mx, a[1] - my) - Math.hypot(b[0] - mx, b[1] - my));
      const mine = (hit) => !!hit && (hit === el || el.contains(hit) || (el.labels && [...el.labels].some((l) => l.contains(hit))));
      const p = pts.find(([x, y]) => mine(document.elementFromPoint(x, y)));
      if (!p) { const top = document.elementFromPoint(mx, my); return { ok: false, code: 'CLICK_TARGET_COVERED', coveredBy: top ? top.tagName + (top.id ? '#' + top.id : '') : null }; }
      return { ok: true, ...c, x: p[0], y: p[1], tag: el.tagName, editable: el.matches('input,textarea,[contenteditable=true]') };
    },
    selectAllIn(spec) { const f = this.find(spec); if (!f.ok) return f; const el = document.activeElement; if (el && el.select) el.select(); return f; },
    scrollState() { const se = document.scrollingElement || document.documentElement; return { y: Math.round(se.scrollTop), x: Math.round(se.scrollLeft), maxY: se.scrollHeight - se.clientHeight, h: innerHeight, w: innerWidth }; },
    present(spec) { const f = this.find(spec); return !!f.ok; },
    maskOn(css) {
      // Same fields as C2's declared-PII policy: passwords, emails, phones, one-time codes and credit cards.
      const sel = 'input[type=password],input[type=email],input[type=tel],[autocomplete~=one-time-code],[autocomplete^=cc-],[autocomplete~=current-password],[autocomplete~=new-password]';
      const rects = []; let st = document.getElementById('__dragon_dl_mask');
      if (!st) { st = document.createElement('style'); st.id = '__dragon_dl_mask'; document.documentElement.appendChild(st); }
      st.textContent = css;
      for (const el of document.querySelectorAll(sel)) { if (!visible(el)) continue; const r = el.getBoundingClientRect(); rects.push({ kind: el.type === 'password' ? 'password' : 'pii', x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height) }); }
      return rects;
    },
    maskOff() { const st = document.getElementById('__dragon_dl_mask'); if (st) st.remove(); return true; },
  };
  return true;
})()`;

async function helpers(ad) { await ad.evaluate(PAGE_HELPERS); }
async function page(ad, call) { await helpers(ad); return ad.evaluate('window.__dragonDL.' + call); }
const J = JSON.stringify;

// 1.9.1 (consult 19/11): a phone-lane receipt kept the step as written, typed values and passwords
// included; Lane A's receipts carry it redacted. Same redaction here, from the same module.
const { redactReceiptStep } = require('./extension/redaction.js');
// The receipt names how the step reached the phone (1.11): touch, xy-visual (a point read off a
// screenshot), a11y-scroll, ime, a11y-set-text.
const INPUT_KINDS = new Set(['touch', 'xy-visual', 'a11y-scroll', 'ime', 'a11y-set-text']);
function receipt(s, method, step, startedAt, ok, input) {
  return { v: 1, actionId: 'act-' + Date.now().toString(36) + '-' + crypto.randomBytes(6).toString('hex'), ts: startedAt, durMs: Date.now() - startedAt,
    lane: s.lane, engine: s.adapter.engine, device: s.params.device.id, session: { sessionId: s.sessionId }, action: { method, step: step ? redactReceiptStep(step) : null }, pass: ok !== false,
    ...(s.context && s.context !== 'browser' ? { context: s.context, appId: s.appId || null, appVersion: s.appVersion || null } : {}),
    input: { kind: INPUT_KINDS.has(input) ? input : 'touch', trusted: true } };
}

// ── touch primitives ─────────────────────────────────────────────────────────
// Tap a field and make sure it took focus: on a real screen a tap during a viewport change can miss,
// so recalibrate once and tap again before giving up.
async function focusField(ad, spec) {
  const tries = [];
  for (let attempt = 0; attempt < 2; attempt++) {
    const at = await locate(ad, spec); if (!at.ok) return at;
    const t = await tap(ad, at.x, at.y); await sleep(150);
    const active = await ad.evaluate('(() => { const a = document.activeElement; let hit = false; try { hit = !!(a && a.matches(' + J(spec.selector || '*') + ')); } catch {} return { hit, tag: a ? a.tagName + (a.id ? "#" + a.id : "") : null }; })()');
    if (!spec.selector || active.hit) return { ok: true, attempts: attempt + 1 };
    tries.push({ at: { x: Math.round(at.x), y: Math.round(at.y) }, screen: t && t.screen, active: active.tag });
    if (ad.invalidateCalibration) ad.invalidateCalibration();
  }
  if (process.env.DRAGON_LANE_DEBUG_DIR) { try { const png = await ad.screenshot('device'); require('node:fs').writeFileSync(require('node:path').join(process.env.DRAGON_LANE_DEBUG_DIR, 'focus-miss-' + Date.now() + '.png'), Buffer.from(png.split(',')[1], 'base64')); tries.push({ metrics: await ad.evaluate('({ ih: innerHeight, vvh: visualViewport.height, vvt: visualViewport.offsetTop, sy: scrollY })'), cal: ad.cal }); } catch (e) { tries.push({ debugError: String(e.message) }); } }
  return { ok: false, code: 'FOCUS_MISSED', hint: 'the tap did not focus ' + spec.selector + ' (something may cover it)', tries };
}
async function tap(ad, x, y, holdMs = 60) { if (ad.tap) return ad.tap(x, y, holdMs); await ad.touch('touchStart', [{ x, y }]); await sleep(holdMs); await ad.touch('touchEnd', []); }
async function drag(ad, fingers, durationMs = 250, holdEndMs = 0) {
  const moves = 10, dt = Math.max(1, Math.round(durationMs / moves));
  const at = (i) => fingers.map(([a, b]) => ({ x: a.x + (b.x - a.x) * i / moves, y: a.y + (b.y - a.y) * i / moves }));
  await ad.touch('touchStart', at(0));
  for (let i = 1; i <= moves; i++) { await sleep(dt); await ad.touch('touchMove', at(i)); }
  if (holdEndMs) await sleep(holdEndMs);
  await ad.touch('touchEnd', []);
}
async function fingerScroll(ad, deltaY, deltaX = 0) {
  // Same contract as lane emu (FR-M1.7): scroll by finger, make up the measured touch slop.
  const st0 = await page(ad, 'scrollState()');
  const axis = deltaX ? 'x' : 'y', want = Math.abs(deltaX || deltaY), sign = Math.sign(deltaX || deltaY) || 1;
  let done = 0, extra = 0;
  for (let attempt = 0; attempt < 3 && want - done > 2; attempt++) {
    const chunk = Math.min(want - done + extra, Math.floor((axis === 'y' ? st0.h : st0.w) * 0.6));
    const cx = st0.w / 2, cy = st0.h / 2, f = -sign * chunk;
    await drag(ad, [[{ x: cx - (axis === 'x' ? f / 2 : 0), y: cy - (axis === 'y' ? f / 2 : 0) }, { x: cx + (axis === 'x' ? f / 2 : 0), y: cy + (axis === 'y' ? f / 2 : 0) }]], 160, 150);
    let st = await page(ad, 'scrollState()'); for (let k = 0; k < 6; k++) { await sleep(80); const again = await page(ad, 'scrollState()'); if (again[axis] === st[axis]) break; st = again; }
    const moved = Math.abs(st[axis] - st0[axis]) - done; done += moved; extra = Math.max(0, chunk - moved);
    if (moved <= 0) break;
  }
  const st = await page(ad, 'scrollState()');
  return { ok: true, axis, input: 'touch', beforeOffset: st0[axis], afterOffset: st[axis], reachedBoundary: axis === 'y' ? st.y >= st.maxY : false };
}
function gesturePath(kind, o, W, H, center) {
  const M = 8, cl = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  let fingers;
  if (kind === 'swipe') {
    const dir = String(o.direction || '').toLowerCase();
    if (Array.isArray(o.from) && Array.isArray(o.to)) fingers = [[{ x: o.from[0], y: o.from[1] }, { x: o.to[0], y: o.to[1] }]];
    else if (['left', 'right', 'up', 'down'].includes(dir)) {
      const horiz = dir === 'left' || dir === 'right', d = Number(o.distance) > 0 ? Number(o.distance) : (horiz ? W * 0.6 : H * 0.5), s = dir === 'left' || dir === 'up' ? -1 : 1;
      fingers = [horiz ? [{ x: center.x - s * d / 2, y: center.y }, { x: center.x + s * d / 2, y: center.y }] : [{ x: center.x, y: center.y - s * d / 2 }, { x: center.x, y: center.y + s * d / 2 }]];
    } else return null;
  } else if (kind === 'pullToRefresh') fingers = [[{ x: center.x, y: H * 0.15 }, { x: center.x, y: H * 0.65 }]];
  else if (kind === 'pinch') {
    const dir = String(o.direction || o.pinch || '').toLowerCase(); if (dir !== 'in' && dir !== 'out') return null;
    const scale = Number(o.scale) > 0 ? Number(o.scale) : (dir === 'out' ? 2 : 0.5), r0 = dir === 'out' ? 40 : 120, r1 = r0 * scale;
    fingers = [[{ x: center.x - r0, y: center.y }, { x: center.x - r1, y: center.y }], [{ x: center.x + r0, y: center.y }, { x: center.x + r1, y: center.y }]];
  } else return null;
  return fingers.map(([a, b]) => [{ x: cl(a.x, M, W - M), y: cl(a.y, M, H - M) }, { x: cl(b.x, M, W - M), y: cl(b.y, M, H - M) }]);
}

// ── steps ────────────────────────────────────────────────────────────────────
const TARGET_KEYS = ['click', 'tap', 'clickSelector', 'ref'];
function targetOf(s) {
  const v = s.click != null ? s.click : s.tap != null ? s.tap : null;
  if (s.clickSelector) return { selector: s.clickSelector, nth: s.nth };
  if (v && typeof v === 'object' && !Array.isArray(v)) return v.x != null ? { xy: [v.x, v.y] } : v;
  if (Array.isArray(v)) return { xy: v };
  if (typeof v === 'string') return /^d\d+$/.test(v) ? { ref: v } : { text: v };
  if (s.clickXY) return { xy: s.clickXY };
  return null;
}
async function locate(ad, t) {
  if (t.xy) return { ok: true, x: Number(t.xy[0]), y: Number(t.xy[1]) };
  const f = await page(ad, 'find(' + J({ text: t.text, selector: t.selector, ref: t.ref, nth: t.nth }) + ')');
  if (f.ok) await sleep(120);
  return f.ok ? await page(ad, 'find(' + J({ text: t.text, selector: t.selector, ref: t.ref, nth: t.nth }) + ')') : f;
}
const GESTURE_OPTS = ['at', 'selector', 'from', 'to', 'distance', 'durationMs', 'scale'];
async function runStep(s, step) {
  const ad = s.adapter;
  if (step.goto || step.navigate) return { step: 'goto', ok: true, ...(await ad.navigate(step.goto || step.navigate)) };
  if (step.wait != null && typeof step.wait === 'number') { await sleep(Math.min(step.wait, 30000)); return { step: 'wait', ok: true }; }
  if (step.waitFor) { const deadline = Date.now() + (Number(step.timeoutMs) || 10000); const spec = typeof step.waitFor === 'string' ? { text: step.waitFor } : step.waitFor;
    while (Date.now() < deadline) { if (await page(ad, 'present(' + J(spec) + ')')) return { step: 'waitFor', ok: true }; await sleep(250); }
    return { step: 'waitFor', ok: false, code: 'WAIT_TIMEOUT' }; }
  if (step.assert) { const spec = typeof step.assert === 'string' ? null : step.assert;
    if (!spec || spec.js || spec.expr) return { step: 'assert', ok: false, code: 'SYNTHETIC_FORBIDDEN', hint: 'on phone lanes assert by {text} or {selector}' };
    const present = await page(ad, 'present(' + J(spec) + ')'); return { step: 'assert', ok: spec.absent ? !present : present, label: spec.label || spec.text || spec.selector }; }
  const t = targetOf(step);
  if (t) { const at = await locate(ad, t); if (!at.ok) return { step: 'click', ...at }; await tap(ad, at.x, at.y, step.hold || 60); return { step: 'click', ok: true, input: 'touch', x: at.x, y: at.y }; }
  if (step.type != null) {
    if (step.selector) { const f = await focusField(ad, { selector: step.selector }); if (!f.ok) return { step: 'type', ...f }; }
    const kb = await keyboardMark(ad);
    if (step.clear) await selectField(ad);
    await ad.insertText(step.type);
    return { step: 'type', ok: true, ...(await keyboardRestore(ad, kb)) };
  }
  if (step.fill) { const f = step.fill; const focus = await focusField(ad, { selector: f.selector, text: f.text, nth: f.nth }); if (!focus.ok) return { step: 'fill', ...focus };
    // Select what is there, put the text in, and read back once the value stops changing (a late key
    // repeat or IME commit shows up as a second change); a miss is redone, at most three times.
    const want = String(f.value); let got = null, attempts = 0;
    const kb = await keyboardMark(ad);
    for (; attempts < 3 && got !== want; attempts++) {
      await selectField(ad); await ad.insertText(want);
      got = await settledValue(ad);
    }
    return { step: 'fill', ok: got === want, verify: got === want ? 'readback' : 'mismatch', ...(attempts > 1 ? { attempts } : {}), ...(await keyboardRestore(ad, kb)), ...(got === want ? {} : { code: 'FILL_MISMATCH', got: String(got == null ? '' : got).slice(0, 80) }) }; }
  if (step.key) { await ad.key(String(step.key)); return { step: 'key', ok: true }; }
  if (step.scroll) { const sc = step.scroll; return { step: 'scroll', ...(await fingerScroll(ad, Number(sc.deltaY || sc.delta || 0), Number(sc.deltaX || 0))) }; }
  if (step.rotate != null) { const to = step.rotate === 'toggle' || step.rotate === true ? (s.orientation === 'landscape' ? 'portrait' : 'landscape') : step.rotate;
    await ad.rotate(to); s.orientation = to; return { step: 'rotate', ok: true, orientation: to }; }
  for (const kind of ['swipe', 'pinch', 'pullToRefresh']) {
    if (step[kind] == null || step[kind] === false) continue;
    const v = step[kind]; const o = v && typeof v === 'object' && !Array.isArray(v) ? { ...v } : v === true ? {} : { direction: v };
    for (const k of GESTURE_OPTS) if (o[k] == null && step[k] != null) o[k] = step[k];
    const st = await page(ad, 'scrollState()'); let center = { x: st.w / 2, y: st.h / 2 };
    const at = o.at || o.selector; if (typeof at === 'string') { const f = await locate(ad, { selector: at }); if (!f.ok) return { step: kind, ...f }; center = { x: f.x, y: f.y }; }
    const fingers = gesturePath(kind, o, st.w, st.h, center);
    if (!fingers) return { step: kind, ok: false, code: 'GESTURE_INVALID' };
    await drag(ad, fingers, Number(o.durationMs) || (kind === 'pullToRefresh' ? 600 : 250), kind === 'pullToRefresh' ? 150 : 0);
    return { step: kind, ok: true, gesture: kind, path: fingers.map(([a, b]) => ({ from: a, to: b })) };
  }
  if (step.viewport || step.device) return { step: step.device ? 'device' : 'viewport', ok: false, code: 'DEVICE_LANE_VIEWPORT_FIXED', hint: 'a phone lane is a real phone: its size comes from the device; open another session to change device' };
  if (step.read != null || step.eval != null) {
    if (isStrict(s)) return { step: 'read', ok: false, code: 'SYNTHETIC_FORBIDDEN', hint: 'this phone session was opened with forbidSyntheticDOM:true; use perceive' };
    const src = String(step.read != null ? step.read : step.eval);
    const body = /\breturn\b/.test(src) ? src : 'return (' + src + '\n)';
    const value = await ad.evaluate('(async () => {\n' + body + '\n})()');
    return { step: 'read', ok: true, as: step.as || null, value };
  }
  return { step: Object.keys(step)[0] || '?', ok: false, code: 'STEP_UNSUPPORTED_ON_DEVICE_LANE', hint: 'phone lanes run: goto, click/tap, clickSelector, clickXY, type, fill, key, scroll, swipe, pinch, pullToRefresh, rotate, wait, waitFor, assert' };
}

// 1.11 C3 on the phone lanes (consult 19/11; the web's danger gate never saw them). A phone step is
// judged as its web twin: tap/hold/doubleTap "Thanh toán" is click "Thanh toán". Under the manual
// policy (the default) the lane stops before a destructive step and hands it to a person, with the
// same single-use identity as the web (danger-core); `resume {checkpoint, manualStepCompleted}`
// continues after the step the person did. Advisory policy only labels.
// A phone tap's string is always text, never a CSS selector: it is judged as {click:{text}} so a label
// with punctuation ("Thanh toán 100.000đ", "Pay $9.99") is still read as a label (Neon 19/11). The web
// twin keeps every other key (clickSelector, raw, submit…); clickXY and a bare point are clicks
// without a label (a money commit after a money-context navigation); a numeric Enter is Enter.
const ENTER_CODES = { android: new Set([66, 160, 23, 84]), ios: new Set([40, 88]) };
function isEnterKey(key, platform) {
  if (key == null) return false;
  if (/^(enter|return|go|done|search|send|numpadenter)$/i.test(String(key))) return true;
  const n = Number(key);
  return Number.isFinite(n) && (platform ? ENTER_CODES[platform] || new Set() : new Set([...ENTER_CODES.android, ...ENTER_CODES.ios])).has(n);
}
function gateStep(st, platform) {
  if (!st || typeof st !== 'object') return st;
  const out = { ...st };
  if (out.click == null) {
    for (const k of ['tap', 'hold', 'longPress', 'doubleTap']) {
      if (st[k] == null || st[k] === true) continue;
      const v = st[k];
      if (typeof v === 'string') out.click = /^(id|h):/.test(v) ? '#' + v : { text: v };
      else if (v && typeof v === 'object' && !Array.isArray(v)) out.click = { text: v.text != null ? String(v.text) : v.name != null ? String(v.name) : undefined, ...(v.selector ? { selector: v.selector } : {}) };
      else out.click = {};
      break;
    }
    if (out.click == null && (st.clickXY != null || (st.ref != null && st.fill == null && st.type == null))) out.click = {};
  } else if (typeof out.click === 'string' && !/^[.#\[]/.test(out.click)) out.click = { text: out.click };
  if (out.key != null && isEnterKey(out.key, platform)) out.key = 'Enter';
  return out;
}
const stepsDigest = (steps) => crypto.createHash('sha256').update(JSON.stringify(steps || [])).digest('hex');
// The web's per-step rule (lane-router dangerousAtDispatch): a destructive step, the confirmation
// click right after a person's step, and every money commit after a money-context navigation
// (Fable 19/11: judging the prefix only gated the first one).
function dangerAt(gated, i, inheritAt = -1) {
  const st = gated[i];
  if (dangerCore.stepIsDangerous(st) || dangerCore.nestedDanger(st)) return true;
  if (i === inheritAt && dangerCore.isConfirmationClick(st)) return true;
  return (dangerCore.isMoneyCommitAction(st) || dangerCore.nestedMoneyCommit(st)) && dangerCore.moneyContextBefore(gated, i);
}
// In an app the label of a step is not the whole story (Astra 19/11): a ref, an id or a point can
// land on "Thanh toán", and Enter can submit. So in the native context the target is resolved on the
// screen first and the control it lands on is judged by its own name. A point on no element, or Enter,
// is handed off when the screen shows a destructive control (it might be what gets pressed).
const destructiveName = (name) => !!name && dangerCore.stepIsDangerous({ click: { text: String(name) } });
// The field a fill/type taps first: judged like a tap when it is not a text field.
function typingTarget(step) {
  if (step.fill && typeof step.fill === 'object') { const f = step.fill; return f.ref ? { ref: f.ref } : f.id ? { id: f.id } : f.x != null ? { x: f.x, y: f.y, space: f.space } : (f.text || f.name) ? { text: f.text || f.name } : null; }
  if (step.type != null && step.into) return typeof step.into === 'string' ? (/^(id|h):/.test(step.into) ? { ref: step.into } : { text: step.into }) : step.into;
  return null;
}
async function resolvedDanger(s, step, { confirmation = false } = {}) {
  if (s.context !== 'native' || !step || typeof step !== 'object') return null;
  const tg = native.targetOfStep(step);
  const typing = tg ? null : typingTarget(step);
  const t = tg ? tg.t : typing;
  const enter = isEnterKey(step.key, s.native && s.native.platform);
  if (!t && !enter) return null;
  const snap = await native.perceive(s, { screenshotWhenEmpty: false });
  // An app that exposes no tree cannot be judged: Enter is handed off; a point is let through and the
  // result says so (c3:"unjudged-empty-tree"), so canvas apps and games stay drivable.
  if (snap.code === 'AX_TREE_EMPTY') return enter ? { why: 'screen-unreadable', detail: 'AX_TREE_EMPTY' } : { unjudged: 'empty-tree' };
  const shown = snap.elements.filter((e) => e.interactive && !e.keyboardKey && destructiveName(e.name));
  if (enter) return shown.length ? { why: 'enter-near-destructive-control', control: shown[0].name } : null;
  const judge = (el, why) => {
    if (!el) return null;
    if (typing && (el.role === 'textbox' || el.role === 'searchbox')) return null;
    if (destructiveName(el.name)) return { why, control: el.name };
    if (confirmation && dangerCore.isConfirmationClick({ click: el.name })) return { why: 'confirmation-after-handoff', control: el.name };
    return null;
  };
  if (t.x != null && t.y != null) {
    let x = Number(t.x), y = Number(t.y);
    if (t.space === 'image') { const k = await native.imageScale(s, snap); x /= k; y /= k; }
    const under = snap.elements.filter((e) => x >= e.x && y >= e.y && x < e.x + e.w && y < e.y + e.h && (e.interactive || e.name)).sort((a, b) => a.w * a.h - b.w * b.h);
    const bad = under.find((e) => destructiveName(e.name));
    if (bad) return { why: 'point-on-destructive-control', control: bad.name };
    const el = under.find((e) => e.interactive) || under[0];
    if (el) return judge(el, 'point-on-destructive-control');
    return shown.length ? { why: 'point-on-no-element', control: shown[0].name } : null;
  }
  const at = native.find(snap, t);
  return at.ok && at.el ? judge(at.el, 'resolved-destructive-control') : null;
}
async function runDo(s, p) {
  const results = [], reads = {}; let completed = true;
  const steps = Array.isArray(p.steps) ? p.steps : [];
  const gated = steps.map((st) => gateStep(st, s.native && s.native.platform));
  const policy = dangerCore.decisionForSteps(gated);
  const digest = stepsDigest(steps);
  let start = 0;
  if (p.resume != null) {
    const r = p.resume || {}; const cp = r.checkpoint || {};
    if (dangerCore.handoffStatus(cp.handoffId) === 'expired') return { ok: false, code: 'HANDOFF_EXPIRED', completed: false, results: [], destructivePolicy: policy, hint: 'the handoff expired (15 min): run the steps again' };
    const ok = Number.isInteger(r.manualStepCompleted) && r.manualStepCompleted === cp.nextStep &&
      dangerCore.consumeHandoff(cp.handoffId, { tabId: s.sessionId, skillId: null, skillVersion: null, stepsDigest: digest, nextStep: cp.nextStep });
    if (!ok) return { ok: false, code: 'DESTRUCTIVE_HANDOFF_RESUME_INVALID', completed: false, results: [], destructivePolicy: policy, error: 'the handoff is unknown, already used, or does not match this session and these steps; manualStepCompleted must name the step it stopped at' };
    start = cp.nextStep + 1;
    results.push({ step: Object.keys(steps[cp.nextStep] || {})[0] || '?', ok: true, manual: true, index: cp.nextStep });
  }
  for (let i = start; i < steps.length; i++) {
    const step = steps[i];
    let resolved = null;
    const byStep = dangerCore.enforcesHandoff() && dangerAt(gated, i, p.resume != null ? start : -1);
    // A screen that cannot be read leaves the step unjudged: under the manual policy it goes to a person (Fable 19/11).
    let unjudged = null;
    if (dangerCore.enforcesHandoff() && !byStep) {
      try { resolved = await resolvedDanger(s, step, { confirmation: p.resume != null && i === start }); } catch (e) { resolved = { why: 'screen-unreadable', error: String(e.message || e).slice(0, 120) }; }
      if (resolved && resolved.unjudged) { unjudged = resolved.unjudged; resolved = null; }
    }
    if (byStep || resolved) {
      const handoffId = dangerCore.issueHandoff({ sessionId: s.sessionId, tabId: s.sessionId, skillId: null, skillVersion: null, stepsDigest: digest, nextStep: i });
      let evidence = null;
      try { if (s.context === 'native') { const sn = await native.perceive(s, { screenshotWhenEmpty: false }); evidence = { perceive: native.forCaller(sn) }; } } catch {}
      // The handoff itself is audited (Fable 19/11): a receipt with pass:false and the gate's reason.
      const hr = receipt(s, 'do', step, Date.now(), false); hr.gate = { decision: 'handoff', handoffId, ...(resolved ? { reason: resolved.why } : { reason: 'step-label' }) };
      return { ok: false, code: 'DESTRUCTIVE_HANDOFF_REQUIRED', completed: false, step: i, results, receipt: hr, destructivePolicy: { ...policy, risk: 'destructive', enforced: true, ...(resolved ? { resolved } : {}) },
        checkpoint: { handoffId, nextStep: i, stepsDigest: digest, sessionId: s.sessionId },
        ...(evidence ? { evidence } : {}),
        hint: 'step ' + i + ' looks destructive (pay, send, delete…): a person does it on the phone (Android: open the session with visible:true; iOS: Simulator.app), then call do again with the same steps and resume:{checkpoint, manualStepCompleted:' + i + '}' };
    }
    const t0 = Date.now(); let r;
    try {
      if (step && step.context) { nativeOf(s); r = await native.switchContext(s, step.context); }
      else r = s.context === 'native' ? await native.runNativeStep(s, step) : await runStep(viewOf(s), step);
    } catch (e) { r = { step: Object.keys(step || {})[0], ok: false, code: e.code || 'DEVICE_STEP_FAILED', error: String(e.message || e).slice(0, 300) }; }
    if (unjudged) r.c3 = 'unjudged-' + unjudged;
    r.receipt = receipt(s, 'do', step, t0, r.ok, r.input);
    results.push(r);
    if (r.step === 'read' && r.ok && r.as) { reads[r.as] = r.value; delete r.value; }
    if (r.ok === false && !p.continueOnFail) { completed = false; break; }
  }
  return { completed, results, ...(Object.keys(reads).length ? { reads } : {}), destructivePolicy: policy, lane: s.lane, engine: s.adapter.engine, device: s.params.device.id };
}

// 1.9.1 — a lane whose typing goes through a hardware keyboard (iOS: Cmd-A, Cmd-V) can lose the soft
// keyboard while it types; a phone keeps it up. The lane marks the view before typing and restores the
// keyboard after, and the step reports what happened (softKeyboard: kept | restored | lost | field-blurred).
async function keyboardMark(ad) {
  if (!ad.keyboardMark) return null;
  try { return (await ad.keyboardMark()) || { unmeasured: 'no keyboard reference on this page' }; }
  catch (e) { return { unmeasured: String((e && e.message) || e).slice(0, 160) }; }
}
async function keyboardRestore(ad, mark) {
  if (!mark || !ad.keyboardRestore) return {};
  if (mark.unmeasured) return { softKeyboard: 'unmeasured', softKeyboardWhy: mark.unmeasured };
  const state = await ad.keyboardRestore(mark).catch((e) => 'error: ' + String((e && e.message) || e).slice(0, 160));
  return state ? { softKeyboard: state } : {};
}

// The focused field's text selected: by the lane's own keyboard when it has one (iOS: Cmd-A), and by
// the field's selection API (which iOS Safari may ignore on its own).
async function selectField(ad) {
  if (ad.selectAll) await ad.selectAll().catch(() => {});
  await ad.evaluate('(()=>{const e=document.activeElement;if(!e)return;try{if(e.select)e.select();if(e.setSelectionRange)e.setSelectionRange(0,String(e.value||"").length);}catch(_){}})()');
}
// The focused field's value once two reads 250 ms apart agree (at most about 1.5 s).
async function settledValue(ad) {
  const read = () => ad.evaluate('(document.activeElement&&document.activeElement.value)');
  let prev = (await sleep(80), await read());
  for (let i = 0; i < 5; i++) { await sleep(250); const now = await read(); if (now === prev) return now; prev = now; }
  return prev;
}

async function capture(s, p) {
  const ad = s.adapter; let rects = [];
  try { await helpers(ad);
    const want = p.scope === 'device' ? 'device' : 'page', mapped = want === 'device' && !!ad.screenRect;
    // Screen rectangles must describe the pixels of this screenshot: the map is made before the shot,
    // and if the page moved meanwhile (a URL bar hiding recalibrates it) the shot is taken again.
    let dataUrl, screenRects;
    for (let attempt = 0; attempt < 2; attempt++) {
      if (mapped) await ad.ensureCalibrated();
      const key = mapped && ad.cal ? ad.cal.key : null;
      rects = await ad.evaluate('window.__dragonDL.maskOn(' + JSON.stringify(MASK_CSS) + ')'); await sleep(60);
      dataUrl = await ad.screenshot(want);
      if (!mapped) break;
      screenRects = []; for (const r of rects) screenRects.push(await ad.screenRect(r));
      if (ad.cal && ad.cal.key === key) break;
    }
    return { dataUrl, privacyMasked: true, maskedRects: rects, ...(screenRects ? { maskedScreenRects: screenRects } : {}), scope: ad.lane === 'ios' ? 'device' : want, ...(ad.lane === 'ios' && want === 'page' ? { scopeNote: 'the iOS lane captures the whole screen' } : {}), lane: s.lane, engine: ad.engine, device: s.params.device.id };
  } finally { try { await ad.evaluate('window.__dragonDL && window.__dragonDL.maskOff()'); } catch {} }
}

// ── session lifecycle ────────────────────────────────────────────────────────
function owns(p) { const sid = p && (p.sessionId || (p.session && p.session.sessionId)); return !!(sid && sessions.has(sid)); }
function sessionOf(p) { return sessions.get(p.sessionId || (p.session && p.session.sessionId)); }

async function create(sessionId, resolved, opts = {}) {
  if (sessions.has(sessionId)) return { ok: false, code: 'DEVICE_BUSY', sessionId };
  const Adapter = ADAPTERS[resolved.lane] && ADAPTERS[resolved.lane]();
  if (!Adapter) return { ok: false, code: 'DEVICE_LANE_UNSUPPORTED', lane: resolved.lane };
  // One emulator per AVD (1.9.2): a second session on the same AVD used to wait for the first one's
  // emulator to exit and then SIGKILL it. Now it waits its turn (waitMs, at most 10 min) or is refused.
  const resourceKey = Adapter.resourceKey ? Adapter.resourceKey(resolved, { keep: opts.keep === true }) : null;
  if (resourceKey) {
    const deadline = Date.now() + Math.min(Math.max(Number(opts.waitMs) || 0, 0), 600000);
    for (;;) {
      const holder = [...sessions.values()].find((x) => x.resourceKey === resourceKey);
      // Another Dragon bridge on this Mac (a second install, a test harness) holds it through a lock file.
      const other = holder ? null : deviceLock.holder(resourceKey);
      if (!holder && !other && deviceLock.take(resourceKey, sessionId)) break;
      if (Date.now() >= deadline) return { ok: false, code: 'DEVICE_IN_USE', lane: resolved.lane, device: resolved.device && resolved.device.id, heldBy: holder ? holder.sessionId : other.sessionId, since: holder ? holder.startedAt : other.since, ...(other ? { otherBridgePid: other.pid } : {}), hint: 'another session runs this ' + resolved.lane + ' device; pass waitMs (up to 600000) to queue, close that session, or pick another device' };
      await sleep(500);
      if (sessions.has(sessionId)) return { ok: false, code: 'DEVICE_BUSY', sessionId };
    }
  }
  const adapter = new Adapter(resolved, { visible: opts.visible === true, keep: opts.keep === true });
  const s = { resourceKey, sessionId, lane: resolved.lane, params: resolved, adapter, policy: opts.policy || null, forbidSyntheticDOM: opts.forbidSyntheticDOM === true || !!(opts.policy && typeof opts.policy === 'object' && opts.policy.forbidSyntheticDOM === true), orientation: resolved.orientation || 'portrait', startedAt: Date.now(), lastUsed: Date.now(), tabId: 9000000 + Math.floor(Math.random() * 900000) };
  s.strictCapture = isStrict(s); s.keep = opts.keep === true;
  sessions.set(sessionId, s);
  try { const started = await adapter.start(); s.timer = setInterval(() => { if (Date.now() - s.lastUsed > IDLE_MS || Date.now() - s.startedAt > MAX_MS) close(sessionId, 'idle-or-max-runtime'); }, 20000); if (s.timer.unref) s.timer.unref();
    return { ok: true, sessionId, nonce: 'dl-' + crypto.randomBytes(6).toString('hex'), forbidSyntheticDOM: s.forbidSyntheticDOM, browserInstanceId: 'phone:' + s.lane + ':' + sessionId, lane: s.lane, engine: adapter.engine, device: resolved.device, bootMs: started.bootMs || null, tabId: s.tabId }; }
  catch (e) { sessions.delete(sessionId); try { await adapter.stop(); } catch {} if (resourceKey) deviceLock.release(resourceKey, sessionId); return { ok: false, code: e.code || 'DEVICE_BOOT_FAILED', error: String(e.message || e).slice(0, 500) }; }
}
async function close(sessionId, reason) {
  const s = sessions.get(sessionId); if (!s) return { ok: true, closed: false };
  sessions.delete(sessionId); clearInterval(s.timer);
  // Every way out (session.close, idle, bridge shutdown) ends a running recording: its sampler stops
  // and the file is masked (or deleted for a strict session) like any other.
  if (s.rec) { try { await recStop(s, {}); } catch {} if (s.rec && s.rec.timer) clearInterval(s.rec.timer); }
  try { await native.leaveWebview(s); } catch {}
  try { if (s.native && s.native.cleanup) await s.native.cleanup([...(s.appVersions || new Map()).keys()], s.keep); } catch {}
  try { if (s.native && s.native.stop) await s.native.stop(); } catch {}
  try { await s.adapter.stop(); } catch {}
  if (s.resourceKey) deviceLock.release(s.resourceKey, s.sessionId); // after the emulator is gone, not before
  return { ok: true, closed: true, reason: reason || 'session.close' };
}

const MASK_SELECTOR = 'input[type=password],input[type=email],input[type=tel],[autocomplete~=one-time-code],[autocomplete^=cc-],[autocomplete~=current-password],[autocomplete~=new-password]';
const MASK_CSS = process.env.DRAGON_TEST_PHONE_MASK_OFF === '1' ? '' : MASK_SELECTOR.split(',').map((s) => s + '{color:transparent!important;-webkit-text-fill-color:transparent!important;background:#000!important;text-shadow:none!important;caret-color:transparent!important}').join('');
const MASK_SOURCE = '(() => { const put = () => { if (document.getElementById("__dragon_dl_mask_rec")) return; const st = document.createElement("style"); st.id = "__dragon_dl_mask_rec"; st.textContent = ' + JSON.stringify(MASK_CSS) + '; (document.head || document.documentElement).appendChild(st); }; if (document.documentElement) put(); else document.addEventListener("readystatechange", put, { once: true }); })()';

// ── recording (FR-M5.1/M5.2) ─────────────────────────────────────────────────
// The phone's own screen recorder films the screen; the privacy mask is installed in every document
// for the whole recording (before page scripts run), so password and PII fields are black in every
// frame, including pages opened during the recording. Without that guarantee a strict session gets
// no video (CAPTURE_MASK_UNPROVEN) and any other session is told privacy.masked:false.
const REC_DIR = () => process.env.DRAGON_REC_DIR || path.join(os.homedir(), '.dragon-browser', 'recordings');
async function recStart(s, p) {
  const ad = s.adapter;
  if (s.rec) return { ok: false, code: 'RECORDING_ALREADY_RUNNING', id: s.rec.id };
  if (!ad.recordStart) return { ok: false, code: 'METHOD_UNSUPPORTED_ON_DEVICE_LANE', method: 'startRecording' };
  if (s.context && s.context !== 'browser') return nativeRecStart(s, p); // native and WebView contexts: the screen, masked from the tree
  const masked = ad.maskEveryDocument ? await ad.maskEveryDocument(MASK_SOURCE).then(() => true, () => false) : false;
  if (!masked && isStrict(s)) return { ok: false, code: 'CAPTURE_MASK_UNPROVEN', hint: 'this lane cannot keep the privacy mask on every page while recording' };
  const id = 'dlrec-' + Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex');
  const dir = path.join(REC_DIR(), id); fs.mkdirSync(dir, { recursive: true });
  await ad.recordStart({ dir, maxMs: Math.min(Number(p.maxDurationMs) || 180000, 180000) });
  s.rec = { id, dir, startedAt: Date.now(), masked, scope: p.scope === 'page' ? 'page' : 'device', pageRect: p.scope === 'page' && ad.contentRect ? await ad.contentRect() : null };
  return { ok: true, id, dir, scope: s.rec.scope, privacy: { masked }, maxDurationMs: 180000 };
}
async function recStop(s, p) {
  const ad = s.adapter, rec = s.rec;
  if (!rec || (p.id && p.id !== rec.id)) return { ok: false, code: 'RECORDING_NOT_FOUND', id: p.id || null };
  s.rec = null;
  if (rec.native) return nativeRecStop(s, rec);
  let file;
  try { file = await ad.recordStop({ dir: rec.dir }); } finally { if (ad.maskEveryDocument) await ad.maskEveryDocument(null).catch(() => {}); }
  let out = file, cropped = false;
  if (rec.scope === 'page' && rec.pageRect) {
    const r = rec.pageRect, even = (n) => Math.max(2, Math.floor(n / 2) * 2);
    const target = path.join(rec.dir, 'page.mp4');
    await new Promise((resolve, reject) => execFile(process.env.DRAGON_FFMPEG || 'ffmpeg', ['-y', '-loglevel', 'error', '-i', file, '-vf', 'crop=' + [even(r.w), even(r.h), Math.round(r.x), Math.round(r.y)].join(':'), '-an', target], { timeout: 120000 }, (e) => (e ? reject(e) : resolve())));
    out = target; cropped = true;
  }
  return { ok: true, id: rec.id, dir: rec.dir, file: out, scope: rec.scope, cropped, durationMs: Date.now() - rec.startedAt, privacy: { masked: rec.masked, method: rec.masked ? 'mask-in-every-document' : 'none' } };
}

// Every phone-lane error comes back as a result with its code (a lane throws, the bridge never sees it).
// ── native capture (BA-1.10 FR-N5.2) ─────────────────────────────────────────
// A native screenshot is the device's screen with every secure field (and every field the C2 rules
// call sensitive) painted black, at the frame the accessibility tree gives it. The paint is done by
// ffmpeg; without it there is no proof, and a strict session gets no picture.
// Same families as the web mask (MASK_SELECTOR: passwords, one-time codes, cards, email, phone).
function maskRectsOf(snap) { return [...snap.elements.filter(native.isSensitive).map((e) => ({ kind: e.state.secure ? 'secure' : 'sensitive', x: e.x, y: e.y, w: e.w, h: e.h })), ...(snap.maskRegions || []).map((r) => ({ kind: r.kind, x: r.x, y: r.y, w: r.w, h: r.h }))]; }
function pngSize(buf) { return buf.length > 24 && buf.readUInt32BE(12) === 0x49484452 ? { w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) } : null; }
function ffmpegBin() { return process.env.DRAGON_FFMPEG || 'ffmpeg'; }
function boxFilter(rects, k, pad = 6) {
  return rects.map((r) => 'drawbox=x=' + Math.max(0, Math.floor((r.x - pad) * k)) + ':y=' + Math.max(0, Math.floor((r.y - pad) * k)) + ':w=' + Math.ceil((r.w + 2 * pad) * k) + ':h=' + Math.ceil((r.h + 2 * pad) * k) + ':color=black:t=fill' + (r.enable ? ":enable='" + r.enable + "'" : '')).join(',');
}
async function maskPng(dataUrl, rects, screen) {
  if (!rects.length || process.env.DRAGON_TEST_PHONE_MASK_OFF === '1') return { dataUrl, masked: rects.length === 0 };
  const buf = Buffer.from(dataUrl.split(',')[1], 'base64'); const size = pngSize(buf);
  const k = size && screen && screen.w ? size.w / screen.w : 1;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dragon-mask-')); const src = path.join(dir, 'in.png'), dst = path.join(dir, 'out.png');
  try {
    fs.writeFileSync(src, buf);
    await new Promise((resolve, reject) => execFile(ffmpegBin(), ['-y', '-loglevel', 'error', '-i', src, '-vf', boxFilter(rects, k), dst], { timeout: 30000 }, (e) => (e ? reject(e) : resolve())));
    return { dataUrl: 'data:image/png;base64,' + fs.readFileSync(dst).toString('base64'), masked: true };
  } catch (e) { return { dataUrl: null, masked: false, error: String(e.message || e).slice(0, 200) }; }
  finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
// A native recording (FR-N5.2): the device records its screen; meanwhile Dragon reads the tree every
// ~300 ms and keeps where each secure or sensitive field was; at stop ffmpeg paints those frames black
// for the time they were there (±0.4 s). Without ffmpeg a strict session gets no recording.
function ffmpegWorks() { try { return require('node:child_process').spawnSync(ffmpegBin(), ['-version'], { timeout: 5000 }).status === 0; } catch { return false; } }
async function nativeRecStart(s, p) {
  const ad = s.adapter;
  const canMask = ffmpegWorks() && process.env.DRAGON_TEST_PHONE_MASK_OFF !== '1';
  if (!canMask && isStrict(s)) return { ok: false, code: 'CAPTURE_MASK_UNPROVEN', hint: 'native recordings are masked by ffmpeg, which is missing on this Mac' };
  // maskReads is a count (a capture during a recording must not switch the recording's banner reads off).
  s.native.maskReads = (s.native.maskReads || 0) + 1;
  const snap = await native.perceive(s, { screenshotWhenEmpty: false });
  let k = 1; try { const size = pngSize(Buffer.from((await s.native.screenshot()).split(',')[1], 'base64')); if (size && snap.screen && snap.screen.w) k = size.w / snap.screen.w; } catch {}
  const id = 'dlrec-' + Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex');
  const dir = path.join(REC_DIR(), id); fs.mkdirSync(dir, { recursive: true });
  // The video's t=0 is when the recorder starts, before recordStart returns (Android waits 700 ms
  // after launching screenrecord): sample times are counted from here (Neon 19/11).
  const t0 = Date.now();
  await ad.recordStart({ dir, maxMs: Math.min(Number(p.maxDurationMs) || 180000, 180000) });
  const rec = { id, dir, startedAt: t0, native: true, canMask, k, samples: [{ t: 0, rects: maskRectsOf(snap), ...(snap.code === 'AX_TREE_EMPTY' || (s.native.platform === 'ios' && s.context !== 'native') ? { blind: true } : {}) }], appId: s.appId || null, appVersion: s.appVersion || null };
  // 1.11 (consult 19/11): Android's UI server counts screen changes (accessibility events), so the
  // tree is read again as soon as the screen changes (polled every 60 ms) and an unchanged count
  // proves the fields did not move; iOS has no such count and samples every 150 ms with the resident
  // reader, 300 ms with AXe. Each sample is stamped with the time its read began.
  const d = s.native;
  const evented = typeof d.seq === 'function';
  rec.method = evented ? 'tree-event-paint' : 'tree-sampled-paint';
  let busy = false, lastSeq = null, lastRead = Date.now();
  const tick = evented ? 60 : d.fastRead ? 150 : 300;
  rec.timer = setInterval(async () => {
    if (busy) return; busy = true;
    const t = (Date.now() - rec.startedAt) / 1000;
    try {
      // A read at least every 300 ms (inside the 0.4 s pad with the tick): a field moved by an animation
      // that sends no accessibility event is never unpainted for long (Fable, Neon 19/11).
      if (evented && Date.now() - lastRead < 300) {
        const q = await d.seq().catch(() => null);
        const prev = rec.samples[rec.samples.length - 1];
        if (q != null && q === lastSeq && prev && !prev.blind) { rec.samples.push({ t, rects: prev.rects, same: true }); return; }
        if (q != null) lastSeq = q;
      }
      lastRead = Date.now();
      // iOS shows no web content in the tree (WebView or Safari): outside the native context those
      // spans are blind and go black; Android's tree carries web fields too (Fable 19/11).
      const sn = await native.perceive(s, { screenshotWhenEmpty: false });
      const blind = sn.code === 'AX_TREE_EMPTY' || (s.native.platform === 'ios' && s.context !== 'native');
      rec.samples.push({ t, rects: maskRectsOf(sn), ...(blind ? { blind: true } : {}) });
    } catch { rec.samples.push({ t, rects: [], blind: true }); } finally { busy = false; }
  }, tick);
  s.rec = rec;
  return { ok: true, id, dir, scope: 'device', context: 'native', appId: rec.appId, privacy: { masked: canMask, method: canMask ? rec.method : 'none' }, maxDurationMs: 180000 };
}
async function nativeRecStop(s, rec) {
  clearInterval(rec.timer);
  // The video ends when it is told to stop, not when the file has been pulled (Neon 19/11).
  const end = (Date.now() - rec.startedAt) / 1000;
  if (s.native) { s.native.maskReads = Math.max(0, (s.native.maskReads || 0) - 1); if (s.native.unwatch) await s.native.unwatch().catch(() => {}); }
  const raw = await s.adapter.recordStop({ dir: rec.dir });
  // Each sample's rects hold from 0.4 s before it until 0.4 s after the next sample.
  const boxes = [];
  // Where Dragon could not see the fields (a failed or empty read, or reads more than 1 s apart),
  // the whole frame goes black for that span: unproven is not shown (Astra 19/11).
  const blackSpans = [];
  // One box per field position for as long as it stays there (a 3-minute recording would otherwise
  // pass ffmpeg one filter per sample per field, Fable 19/11).
  const open = new Map(); const keyOf = (r) => [r.x, r.y, r.w, r.h].join(',');
  const flush = (k, until) => { const o = open.get(k); open.delete(k); boxes.push({ ...o.r, enable: 'between(t,' + Math.max(0, o.from - 0.4).toFixed(2) + ',' + (until + 0.4).toFixed(2) + ')' }); };
  // A sample carried on an unchanged change count (Android) proves nothing new by itself: real reads
  // more than 1 s apart black out the span between them as well (Astra 19/11).
  let lastReal = 0;
  rec.samples.forEach((smp, i) => {
    const until = i + 1 < rec.samples.length ? rec.samples[i + 1].t : end;
    if (smp.blind || until - smp.t > 1.0) blackSpans.push([Math.max(0, smp.t - 0.4), until + 0.4]);
    if (!smp.same) { if (smp.t - lastReal > 1.0) blackSpans.push([Math.max(0, lastReal - 0.4), smp.t + 0.4]); lastReal = smp.t; }
    else if (i + 1 === rec.samples.length && end - lastReal > 1.0) blackSpans.push([Math.max(0, lastReal - 0.4), end + 0.4]);
    const here = new Set(smp.blind ? [] : smp.rects.map(keyOf));
    for (const k of [...open.keys()]) if (!here.has(k)) flush(k, smp.t);
    if (!smp.blind) for (const r of smp.rects) { const k = keyOf(r); if (open.has(k)) open.get(k).to = until; else open.set(k, { r, from: smp.t, to: until }); }
  });
  for (const [k, o] of [...open.entries()]) flush(k, o.to);
  for (const [a, b] of blackSpans) boxes.push({ x: 0, y: 0, w: 100000, h: 100000, kind: 'unproven', enable: 'between(t,' + a.toFixed(2) + ',' + b.toFixed(2) + ')' });
  let file = raw, masked = false, error = null;
  if (rec.canMask) {
    if (!boxes.length) masked = true;
    else {
      const target = path.join(rec.dir, 'masked.mp4');
      try {
        await new Promise((resolve, reject) => execFile(ffmpegBin(), ['-y', '-loglevel', 'error', '-i', raw, '-vf', boxFilter(boxes, rec.k), '-an', target], { timeout: 300000, maxBuffer: 16 * 1024 * 1024 }, (e) => (e ? reject(e) : resolve())));
        fs.unlinkSync(raw); file = target; masked = true;
      } catch (e) { error = String(e.message || e).slice(0, 200); }
    }
  }
  if (!masked && isStrict(s)) { try { fs.unlinkSync(file); } catch {} return { ok: false, code: 'CAPTURE_MASK_UNPROVEN', id: rec.id, hint: 'the secure fields could not be painted over; the unmasked recording was deleted', ...(error ? { error } : {}) }; }
  return { ok: true, id: rec.id, dir: rec.dir, file, scope: 'device', context: 'native', appId: rec.appId, durationMs: Date.now() - rec.startedAt, samples: rec.samples.length, privacy: { masked, method: masked ? rec.method || 'tree-sampled-paint' : 'none', boxes: boxes.length, blackedOutSpans: blackSpans.length, ...(error ? { error } : {}) } };
}
async function nativeCapture(s, p) {
  s.native.maskReads = (s.native.maskReads || 0) + 1;
  let snap, shot, after;
  try {
    snap = await native.perceive(s, { screenshotWhenEmpty: false });
    shot = await s.native.screenshot();
    // The screen may move between the read and the shot: read again after it and paint both (Fable 19/11).
    after = await native.perceive(s, { screenshotWhenEmpty: false }).catch(() => snap);
  } finally { s.native.maskReads = Math.max(0, (s.native.maskReads || 0) - 1); }
  if (after.code === 'AX_TREE_EMPTY') snap.code = 'AX_TREE_EMPTY';
  const rects = [...maskRectsOf(snap), ...maskRectsOf(after)];
  // No tree, no frames to paint: nothing proves the picture is clean (Astra 19/11).
  const m = snap.code === 'AX_TREE_EMPTY' ? { dataUrl: shot, masked: false, error: 'AX_TREE_EMPTY: no field frames to paint' } : await maskPng(shot, rects, snap.screen);
  // 1.11: image pixels per tree unit, so a point read off this picture can be tapped with space:"image".
  try { const size = pngSize(Buffer.from(shot.split(',')[1], 'base64')); if (size && snap.screen && snap.screen.w) s.shotScale = size.w / snap.screen.w; } catch {}
  const scaleMeta = s.shotScale ? { screenshotScale: s.shotScale, units: snap.units } : {};
  if (!m.masked) {
    if (isStrict(s)) return { ok: false, code: 'CAPTURE_MASK_UNPROVEN', hint: 'the secure fields could not be painted over (ffmpeg missing or failed): ' + (m.error || '') };
    return { dataUrl: shot, privacyMasked: false, maskedRects: [], scope: 'device', context: 'native', appId: s.appId || null, ...scaleMeta, ...(m.error ? { maskError: m.error } : {}) };
  }
  return { dataUrl: m.dataUrl, privacyMasked: true, maskedRects: rects, units: snap.units, ...scaleMeta, scope: 'device', context: 'native', appId: s.appId || null };
}

async function handle(method, p) {
  try { return await handleInner(method, p); }
  catch (e) { return { ok: false, code: e.code || 'DEVICE_STEP_FAILED', error: String(e.message || e).slice(0, 400), ...(e.url ? { url: e.url } : {}) }; }
}
async function handleInner(method, p) {
  const s = sessionOf(p); s.lastUsed = Date.now();
  const ad = s.adapter, meta = { lane: s.lane, engine: ad.engine, device: s.params.device.id };
  // 1.10 native apps (BA-1.10): app.*, contexts, and the native context of perceive/do/capture.
  if (method.startsWith('app.')) { if (!nativeOf(s)) return { ok: false, code: 'NATIVE_UNSUPPORTED', ...meta }; return { ...(await native.handleApp(method, s, p)), ...meta }; }
  if (method === 'contexts') { nativeOf(s); return { ...(await native.contexts(s)), ...meta }; }
  if (method === 'context.set') { nativeOf(s); return { ...(await native.switchContext(s, p.context)), ...meta }; }
  if (s.webview && String(s.context || '').startsWith('webview')) {
    const v = viewOf(s), wmeta = { ...meta, context: s.context, appId: s.appId || null };
    switch (method) {
      case 'perceive': case 'elementTree': case 'a11yTree': case 'snapshot': { const r = await page(s.webview, 'elements(' + Number(p.max || 200) + ')'); r.context = s.context; return method === 'perceive' ? { snapshot: r, ...wmeta } : { ...r, ...wmeta }; }
      case 'captureTab': case 'screenshot': return { ...(await capture(v, p)), ...wmeta };
      case 'executeJs': {
        if (isStrict(s)) return { ok: false, code: 'SYNTHETIC_FORBIDDEN', hint: 'this phone session was opened with forbidSyntheticDOM:true; it reads the page with perceive, not scripts' };
        const code = String(p.code || p.expression || 'null');
        return s.webview.evaluate(/\breturn\b/.test(code) ? '(function(){' + code + '})()' : code);
      }
      case 'navigate': case 'goto': return { ok: true, ...(await s.webview.navigate(p.url)), ...wmeta };
      case 'getTabInfo': return { url: await s.webview.evaluate('location.href'), title: await s.webview.evaluate('document.title'), ...wmeta };
      default: break;
    }
  }
  if (s.context === 'native') {
    switch (method) {
      case 'perceive': case 'elementTree': case 'a11yTree': case 'snapshot': { const snap = native.forCaller(await native.perceive(s)); return method === 'perceive' ? { snapshot: snap, ...meta } : { ...snap, ...meta }; }
      case 'captureTab': case 'screenshot': return { ...(await nativeCapture(s, p)), ...meta };
      case 'trustedScroll': case 'scroll': return { ...(await native.runNativeStep(s, { scroll: p.scroll || p })), ...meta };
      case 'navigate': case 'goto': case 'openTab': case 'getTabInfo': case 'executeJs':
        if (method === 'executeJs' && isStrict(s)) return { ok: false, code: 'SYNTHETIC_FORBIDDEN', hint: 'this phone session was opened with forbidSyntheticDOM:true; it reads the page with perceive, not scripts' };
        return { ok: false, code: 'NATIVE_CONTEXT', method, appId: s.appId || null, hint: 'the session is in the native app: use perceive and do here; context.set {context:"browser"} returns to the phone\'s browser', ...meta };
      default: break;
    }
  }
  switch (method) {
    case 'session.close': return close(s.sessionId);
    case 'openTab': { if (p.url) await ad.navigate(p.url); return { ok: true, tabId: s.tabId, ...meta }; }
    case 'navigate': case 'goto': return { ok: true, ...(await ad.navigate(p.url)), ...meta };
    case 'getTabInfo': case 'listTabs': { const info = { tabId: s.tabId, url: await ad.evaluate('location.href'), title: await ad.evaluate('document.title'), status: await ad.evaluate('document.readyState') === 'complete' ? 'complete' : 'loading', ...meta }; return method === 'listTabs' ? { tabs: [info] } : info; }
    case 'executeJs': {
      if (isStrict(s)) return { ok: false, code: 'SYNTHETIC_FORBIDDEN', hint: 'this phone session was opened with forbidSyntheticDOM:true; it reads the page with perceive, not scripts' };
      const code = String(p.code || p.expression || 'null'); // A caller's script runs once: no silent re-run after a lost channel (the result says so instead).
      return ad.evaluate(/\breturn\b/.test(code) ? '(function(){' + code + '})()' : code, true, Number(p.timeoutMs) || 30000);
    }
    case 'perceive': case 'elementTree': case 'a11yTree': case 'snapshot': { const r = await page(ad, 'elements(' + Number(p.max || 200) + ')'); return method === 'perceive' ? { snapshot: r, ...meta } : { ...r, ...meta }; }
    case 'captureTab': case 'screenshot': return capture(s, p);
    case 'do': return runDo(s, p);
    case 'startRecording': case 'recStart': return { ...(await recStart(s, p)), ...meta };
    case 'stopRecording': case 'recStop': return { ...(await recStop(s, p)), ...meta };
    case 'trustedScroll': case 'scroll': { const sc = p.scroll || p; return { ...(await fingerScroll(ad, Number(sc.deltaY || sc.delta || 0), Number(sc.deltaX || 0))), ...meta }; }
    case 'rotate': return runStep(s, { rotate: p.to || p.orientation || 'toggle' });
    default: return { ok: false, code: 'METHOD_UNSUPPORTED_ON_DEVICE_LANE', method, ...meta, hint: 'phone lanes answer openTab, navigate, getTabInfo, listTabs, executeJs, perceive, elementTree, captureTab {scope:"page"|"device"}, startRecording {scope?}, stopRecording, do, scroll, rotate, session.close, and for native apps app.install|launch|terminate|uninstall|list|grant|revoke, contexts, context.set' };
  }
}
// Bridge shutdown (1.9.2). launchd and `kill` send SIGTERM, which ends Node without an 'exit' event,
// and an 'exit' handler cannot wait for async work: 1.9.0/1.9.1 left emulators and simulator clones
// running after a bridge restart. Signals now close every session (bounded), then exit; the
// synchronous 'exit' hook is the last resort for any other exit path.
function shutdownAll() { return Promise.all([...sessions.keys()].map((sid) => close(sid, 'bridge-exit').catch(() => {}))); }
let shuttingDown = false;
function onSignal(sig) {
  if (shuttingDown) return; shuttingDown = true;
  const code = 128 + ({ SIGINT: 2, SIGTERM: 15, SIGHUP: 1 }[sig] || 15);
  if (!sessions.size) process.exit(code);
  const cap = setTimeout(() => process.exit(code), Number(process.env.DRAGON_DEVICE_SHUTDOWN_MS) || 60000); if (cap.unref) cap.unref();
  shutdownAll().finally(() => process.exit(code));
}
for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(sig, () => onSignal(sig));
process.on('exit', () => { for (const s of sessions.values()) { try { if (s.native && s.native.stopSync) s.native.stopSync(); } catch {} try { if (s.adapter.stopSync) s.adapter.stopSync(); } catch {} if (s.resourceKey) deviceLock.release(s.resourceKey); } });

module.exports = { owns, create, close, handle, shutdownAll, isStrict, maskRectsOf, boxFilter, _dangerAt: (steps, i, inheritAt) => dangerAt(steps.map((x) => gateStep(x)), i, inheritAt), _deviceLock: deviceLock, PAGE_HELPERS, gesturePath, _sessions: sessions, _adapters: ADAPTERS, _nativeDrivers: NATIVE_DRIVERS };
