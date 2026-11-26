'use strict';
// BA-1.10 — native apps on the phone lanes. A phone session (device-lane.cjs) has a context:
// "browser" (1.9: the page in the phone's browser) or "native" (the app in front, read from the
// operating system's accessibility tree). `app.launch` switches to native, `{context:"browser"}`
// back. What differs per platform lives in a driver (lanes/native-android.cjs, lanes/native-ios.cjs)
// with one interface: tree, tap, swipe, pinch, key, typeText, clearField, screenshot, and app ops.
// Elements come back in Dragon's one shape (role, name, x, y, w, h, state, ref, refStability) with
// source "ax-android" | "ax-ios", so `{tap:"Đăng nhập"}` means the same on web, Android and iOS.
const fs = require('node:fs');
const path = require('node:path');

const ROLES = JSON.parse(fs.readFileSync(path.join(__dirname, 'devices', 'native', 'ax-roles.json'), 'utf8'));
const PERMISSIONS = JSON.parse(fs.readFileSync(path.join(__dirname, 'devices', 'native', 'permissions.json'), 'utf8'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const MAX_ELEMENTS = 400;
const SETTLE_NEW_MS = Number(process.env.DRAGON_NATIVE_SETTLE_MS) || 700; // a just-appeared element waits this long before a tap
// Fields whose content is sensitive by name (the web mask's families: passwords, one-time codes,
// cards, email, phone). Their value never leaves Dragon (consult 19/11); captures paint them black.
const SENSITIVE_NAME = /(password|mật khẩu|mat khau|passcode|\bpin\b|otp|mã xác|one.?time|cvv|cvc|card number|số thẻ|e-?mail|phone|điện thoại|sđt)/i;
const isSensitive = (e) => !!(e.state && e.state.secure) || ((e.role === 'textbox' || e.role === 'searchbox') && SENSITIVE_NAME.test([e.name, e.placeholder, e.id].filter(Boolean).join(' ')));
function forCaller(snap) {
  return { ...snap, elements: snap.elements.map((e) => (e.value != null && isSensitive(e) ? { ...(({ value, ...rest }) => rest)(e), valueRedacted: { length: String(e.value).length } } : e)) };
}
// 1.11 (consult 19/11): what else a picture of the phone can leak besides a field. The keyboard
// while a sensitive field takes text (key previews, QuickType's suggested one-time code), and a
// notification carrying a code. Painted like the fields, never listed as elements.
const OTP_TEXT = /(?<!\d|\d[:.,/])\d{4,8}(?!\d|%|[:.,/]\d)|(?<!\d|\d:)\b\d{3}[ -]\d{3}\b(?!\d|:\d)|\b\d{2}[ -]\d{2}[ -]\d{2}\b|\b\d(?: \d){5,7}\b|\b(?=[A-Z0-9]{6,8}\b)(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{6,8}\b/;
function maskRegionsOf(raw, elements) {
  const out = [];
  const kb = raw.keyboard;
  if (kb && kb.w > 0 && kb.h > 0) {
    const focused = elements.find((e) => e.state && e.state.focused && (e.role === 'textbox' || e.role === 'searchbox'));
    if (focused ? isSensitive(focused) : elements.some(isSensitive)) out.push({ kind: 'keyboard', x: kb.x, y: kb.y, w: kb.w, h: kb.h });
  }
  for (const t of raw.systemTexts || []) {
    if (!OTP_TEXT.test(String(t.text))) continue;
    out.push({ kind: 'notification', x: t.win ? t.win.x : t.x, y: t.y - 8, w: t.win ? t.win.w : t.w, h: t.h + 16 });
  }
  return out;
}
const INTERACTIVE = new Set(['button', 'link', 'textbox', 'searchbox', 'checkbox', 'switch', 'radio', 'slider', 'combobox', 'listitem', 'tab', 'spinbutton', 'datepicker', 'timepicker', 'menuitem']);

// ── normalizing ──────────────────────────────────────────────────────────────
// raw node (from a driver): { kind, label, text, value, hint, id, x, y, w, h, clickable, editable,
//   enabled, checkable, checked, selected, focused, secure, scrollable, visible, heading, owner,
//   parent (index or -1), window }
function roleOf(n, platform) {
  const table = ROLES[platform] || {};
  const short = String(n.kind || '').split('.').pop();
  let role = table[short] || table[n.kind] || null;
  if (n.heading) role = 'heading';
  if (n.secure || n.editable) role = role === 'searchbox' ? 'searchbox' : 'textbox';
  if (!role || role === 'generic') role = n.clickable ? 'button' : n.checkable ? 'checkbox' : 'generic';
  if (role === 'text' && n.clickable) role = 'button';
  return role;
}

function normalize(raw, platform, opts = {}) {
  const source = platform === 'ios' ? 'ax-ios' : 'ax-android';
  const nodes = raw.nodes || [];
  // A node with no name of its own takes the text below it (TalkBack and VoiceOver read a row by
  // its children): a clickable Android row whose label is in a child TextView is not unlabeled.
  const kids = new Map();
  nodes.forEach((n, i) => { if (n.parent != null && n.parent >= 0) { if (!kids.has(n.parent)) kids.set(n.parent, []); kids.get(n.parent).push(i); } });
  const subtreeText = (i, depth = 0) => {
    if (depth > 6) return '';
    for (const k of kids.get(i) || []) { const c = nodes[k]; const t = (c.label || c.text || '').trim(); if (t) return t; const deeper = subtreeText(k, depth + 1); if (deeper) return deeper; }
    return '';
  };
  const out = [], unlabeled = [], seen = new Map();
  const screen = raw.screen || null;
  nodes.forEach((n, i) => {
    if (n.keyboardKey) return; // the soft keyboard's keys are not the app's controls (Neon 19/11: "delete")
    if (n.visible === false || !(n.w > 0 && n.h > 0)) return;
    if (screen && (n.x >= screen.w || n.y >= screen.h || n.x + n.w <= 0 || n.y + n.h <= 0)) return;
    const role = roleOf(n, platform);
    const own = String(n.label || n.text || '').trim();
    const editable = !!(n.editable || n.secure);
    let name = own || (editable ? String(n.hint || '').trim() : '');
    const interactive = !!(n.clickable || editable || n.checkable || INTERACTIVE.has(role));
    if (!name && interactive) name = subtreeText(i);
    if (!name && !interactive && !n.id) return; // layout containers
    if (!name && !interactive && role === 'generic') return;
    const value = editable ? String(n.value != null ? n.value : (n.text && n.text !== n.hint ? n.text : '')) : (n.value != null && String(n.value) !== name ? String(n.value) : null);
    const baseRef = n.id ? 'id:' + String(n.id).split('/').pop() : 'h:' + role + ':' + (name || '').slice(0, 40);
    const k = (seen.get(baseRef) || 0) + 1; seen.set(baseRef, k);
    const el = {
      role, name, x: Math.round(n.x), y: Math.round(n.y), w: Math.round(n.w), h: Math.round(n.h),
      state: { enabled: n.enabled !== false, selected: !!n.selected, checked: n.checkable ? !!n.checked : undefined, focused: !!n.focused, secure: !!n.secure },
      ref: k > 1 ? baseRef + '#' + k : baseRef, refStability: n.id ? 'strong' : 'heuristic', source,
      ...(value != null && value !== '' && !n.secure ? { value } : {}),
      ...(n.id ? { id: String(n.id).split('/').pop() } : {}),
      ...(editable && n.hint && String(n.hint).trim() !== name ? { placeholder: String(n.hint).trim() } : {}),
      ...(n.owner === 'system' ? { owner: 'system' } : {}),
      ...(interactive ? { interactive: true } : {}),
      ...(n.scrollable ? { scrollable: true } : {}),
    };
    if (el.state.checked === undefined) delete el.state.checked;
    out.push(el);
    if (interactive && !name) unlabeled.push({ role, ref: el.ref, x: el.x, y: el.y, w: el.w, h: el.h, kind: String(n.kind || '').split('.').pop() });
  });
  const elements = out.slice(0, MAX_ELEMENTS);
  const covers = (e) => screen && e.w * e.h >= 0.9 * screen.w * screen.h;
  const empty = elements.length === 0 || (elements.length === 1 && covers(elements[0]));
  const maskRegions = maskRegionsOf(raw, out); // every element, not only the first MAX_ELEMENTS (Neon 19/11)
  return { count: elements.length, elements, unlabeled, source, units: platform === 'ios' ? 'pt' : 'px', screen, foregroundApp: raw.foreground || null, ...(raw.reader ? { reader: raw.reader } : {}), ...(raw.readerNote ? { readerNote: raw.readerNote } : {}), ...(maskRegions.length ? { maskRegions } : {}), ...(empty ? { code: 'AX_TREE_EMPTY' } : {}) };
}

// A cheap signature of what is on screen, to tell whether a step changed it.
function signature(snap) { return snap.elements.map((e) => e.role + '|' + e.name + '|' + (e.value || '') + '|' + e.x + ',' + e.y + '|' + (e.state.checked ? 1 : 0) + (e.state.selected ? 1 : 0)).join('\n'); }

// ── finding ──────────────────────────────────────────────────────────────────
// Image pixels per tree unit, measured once per session from a screenshot (Android 1, iOS 3 on an
// iPhone 16 at @3x); a capture refreshes it.
async function imageScale(s, snap) {
  if (s.shotScale) return s.shotScale;
  const shot = await s.native.screenshot();
  const buf = Buffer.from(String(shot).split(',')[1] || '', 'base64');
  const w = buf.length > 24 && buf.readUInt32BE(12) === 0x49484452 ? buf.readUInt32BE(16) : null;
  s.shotScale = w && snap.screen && snap.screen.w ? w / snap.screen.w : 1;
  return s.shotScale;
}
function targetOfStep(step) {
  for (const k of ['tap', 'click', 'hold', 'longPress', 'doubleTap']) {
    if (step[k] == null || step[k] === true) continue;
    const v = step[k];
    if (typeof v === 'string') return { kind: k, t: /^(id|h):/.test(v) ? { ref: v } : { text: v } };
    if (Array.isArray(v)) return { kind: k, t: { x: v[0], y: v[1] } };
    if (typeof v === 'object') return { kind: k, t: v };
  }
  if (step.ref) return { kind: 'tap', t: { ref: step.ref } };
  return null;
}
const norm = (s) => String(s || '').normalize('NFC').trim().toLowerCase();
function find(snap, t) {
  if (t.x != null && t.y != null) return { ok: true, x: Number(t.x), y: Number(t.y), el: null };
  const els = snap.elements;
  let hits = [];
  if (t.ref) hits = els.filter((e) => e.ref === t.ref);
  else if (t.id) hits = els.filter((e) => e.id === t.id);
  else {
    const want = t.text != null ? t.text : t.name;
    if (want == null && !t.role) return { ok: false, code: 'TARGET_INVALID', hint: 'name a target: text, ref, id, role, or x/y' };
    const pool = t.role ? els.filter((e) => e.role === t.role || (t.role === 'textbox' && e.role === 'searchbox')) : els;
    if (want == null) hits = pool;
    else {
      const tiers = [
        (e) => e.name === want, (e) => e.value === want, (e) => e.placeholder === want, (e) => norm(e.name) === norm(want),
        (e) => norm(e.name).includes(norm(want)) && norm(want).length >= 2, (e) => e.value && norm(e.value).includes(norm(want)) && norm(want).length >= 2,
      ];
      for (const f of tiers) { const m = pool.filter(f); if (m.length) { const inter = m.filter((e) => e.interactive); hits = inter.length ? inter : m; break; } }
    }
  }
  const el = hits[Number(t.nth) || 0];
  if (!el) return { ok: false, code: 'ELEMENT_NOT_FOUND', nearest: nearest(snap, t.text || t.name || t.ref || t.id || ''), hint: 'perceive lists what is on screen; scrollTo finds an element below the fold' };
  return { ok: true, x: el.x + el.w / 2, y: el.y + el.h / 2, el };
}
function nearest(snap, want) {
  const w = norm(want); if (!w) return [];
  const score = (n) => { const s = norm(n); if (!s) return 0; let common = 0; for (const ch of new Set(w)) if (s.includes(ch)) common++; return common / Math.max(w.length, s.length) + (s.includes(w.slice(0, 3)) ? 0.5 : 0); };
  return snap.elements.filter((e) => e.name).map((e) => ({ name: e.name, ref: e.ref, s: score(e.name) })).sort((a, b) => b.s - a.s).slice(0, 3).map(({ name, ref }) => ({ name, ref }));
}

// ── steps ────────────────────────────────────────────────────────────────────
async function perceive(s, opts = {}) {
  const raw = await s.native.tree();
  const snap = normalize(raw, s.native.platform);
  snap.context = 'native'; if (s.appId) snap.appId = s.appId;
  // When each element was first seen: a window that just appeared may still be sliding in on screen
  // while the tree already gives its final place (Android permission dialog, 19/11).
  const now = Date.now(), seen = s.firstSeen || (s.firstSeen = new Map()), keep = new Set();
  for (const e of snap.elements) { const k = e.role + '|' + e.name + '|' + e.ref; keep.add(k); if (!seen.has(k)) seen.set(k, now); }
  for (const k of [...seen.keys()]) if (!keep.has(k)) seen.delete(k);
  s.nativeLast = snap;
  // An empty tree gives no field frames to paint, so the picture cannot be proven masked (consult
  // 19/11, Astra): a strict session gets none; others get it marked privacyMasked:false.
  if (snap.code === 'AX_TREE_EMPTY' && opts.screenshotWhenEmpty !== false) {
    if (s.forbidSyntheticDOM === true || s.strictCapture) snap.screenshotWithheld = 'CAPTURE_MASK_UNPROVEN';
    else { try { snap.screenshot = await s.native.screenshot(); snap.screenshotPrivacyMasked = false; } catch {} }
  }
  return snap;
}

async function effectAfter(s, before, settleMs = 350) {
  await sleep(settleMs);
  const after = await perceive(s, { screenshotWhenEmpty: false });
  const sysBefore = new Set((before ? before.elements : []).filter((e) => e.owner === 'system').map((e) => e.name));
  const newDialog = after.elements.some((e) => e.owner === 'system' && e.interactive && !sysBefore.has(e.name));
  const effect = { changed: !before || signature(before) !== signature(after), newDialog, foregroundApp: after.foregroundApp };
  if (s.appId && after.foregroundApp && after.foregroundApp !== s.appId && !newDialog) {
    const running = await s.native.running(s.appId).catch(() => true);
    if (!running) return { effect, crashed: { code: 'APP_CRASHED', appId: s.appId, log: await s.native.crashLog(s.appId).catch(() => null) } };
  }
  return { effect };
}

const DIRS = { up: [0, -1], down: [0, 1], left: [-1, 0], right: [1, 0] };
// swipe:"up" moves the finger up (the content scrolls down), as on a phone.
function swipePath(snap, dir, o = {}) {
  const W = snap.screen ? snap.screen.w : 1080, H = snap.screen ? snap.screen.h : 2400;
  const [dx, dy] = DIRS[dir] || DIRS.up;
  const cx = o.x != null ? o.x : W / 2, cy = o.y != null ? o.y : H / 2;
  const dist = Number(o.distance) || (dy ? H * 0.5 : W * 0.6);
  return { x1: cx - dx * dist / 2, y1: cy - dy * dist / 2, x2: cx + dx * dist / 2, y2: cy + dy * dist / 2 };
}

async function readValue(s, el) {
  const snap = await perceive(s, { screenshotWhenEmpty: false });
  const again = el.id ? snap.elements.find((e) => e.id === el.id) : snap.elements.find((e) => e.ref === el.ref) || snap.elements.find((e) => e.state.focused && e.role === 'textbox');
  return again ? { value: again.value != null ? again.value : '', secure: again.state.secure } : { value: null };
}

async function runNativeStep(s, step) {
  const d = s.native;
  if (step.context) return switchContext(s, step.context);
  if (step.wait != null && typeof step.wait === 'number') { await sleep(Math.min(step.wait, 30000)); return { step: 'wait', ok: true }; }
  if (step.waitFor || step.assert) {
    const key = step.waitFor ? 'waitFor' : 'assert';
    const spec = typeof step[key] === 'string' ? { text: step[key] } : step[key];
    const deadline = Date.now() + (key === 'assert' ? 0 : (Number(step.timeoutMs) || 10000));
    for (;;) {
      const snap = await perceive(s, { screenshotWhenEmpty: false });
      const f = find(snap, spec);
      const ok = spec.absent ? !f.ok : f.ok;
      if (ok) return { step: key, ok: true, ...(f.el ? { ref: f.el.ref } : {}) };
      if (Date.now() >= deadline) return { step: key, ok: false, code: key === 'assert' ? 'ASSERT_FAILED' : 'WAIT_TIMEOUT', ...(f.ok ? {} : { nearest: f.nearest }) };
      await sleep(250);
    }
  }
  const tgt = targetOfStep(step);
  if (tgt) {
    let before = await perceive(s, { screenshotWhenEmpty: false });
    // 1.11 tap by picture (consult 19/11): x/y read off a screenshot are image pixels; the caller says
    // so with space:"image" and Dragon divides by the screenshot's scale (screenshotScale in every
    // native capture). Plain x/y stay in the tree's units (pt on iOS, px on Android).
    let visual = null;
    if (tgt.t.x != null && tgt.t.y != null && !(Number.isFinite(Number(tgt.t.x)) && Number.isFinite(Number(tgt.t.y)))) return { step: tgt.kind, ok: false, code: 'TARGET_INVALID', hint: 'x and y must be numbers' };
    if (tgt.t.x != null && tgt.t.y != null && tgt.t.space != null) {
      if (tgt.t.space !== 'image' && tgt.t.space !== 'screen') return { step: tgt.kind, ok: false, code: 'TARGET_INVALID', hint: 'space is "image" (screenshot pixels) or "screen" (the tree\'s units, ' + before.units + ')' };
      if (tgt.t.space === 'image') {
        const k = await imageScale(s, before);
        visual = { space: 'image', image: { x: Number(tgt.t.x), y: Number(tgt.t.y) }, screenshotScale: k };
        tgt.t = { x: Number(tgt.t.x) / k, y: Number(tgt.t.y) / k };
      }
      const sc = before.screen;
      if (sc && (tgt.t.x < 0 || tgt.t.y < 0 || tgt.t.x >= sc.w || tgt.t.y >= sc.h)) return { step: tgt.kind, ok: false, code: 'POINT_OFF_SCREEN', x: Math.round(tgt.t.x), y: Math.round(tgt.t.y), screen: sc, units: before.units, ...(visual || {}) };
    }
    let at = find(before, tgt.t);
    if (!at.ok) return { step: tgt.kind, ...at };
    // Tap only what has stopped moving: a dialog sliding in was read low and the tap landed on the
    // button below (Android permission dialog, 19/11: "Don't allow" instead of "While using the app").
    if (at.el) {
      for (let i = 0; i < 8; i++) {
        await sleep(120);
        const again = await perceive(s, { screenshotWhenEmpty: false });
        const a2 = find(again, tgt.t); // the caller's own target: ids repeat across list rows (android:id/text1)
        if (!a2.ok) return { step: tgt.kind, ...a2 };
        const still = Math.abs(a2.el.x - at.el.x) <= 4 && Math.abs(a2.el.y - at.el.y) <= 4;
        before = again; at = a2;
        if (still) break;
      }
    }
    if (at.el && at.el.state.enabled === false) return { step: tgt.kind, ok: false, code: 'ELEMENT_DISABLED', ref: at.el.ref };
    if (at.el && s.firstSeen) { const need = at.el.owner === 'system' ? 2 * SETTLE_NEW_MS : SETTLE_NEW_MS; const age = Date.now() - (s.firstSeen.get(at.el.role + '|' + at.el.name + '|' + at.el.ref) || 0); if (age < need) await sleep(need - age); }
    if (tgt.kind === 'hold' || tgt.kind === 'longPress') await d.tap(at.x, at.y, Number(step.holdMs) || 800);
    else if (tgt.kind === 'doubleTap') { await d.tap(at.x, at.y, 40); await sleep(80); await d.tap(at.x, at.y, 40); }
    else await d.tap(at.x, at.y, 60);
    const ef = await effectAfter(s, before);
    return { step: tgt.kind, ok: !ef.crashed, input: visual ? 'xy-visual' : 'touch', x: Math.round(at.x), y: Math.round(at.y), ...(visual || {}), ...(at.el ? { ref: at.el.ref, name: at.el.name } : {}), effect: ef.effect, ...(ef.crashed || {}) };
  }
  if (step.type != null || step.fill) {
    const f = step.fill || {};
    const text = String(step.fill ? f.value : step.type);
    const into = step.fill ? (f.ref ? { ref: f.ref } : f.id ? { id: f.id } : f.x != null ? { x: f.x, y: f.y } : (f.text || f.name) ? { text: f.text || f.name, role: 'textbox' } : null) : (step.into ? (typeof step.into === 'string' ? (/^(id|h):/.test(step.into) ? { ref: step.into } : { text: step.into, role: 'textbox' }) : step.into) : null);
    let el = null;
    if (d.prepareTyping) await d.prepareTyping(); // Android: Dragon's keyboard is chosen before the field takes focus
    if (into) {
      const snap = await perceive(s, { screenshotWhenEmpty: false });
      const at = find(snap, into);
      if (!at.ok) return { step: step.fill ? 'fill' : 'type', ...at };
      el = at.el; await d.tap(at.x, at.y, 60); await sleep(250);
    } else {
      const snap = await perceive(s, { screenshotWhenEmpty: false });
      el = snap.elements.find((e) => e.state.focused && e.role === 'textbox') || null;
      // iOS's tree does not say which field has focus: type into it unverified rather than refuse.
      if (!el && d.reportsFocus !== false) return { step: 'type', ok: false, code: 'NO_FOCUSED_FIELD', hint: 'tap a field first, or pass into:"<field name>"' };
    }
    const clear = step.fill ? true : !!step.clear;
    let got = null, attempts = 0;
    for (; attempts < 3; attempts++) {
      if (clear) await d.clearField();
      await d.typeText(text);
      await sleep(150);
      if (!el) break;
      const r = await readValue(s, el);
      got = r;
      if (r.secure || r.value == null) break;
      if (clear ? r.value === text : r.value.endsWith(text)) break;
      if (!clear) break;
    }
    const verified = got && !got.secure && got.value != null ? (clear ? got.value === text : got.value.endsWith(text)) : null;
    return { step: step.fill ? 'fill' : 'type', ok: verified !== false, ...(d.lastInput ? { input: d.lastInput } : {}), verify: verified === true ? 'readback' : verified === false ? 'mismatch' : got && got.secure ? 'secure-field' : 'unverified', ...(attempts > 0 ? { attempts: attempts + 1 } : {}), ...(el ? { ref: el.ref } : {}), ...(verified === false ? { code: 'FILL_MISMATCH', ...(el && isSensitive(el) ? { gotLength: String(got.value).length } : { got: String(got.value).slice(0, 80) }) } : {}) };
  }
  if (step.swipe != null || step.scroll != null) {
    const before = await perceive(s, { screenshotWhenEmpty: false });
    let dir, o = {};
    if (step.swipe != null) { o = typeof step.swipe === 'object' ? step.swipe : { direction: step.swipe }; dir = o.direction || 'up'; }
    else { const sc = step.scroll; const dy = Number(sc.deltaY || sc.delta || 0), dx = Number(sc.deltaX || 0); dir = Math.abs(dx) > Math.abs(dy) ? (dx > 0 ? 'left' : 'right') : (dy >= 0 ? 'up' : 'down'); o = { distance: Math.abs(dy || dx) || undefined }; }
    if (o.at) { const at = find(before, typeof o.at === 'string' ? { text: o.at } : o.at); if (!at.ok) return { step: 'swipe', ...at }; o = { ...o, x: at.x, y: at.y }; }
    const p = swipePath(before, dir, o);
    await d.swipe(p.x1, p.y1, p.x2, p.y2, Number(o.durationMs) || 250);
    const ef = await effectAfter(s, before, 450);
    return { step: step.swipe != null ? 'swipe' : 'scroll', ok: !ef.crashed, direction: dir, path: p, effect: ef.effect, ...(ef.crashed || {}) };
  }
  if (step.scrollTo != null) {
    const spec = typeof step.scrollTo === 'string' ? { text: step.scrollTo } : step.scrollTo;
    if (spec.mode != null && spec.mode !== 'a11y' && spec.mode !== 'touch') return { step: 'scrollTo', ok: false, code: 'TARGET_INVALID', hint: 'mode is "touch" (default) or "a11y"' };
    const max = Math.min(Number(spec.maxSwipes || step.maxSwipes) || 40, 120);
    let dir = spec.direction || 'up'; let swipes = 0, flips = 0, lastSig = null, slow = false, passed = false;
    const t0 = Date.now(); const deadline = t0 + Math.min(Number(spec.timeoutMs || step.timeoutMs) || 90000, 300000);
    const inView = (f, H) => f.ok && f.el && f.el.y >= H * 0.08 && f.el.y + f.el.h <= H * 0.92;
    // 1.11 opt-in (consult 19/11, Q4): scroll through accessibility (ACTION_SCROLL_FORWARD/BACKWARD),
    // no finger and no fling. Labelled input:"a11y-scroll": an app may react to it differently than to
    // a finger, which is why touch stays the default. Android only (iOS has no such action here).
    if (spec.mode === 'a11y') {
      if (typeof d.a11yScroll !== 'function') return { step: 'scrollTo', ok: false, code: 'SCROLL_MODE_UNSUPPORTED', mode: 'a11y', platform: d.platform, hint: 'mode:"a11y" scrolls through Android accessibility; on iOS leave mode out (touch)' };
      let fwd = (spec.direction || 'up') !== 'down', ends = 0, nudged = false;
      for (;;) {
        if (Date.now() > deadline) return { step: 'scrollTo', ok: false, code: 'SCROLL_TIMEOUT', input: 'a11y-scroll', swipes, ms: Date.now() - t0 };
        const snap = await perceive(s, { screenshotWhenEmpty: false });
        const f = find(snap, spec);
        const H = snap.screen ? snap.screen.h : Infinity;
        if (inView(f, H)) return { step: 'scrollTo', ok: true, input: 'a11y-scroll', ref: f.el.ref, name: f.el.name, swipes, ms: Date.now() - t0, ...(nudged ? { finish: 'touch' } : {}) };
        if (swipes >= max) return { step: 'scrollTo', ok: false, code: 'ELEMENT_NOT_FOUND', input: 'a11y-scroll', swipes, nearest: f.nearest };
        if (f.ok && f.el) {
          // A page-sized scroll would carry a row seen at the edge past the middle band: the last bit
          // is a short slow drag (labelled finish:"touch").
          const up = f.el.y + f.el.h > H * 0.92;
          const p = swipePath(snap, up ? 'up' : 'down', { distance: Math.min(H * 0.3, Math.abs(up ? f.el.y + f.el.h - H * 0.6 : H * 0.4 - f.el.y) + 20) });
          await d.swipe(p.x1, p.y1, p.x2, p.y2, 350, 120); swipes++; nudged = true;
          await sleep(150);
          continue;
        }
        const r = await d.a11yScroll(fwd ? 'forward' : 'backward', snap.screen ? snap.screen.w / 2 : -1, snap.screen ? snap.screen.h / 2 : -1);
        swipes++;
        if (!r.ok) {
          if (r.error === 'no-scrollable') return { step: 'scrollTo', ok: false, code: 'NOT_SCROLLABLE', input: 'a11y-scroll', swipes, hint: 'nothing on screen scrolls through accessibility; leave mode out (touch)' };
          if (++ends >= 2) return { step: 'scrollTo', ok: false, code: 'ELEMENT_NOT_FOUND', input: 'a11y-scroll', swipes, hint: 'scrolled both ways to the end', nearest: f.nearest };
          fwd = !fwd;
        }
        await sleep(120);
      }
    }
    for (;;) {
      if (Date.now() > deadline) return { step: 'scrollTo', ok: false, code: 'SCROLL_TIMEOUT', swipes, ms: Date.now() - t0 };
      const snap = await perceive(s, { screenshotWhenEmpty: false });
      const f = find(snap, spec);
      const H = snap.screen ? snap.screen.h : Infinity;
      if (inView(f, H)) {
        // A list keeps gliding after the finger lifts: return once the element has stopped moving,
        // so the next tap lands on it (iOS momentum moved the row under the tap in the N0 bench).
        await sleep(200);
        const again = find(await perceive(s, { screenshotWhenEmpty: false }), spec);
        if (inView(again, H) && Math.abs(again.el.y - f.el.y) <= 4) return { step: 'scrollTo', ok: true, ref: again.el.ref, name: again.el.name, swipes, ms: Date.now() - t0 };
        continue;
      }
      if (f.ok && f.el) { dir = f.el.y + f.el.h > H * 0.92 ? 'up' : 'down'; slow = true; }
      else if (passed) dir = dir === 'up' ? 'down' : 'up';
      passed = false;
      const sig = signature(snap);
      if (sig === lastSig) { if (flips++ >= 1) return { step: 'scrollTo', ok: false, code: 'ELEMENT_NOT_FOUND', swipes, hint: 'scrolled both ways to the end', nearest: f.nearest }; dir = dir === 'up' ? 'down' : 'up'; }
      lastSig = sig;
      if (swipes >= max) return { step: 'scrollTo', ok: false, code: 'ELEMENT_NOT_FOUND', swipes, nearest: f.nearest };
      const Hs = snap.screen ? snap.screen.h : 2000;
      if (slow) {
        // In sight, or passed during a fling: drag without a fling (the finger rests before lifting).
        const p = swipePath(snap, dir, { distance: Hs * (f.ok ? 0.3 : 0.5) });
        await d.swipe(p.x1, p.y1, p.x2, p.y2, 350, 120); swipes++;
        await sleep(150);
        continue;
      }
      // Not in sight: fling, and keep reading while the list glides (rows off screen are not in the
      // tree, so a fast list could carry the element past between reads). Seen on the way and gone
      // once it stops → it was passed: come back with slow drags.
      // The fling must not carry a row past between two reads: Android reads in ~5 ms, so it flings
      // hard and starts the next fling while the list still glides; iOS reads in ~0.35 s, so its
      // finger moves at most ~2 screens a second and it reads until the list stops.
      // iOS keeps 1.10's gentle fling with the resident reader too: a faster fling, or starting the next
      // one while the list still glides, carried row 250 past unseen on the 19/11 runs.
      const ios = d.platform === 'ios';
      const p = swipePath(snap, dir, { distance: Hs * (ios ? 0.8 : 0.7) });
      await d.swipe(p.x1, p.y1, p.x2, p.y2, ios ? 320 : 150); swipes++;
      // The next fling starts while this one still glides fast (at most ~0.7 s of reading), so a long
      // list moves at fling speed the whole way; a stopped list (the end) shows as an unchanged screen.
      let seen = false, prev = null; const tg = Date.now();
      const windowMs = ios ? 1000 : 350;
      while (Date.now() - tg < windowMs) {
        const g = await perceive(s, { screenshotWhenEmpty: false });
        if (find(g, spec).ok) { seen = true; break; }
        const gs = signature(g);
        if (gs === prev) break;
        prev = gs;
        await sleep(d.platform === 'ios' ? 0 : 40);
      }
      if (seen) {
        // Seen while gliding: let it stop, then fine-tune with slow drags.
        let p2 = null; for (let i = 0; i < 30; i++) { const g = await perceive(s, { screenshotWhenEmpty: false }); const gs = signature(g); if (gs === p2) break; p2 = gs; await sleep(60); }
        slow = true; passed = true;
      }
    }
  }
  if (step.pullToRefresh) {
    const before = await perceive(s, { screenshotWhenEmpty: false });
    const H = before.screen ? before.screen.h : 2000, W = before.screen ? before.screen.w : 1000;
    await d.swipe(W / 2, H * 0.3, W / 2, H * 0.75, 500, 150);
    const ef = await effectAfter(s, before, 800);
    return { step: 'pullToRefresh', ok: !ef.crashed, effect: ef.effect, ...(ef.crashed || {}) };
  }
  if (step.pinch != null) {
    const before = await perceive(s, { screenshotWhenEmpty: false });
    const o = typeof step.pinch === 'object' ? step.pinch : { scale: step.pinch === 'in' ? 0.5 : 2 };
    let cx = before.screen ? before.screen.w / 2 : 500, cy = before.screen ? before.screen.h / 2 : 1000;
    if (o.at) { const at = find(before, typeof o.at === 'string' ? { text: o.at } : o.at); if (!at.ok) return { step: 'pinch', ...at }; cx = at.x; cy = at.y; }
    await d.pinch(cx, cy, Number(o.scale) || 2, Number(o.durationMs) || 400);
    const ef = await effectAfter(s, before);
    return { step: 'pinch', ok: !ef.crashed, scale: Number(o.scale) || 2, effect: ef.effect, ...(ef.crashed || {}) };
  }
  if (step.button) {
    const before = s.nativeLast;
    const r = await d.button(String(step.button));
    if (r && r.ok === false) return { step: 'button', ...r };
    const ef = await effectAfter(s, before, 500);
    return { step: 'button', ok: !ef.crashed, button: step.button, effect: ef.effect, ...(ef.crashed || {}) };
  }
  if (step.key) { await d.key(String(step.key)); return { step: 'key', ok: true }; }
  if (step.rotate != null) {
    const to = step.rotate === 'toggle' || step.rotate === true ? (s.orientation === 'landscape' ? 'portrait' : 'landscape') : step.rotate;
    await s.adapter.rotate(to); s.orientation = to; s.shotScale = null; return { step: 'rotate', ok: true, orientation: to };
  }
  if (step.goto || step.navigate) return { step: 'goto', ok: false, code: 'NATIVE_CONTEXT', hint: 'the session is in the native app; open a screen with app.launch {deeplink}, or switch with {context:"browser"}' };
  if (step.read != null || step.eval != null) return { step: 'read', ok: false, code: 'NATIVE_CONTEXT', hint: 'a native app has no page script; read the screen with perceive (value, state) or switch to a webview context' };
  return { step: Object.keys(step)[0] || '?', ok: false, code: 'STEP_UNSUPPORTED_IN_NATIVE', hint: 'native steps: tap/click/hold/doubleTap, type {into?, clear?}, fill, swipe, scroll, scrollTo, pullToRefresh, pinch, button (back|home|appSwitch), key, rotate, wait, waitFor, assert, context' };
}

async function leaveWebview(s) { if (s.webview) { const w = s.webview; s.webview = null; await w.close().catch(() => {}); } }
async function switchContext(s, ctx) {
  const id = String(ctx);
  if (id === 'native') { if (!s.native) return { step: 'context', ok: false, code: 'NATIVE_UNSUPPORTED' }; await leaveWebview(s); s.context = 'native'; return { step: 'context', ok: true, context: 'native' }; }
  if (id === 'browser') { await leaveWebview(s); s.context = 'browser'; if (s.native && s.native.leaveNative) s.native.leaveNative().catch(() => {}); return { step: 'context', ok: true, context: 'browser' }; }
  const m = /^webview(?::(\d+))?$/.exec(id);
  if (m) {
    if (!s.native || !s.appId) return { step: 'context', ok: false, code: 'CONTEXT_UNKNOWN', context: id, hint: 'launch the app first (app.launch)' };
    const views = s.native.webviews ? await s.native.webviews(s.appId).catch(() => []) : [];
    const n = Number(m[1] || 1);
    const target = views[n - 1];
    if (!target) {
      const snap = await perceive(s, { screenshotWhenEmpty: false }).catch(() => null);
      const seen = snap && snap.elements.some((e) => e.role === 'webview');
      return { step: 'context', ok: false, code: views.length || seen ? 'CONTEXT_NOT_DEBUGGABLE' : 'CONTEXT_UNKNOWN', context: id, webviews: views.length, hint: views.length ? 'the app has ' + views.length + ' debuggable WebView(s)' : seen ? 'the WebView is not debuggable: enable it in the app\'s debug build (Android WebView.setWebContentsDebuggingEnabled(true); iOS webView.isInspectable = true), or stay in native: its content is in the accessibility tree' : 'no WebView found in ' + s.appId };
    }
    await leaveWebview(s);
    const { WebViewContext } = require('./lanes/webview-context.cjs');
    s.webview = await WebViewContext.open(s, { ...target, contextId: 'webview:' + n }, target.bounds || { x: 0, y: 0 });
    if (!target.bounds) {
      // Where the WebView sits on screen (iOS gives no frame with the target): the tree node whose
      // size is the page's viewport (CSS px = points in a WKWebView); the largest one if several.
      const vp = await s.webview.evaluate('({ w: innerWidth, h: innerHeight })').catch(() => null);
      const raw = await s.native.tree().catch(() => ({ nodes: [] }));
      const fits = raw.nodes.filter((x) => vp && Math.abs(x.w - vp.w) <= 2 && Math.abs(x.h - vp.h) <= 2 && x.kind !== 'Application');
      const box = fits.sort((a, b) => b.y - a.y)[0];
      if (box) s.webview.bounds = { x: box.x, y: box.y, w: box.w, h: box.h };
      else { await leaveWebview(s); return { step: 'context', ok: false, code: 'CONTEXT_NOT_LOCATED', context: id, viewport: vp, hint: 'the WebView answered but its place on screen was not found in the tree, so taps cannot be aimed; stay in native' }; }
    }
    s.context = 'webview:' + n;
    return { step: 'context', ok: true, context: s.context, url: target.url || null, title: target.title || null };
  }
  return { step: 'context', ok: false, code: 'CONTEXT_UNKNOWN', context: id, hint: 'contexts lists what this session has' };
}

// ── app.* ────────────────────────────────────────────────────────────────────
// App ids go into adb shell / simctl command lines: only package / bundle-id characters (Astra 19/11).
const APP_ID_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_-]+)+$/;
async function handleApp(method, s, p) {
  const d = s.native;
  if (!d) return { ok: false, code: 'NATIVE_UNSUPPORTED', lane: s.lane };
  const named = p.appId != null ? String(p.appId) : method === 'app.terminate' || method === 'app.grant' || method === 'app.revoke' ? s.appId : null;
  if (named != null && !APP_ID_RE.test(named)) return { ok: false, code: 'APP_ID_INVALID', appId: String(named).slice(0, 120), hint: 'an Android package name or iOS bundle id, like com.example.app' };
  switch (method) {
    case 'app.install': {
      if (!p.path) return { ok: false, code: 'APP_PATH_REQUIRED' };
      const r = await d.install(path.resolve(String(p.path)));
      if (r.ok) (s.appVersions || (s.appVersions = new Map())).set(r.appId, r.version || null);
      return r;
    }
    case 'app.launch': {
      if (!p.appId) return { ok: false, code: 'APP_ID_REQUIRED' };
      // A recording started in the phone's browser masks web pages only: it cannot follow into an app.
      if (s.rec && !s.rec.native) return { ok: false, code: 'RECORDING_CONTEXT_CHANGE', hint: 'stop the browser recording first; start a new one once the app is open (it masks native fields)' };
      await leaveWebview(s);
      const r = await d.launch({ appId: String(p.appId), deeplink: p.deeplink, args: p.args, clean: p.clean === true });
      if (r.ok) { s.appId = String(p.appId); s.appVersion = s.appVersions ? s.appVersions.get(s.appId) || null : null; s.context = 'native'; r.settledMs = await settle(s); }
      return r;
    }
    case 'app.terminate': await leaveWebview(s); if (String(s.context || '').startsWith('webview')) s.context = 'native'; return d.terminate(String(p.appId || s.appId));
    case 'app.uninstall': { await leaveWebview(s); if (String(s.context || '').startsWith('webview')) s.context = 'native'; const r = await d.uninstall(String(p.appId)); if (r.ok && s.appId === p.appId) s.appId = null; if (r.ok && s.appVersions) s.appVersions.delete(String(p.appId)); return r; }
    case 'app.list': return d.list();
    case 'app.grant': case 'app.revoke': {
      const perm = PERMISSIONS[String(p.permission || '')];
      if (!perm || typeof perm !== 'object') return { ok: false, code: 'PERMISSION_UNKNOWN', permission: p.permission, known: Object.keys(PERMISSIONS).filter((k) => k !== 'note') };
      const mapped = perm[d.platform];
      if (mapped == null) return { ok: false, code: 'PERMISSION_NOT_GRANTABLE', permission: p.permission, platform: d.platform, hint: 'this platform cannot grant it ahead of time: let the app ask, then tap the system dialog\'s button by its text (it shows in perceive with owner:"system")' };
      return d[method === 'app.grant' ? 'grant' : 'revoke'](String(p.appId || s.appId), mapped, String(p.permission));
    }
    default: return { ok: false, code: 'METHOD_UNSUPPORTED_ON_DEVICE_LANE', method };
  }
}

// After a launch the accessibility tree lags the screen (the N1 e2e read the previous screen right
// after `am start -W`): wait until the app is in front and two reads in a row agree (at most 6 s).
async function settle(s, maxMs = 6000) {
  const t0 = Date.now(); let last = null;
  while (Date.now() - t0 < maxMs) {
    let snap = null; try { snap = await perceive(s, { screenshotWhenEmpty: false }); } catch {}
    const front = snap && (!snap.foregroundApp || snap.foregroundApp === s.appId || s.native.platform === 'ios');
    const sig = snap && front && snap.count ? signature(snap) : null;
    if (sig && sig === last) return Date.now() - t0;
    last = sig; await sleep(200);
  }
  return Date.now() - t0;
}

async function contexts(s) {
  const cur = s.context || 'browser';
  const list = [{ id: 'browser', active: cur === 'browser' }];
  if (s.native) list.push({ id: 'native', active: cur === 'native', appId: s.appId || null });
  if (s.native && s.appId && s.native.webviews) {
    const views = await s.native.webviews(s.appId).catch(() => []);
    views.forEach((v, i) => list.push({ id: 'webview:' + (i + 1), active: cur === 'webview:' + (i + 1), debuggable: true, url: v.url || null, title: v.title || null }));
    if (!views.length && cur === 'native' && s.nativeLast && s.nativeLast.elements.some((e) => e.role === 'webview')) list.push({ id: 'webview', debuggable: false, hint: 'a WebView is on screen but not debuggable; its content is still in the native tree' });
  }
  return { ok: true, context: cur, contexts: list };
}

module.exports = { SENSITIVE_NAME, OTP_TEXT, maskRegionsOf, imageScale, isSensitive, forCaller, normalize, roleOf, find, targetOfStep, perceive, runNativeStep, handleApp, contexts, switchContext, leaveWebview, signature, swipePath, PERMISSIONS, ROLES };
