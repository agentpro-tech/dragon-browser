(function installDragonFidelity(root) {
  'use strict';
  // B3 human-fidelity core — runtime-neutral, dependency-free. It ONLY validates,
  // caps, and produces a reproducible schedule for OPT-IN fidelity params. It never
  // dispatches input, reads a clipboard, or touches the DOM; the trusted CDP paths
  // in background.js consume the schedule. Absent fidelity => normaliseFidelity
  // returns null and the caller keeps the exact pre-B3 deterministic route.

  const TRAJECTORIES = Object.freeze(['linear', 'arc', 'human']);
  const MS_CAP = 5000;          // reuse the hover dwell ceiling for every bounded delay
  const WHEEL_STEP_CAP = 2000;
  const WHEEL_STEPS_CAP = 50;
  const SEED_MAX = 64;

  function clampMs(value, fallback, cap) {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(0, Math.min(Math.round(n), cap == null ? MS_CAP : cap));
  }
  function sanitizeSeed(value) {
    if (value == null) return null;
    const clean = String(value).replace(/[\u0000-\u001F\u007F-\u009F]/g, "").trim().slice(0, SEED_MAX);
    return clean || null;
  }

  // Return null when nothing is supplied (the legacy path), otherwise a curated,
  // capped descriptor carrying ONLY the fields the caller actually provided plus the
  // `deterministic` disclosure. No secret/clipboard content is ever placed here.
  function normaliseFidelity(input) {
    if (input == null) return null;
    if (typeof input !== 'object' || Array.isArray(input)) {
      const e = new Error('fidelity must be an object'); e.code = 'BAD_REQUEST'; throw e;
    }
    const out = {};
    if (Object.prototype.hasOwnProperty.call(input, 'trajectory')) {
      const t = String(input.trajectory);
      if (!TRAJECTORIES.includes(t)) { const e = new Error('fidelity.trajectory must be linear|arc|human'); e.code = 'BAD_REQUEST'; throw e; }
      out.trajectory = t;
    }
    if (Object.prototype.hasOwnProperty.call(input, 'dwellMs')) out.dwellMs = clampMs(input.dwellMs, 0, MS_CAP);
    if (input.wheelCadence != null && typeof input.wheelCadence === 'object') {
      out.wheelCadence = {
        stepMs: clampMs(input.wheelCadence.stepMs, 80, WHEEL_STEP_CAP),
        steps: Math.max(1, Math.min(Math.round(Number(input.wheelCadence.steps) || 4), WHEEL_STEPS_CAP)),
      };
    }
    if (input.typingCadence != null && typeof input.typingCadence === 'object') {
      const minMs = clampMs(input.typingCadence.minMs, 35, MS_CAP);
      const maxMs = Math.max(minMs, clampMs(input.typingCadence.maxMs, 90, MS_CAP));
      out.typingCadence = { minMs, maxMs };
    }
    if (input.pastePolicy != null && typeof input.pastePolicy === 'object') {
      out.pastePolicy = { enabled: input.pastePolicy.enabled === true };
      if (Object.prototype.hasOwnProperty.call(input.pastePolicy, 'viaClipboard')) out.pastePolicy.viaClipboard = input.pastePolicy.viaClipboard === true;
    }
    const seed = sanitizeSeed(Object.prototype.hasOwnProperty.call(input, 'seed') ? input.seed : null);
    if (seed != null) out.seed = seed;
    out.deterministic = seed != null;
    return out;
  }

  // xfnv1a hash → mulberry32 PRNG: equal explicit seeds yield byte-identical
  // schedules. An omitted seed intentionally uses fresh entropy and is disclosed
  // by normaliseFidelity as deterministic:false.
  function hashSeed(str) {
    let h = 2166136261 >>> 0;
    for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }
  function prng(seed) {
    let a = seed >>> 0;
    return function next() {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function ease(t) { return t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2; }

  // A pure function of (spec, n): the reproducible per-step trajectory/cadence plan.
  // Each entry carries an eased position `t`, bounded jitter, and a delay; pointer
  // paths use t/jitter, typing paths use delayMs. Seed drives all variation.
  function makeSchedule(spec, n) {
    spec = spec && typeof spec === 'object' ? spec : {};
    const count = Math.max(1, Math.min(Math.round(Number(n) || 1), 200));
    const rnd = spec.seed == null ? Math.random : prng(hashSeed(String(spec.seed)));
    const cadence = spec.typingCadence && typeof spec.typingCadence === 'object' ? spec.typingCadence : null;
    const magnitude = spec.trajectory === 'human' ? 1.5 : spec.trajectory === 'arc' ? 1.0 : 0;
    const out = [];
    for (let i = 1; i <= count; i++) {
      const r1 = rnd(), r2 = rnd(), r3 = rnd();
      const last = i === count;
      out.push({
        t: ease(i / count),
        jitterX: last ? 0 : (r1 - 0.5) * magnitude,
        jitterY: last ? 0 : (r2 - 0.5) * magnitude,
        delayMs: cadence ? Math.round(cadence.minMs + r3 * (cadence.maxMs - cadence.minMs)) : Math.round(2 + r3 * 4),
      });
    }
    return out;
  }

  const api = Object.freeze({ normaliseFidelity, makeSchedule });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonFidelity = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
