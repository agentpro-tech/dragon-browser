// R1a — forced environment states, isolated-world sensors, the native frame window and the
// paint-ordered snapshot. Pure and dependency-free, dual-export (SW importScripts + node require)
// like the other extension cores, so the CDP-level logic is the same code whether it drives a tab
// through chrome.debugger (the extension) or through any other CDP session (the tests use one).
//
// Boundaries (BA R1a, PART 3):
// - Forced states live only at the environment layer: network, CPU, timezone, locale, media,
//   animation playback rate (evidence tab only) and request hold/release/fail by URL pattern.
//   Nothing here writes page state, and there is no fake clock in the page.
// - Every condition is recorded (conditionsRecord, carried in receipt.env.conditions) and returns
//   to its default when the case ends; the restore is read back and compared with the readback
//   taken before the case first changed anything.
// - Sensors run in a named isolated world. Page scripts cannot see the world's globals, its
//   observers or its binding, and the sensors never depend on timers or animation frames (their
//   ids are shared with the page, which can cancel them): only observers, listeners registered at
//   document start, and microtasks.
// - Detectors (rules U/T) are not here: Dragon measures and records, QA GUI decides.
(function (root) {
  'use strict';

  const VERSION = 1;

  // ── limits and defaults ────────────────────────────────────────────────────
  const LIMITS = Object.freeze({
    latencyMs: [0, 60000],
    kbps: [1, 1000000],
    cpuRate: [1, 20],
    playbackRate: [0.01, 1],
    ttlMs: [1000, 60 * 60 * 1000],
    defaultTtlMs: 15 * 60 * 1000,
    rules: 16,
    patternChars: 512,
    bodyBytes: 64 * 1024,
    holdMs: [1, 120000],
    defaultHoldMs: 30000,
    delayMs: [1, 60000],
    times: [1, 1000],
    sensorBuffer: 5000,
    sensorReadMax: 2000,
    sensorMaxTargets: [1, 2000],
    sensorDefaultTargets: 300,
    sensorMaxBatch: 500,
    framesMaxMs: [100, 10000],
    framesDefaultMs: 4000,
    framesMaxFrames: [1, 900],
    framesDefaultFrames: 600,
    framesMaxBytes: 48 * 1024 * 1024,
    framesMaxWidth: [64, 1920],
    framesDefaultWidth: 480,
    framesQuality: [10, 90],
    framesDefaultQuality: 50,
    framesMaxKeep: [1, 120],
    framesDefaultKeep: 24,
    framesPairMs: 250,
    framesIndexMax: 900,
    paintTargets: 20,
  });

  // Network presets in the units the caller writes (ms, kbit/s). Values follow the DevTools presets.
  const NETWORK_PRESETS = Object.freeze({
    offline: Object.freeze({ offline: true, latencyMs: 0, downloadKbps: null, uploadKbps: null }),
    'slow-3g': Object.freeze({ offline: false, latencyMs: 2000, downloadKbps: 400, uploadKbps: 400 }),
    'fast-3g': Object.freeze({ offline: false, latencyMs: 563, downloadKbps: 1440, uploadKbps: 675 }),
    'slow-4g': Object.freeze({ offline: false, latencyMs: 165, downloadKbps: 8100, uploadKbps: 1350 }),
  });

  const MEDIA_FEATURES = Object.freeze({
    colorScheme: { name: 'prefers-color-scheme', values: ['dark', 'light'] },
    reducedMotion: { name: 'prefers-reduced-motion', values: ['reduce', 'no-preference'] },
    forcedColors: { name: 'forced-colors', values: ['active', 'none'] },
    contrast: { name: 'prefers-contrast', values: ['more', 'less', 'no-preference', 'custom'] },
    reducedTransparency: { name: 'prefers-reduced-transparency', values: ['reduce', 'no-preference'] },
  });
  const MEDIA_TYPES = ['print', 'screen'];
  const RULE_ACTIONS = ['hold', 'delay', 'fail', 'respond'];
  const ERROR_REASONS = ['Failed', 'Aborted', 'TimedOut', 'AccessDenied', 'ConnectionClosed', 'ConnectionReset', 'ConnectionRefused',
    'ConnectionAborted', 'ConnectionFailed', 'NameNotResolved', 'InternetDisconnected', 'AddressUnreachable', 'BlockedByClient', 'BlockedByResponse'];
  const RESOURCE_TYPES = ['Document', 'Stylesheet', 'Image', 'Media', 'Font', 'Script', 'TextTrack', 'XHR', 'Fetch', 'Prefetch', 'EventSource',
    'WebSocket', 'Manifest', 'SignedExchange', 'Ping', 'CSPViolationReport', 'Preflight', 'FedCM', 'Other'];
  const HTTP_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
  const DIMENSIONS = ['cpu', 'timezone', 'locale', 'media', 'network', 'animation', 'requests'];
  const ROLES = ['test', 'evidence'];

  const SENSOR_KINDS = Object.freeze(['mutation', 'resize', 'visibility', 'loaf', 'event', 'input', 'focus', 'scroll']);
  const STREAM_KINDS = Object.freeze(['layout-shift', 'animation']);
  const ALL_SENSOR_KINDS = Object.freeze([...SENSOR_KINDS, ...STREAM_KINDS]);
  const DEFAULT_WATCH = 'button,a[href],input,select,textarea,summary,[role=button],[role=link],[role=checkbox],[role=switch],[role=tab],' +
    '[role=menuitem],[role=option],[role=combobox],[role=dialog],[role=alertdialog],[role=alert],[role=status],[aria-live],dialog,[popover],form';
  // Dragon's own nodes (privacy mask, cursor, ripple, marks, banner) never count as page activity.
  const OWN_ID_PREFIXES = Object.freeze(['__db_', '__dragon', 'cabinet-agent-banner']);

  function typed(code, message, extra) {
    const error = new Error(code + ': ' + message);
    error.code = code;
    if (extra) Object.assign(error, extra);
    return error;
  }
  const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
  const finite = (v) => typeof v === 'number' && Number.isFinite(v);
  function num(value, [lo, hi], label, errors) {
    const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
    if (!finite(n) || n < lo || n > hi) { errors.push(label + ' must be a number in [' + lo + ', ' + hi + ']'); return null; }
    return n;
  }
  function label(value, max) {
    if (value == null) return null;
    const s = String(value).replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max || 120);
    return s || null;
  }

  // ── conditions: normalisation ───────────────────────────────────────────────
  function defaultConditions() {
    return { network: null, cpu: null, timezone: null, locale: null, media: null, animation: null, requests: [] };
  }

  function normaliseNetwork(input, errors) {
    if (input === null) return null;
    let spec = input;
    if (typeof spec === 'string') spec = { preset: spec };
    if (!isObj(spec)) { errors.push('network must be null, a preset name or an object'); return null; }
    let base = { offline: false, latencyMs: 0, downloadKbps: null, uploadKbps: null };
    if (spec.preset != null) {
      const preset = NETWORK_PRESETS[String(spec.preset)];
      if (!preset) { errors.push('network.preset must be one of ' + Object.keys(NETWORK_PRESETS).join(', ')); return null; }
      base = { ...preset };
    }
    const out = { ...base, preset: spec.preset != null ? String(spec.preset) : null, urlPattern: null };
    if (spec.offline != null) {
      if (typeof spec.offline !== 'boolean') errors.push('network.offline must be boolean');
      else out.offline = spec.offline;
    }
    if (spec.latencyMs != null) out.latencyMs = num(spec.latencyMs, LIMITS.latencyMs, 'network.latencyMs', errors);
    for (const key of ['downloadKbps', 'uploadKbps']) if (spec[key] != null) out[key] = num(spec[key], LIMITS.kbps, 'network.' + key, errors);
    // CDP matches these with the URLPattern syntax, absolute (e.g. http://127.0.0.1:*/api/*), not the
    // Fetch glob of request rules. Chrome applies only latency and throughput per pattern: a URL that
    // must fail offline is a request rule {action:"fail", errorReason:"InternetDisconnected"}.
    if (spec.urlPattern != null) {
      const pattern = String(spec.urlPattern);
      if (!pattern || pattern.length > LIMITS.patternChars || !/^[^\s]*:\/\/\S+$/.test(pattern)) errors.push('network.urlPattern must be an absolute URLPattern such as http://127.0.0.1:*/api/* (1..' + LIMITS.patternChars + ' characters)');
      else out.urlPattern = pattern;
      if (out.offline) errors.push('network.offline applies to the whole tab; to fail one URL pattern use a request rule {action:"fail", errorReason:"InternetDisconnected"}');
    }
    if (!out.offline && !(out.latencyMs > 0) && out.downloadKbps == null && out.uploadKbps == null) errors.push('network sets nothing: give offline, latencyMs, downloadKbps or uploadKbps (or a preset)');
    return out;
  }

  function normaliseMedia(input, errors) {
    if (input === null) return null;
    if (!isObj(input)) { errors.push('media must be null or an object'); return null; }
    const out = { type: null };
    for (const key of Object.keys(MEDIA_FEATURES)) out[key] = null;
    if (input.type != null) {
      if (!MEDIA_TYPES.includes(input.type)) errors.push('media.type must be print or screen');
      else out.type = input.type;
    }
    for (const [key, def] of Object.entries(MEDIA_FEATURES)) {
      if (input[key] == null) continue;
      if (!def.values.includes(input[key])) errors.push('media.' + key + ' must be one of ' + def.values.join(', '));
      else out[key] = input[key];
    }
    for (const key of Object.keys(input)) if (key !== 'type' && !MEDIA_FEATURES[key]) errors.push('media.' + key + ' is not a known media feature');
    if (out.type == null && Object.keys(MEDIA_FEATURES).every((key) => out[key] == null)) errors.push('media sets nothing');
    return out;
  }

  function normaliseRules(input, errors) {
    if (input === null) return [];
    if (!Array.isArray(input)) { errors.push('requests must be null or an array of rules'); return []; }
    if (input.length > LIMITS.rules) errors.push('requests takes at most ' + LIMITS.rules + ' rules');
    const ids = new Set();
    return input.slice(0, LIMITS.rules).map((rule, index) => {
      const where = 'requests[' + index + ']';
      if (!isObj(rule)) { errors.push(where + ' must be an object'); return null; }
      const urlPattern = rule.urlPattern == null ? '' : String(rule.urlPattern);
      if (!urlPattern || urlPattern.length > LIMITS.patternChars) errors.push(where + '.urlPattern must be 1..' + LIMITS.patternChars + ' characters (glob: * and ?)');
      const action = String(rule.action || '');
      if (!RULE_ACTIONS.includes(action)) errors.push(where + '.action must be one of ' + RULE_ACTIONS.join(', '));
      let id = label(rule.id, 40) || ('r' + (index + 1));
      if (!/^[A-Za-z0-9_.:-]+$/.test(id)) { errors.push(where + '.id may use letters, digits and _ . : -'); id = 'r' + (index + 1); }
      if (ids.has(id)) errors.push(where + '.id ' + id + ' is used twice');
      ids.add(id);
      const out = { id, urlPattern, action, method: null, resourceType: null, status: null, body: null, contentType: null, errorReason: null, delayMs: null, holdMs: null, times: null };
      if (rule.method != null) {
        const method = String(rule.method).toUpperCase();
        if (!HTTP_METHODS.includes(method)) errors.push(where + '.method must be one of ' + HTTP_METHODS.join(', '));
        else out.method = method;
      }
      if (rule.resourceType != null) {
        if (!RESOURCE_TYPES.includes(rule.resourceType)) errors.push(where + '.resourceType must be a CDP resource type (' + RESOURCE_TYPES.join(', ') + ')');
        else out.resourceType = rule.resourceType;
      }
      if (rule.times != null) out.times = num(rule.times, LIMITS.times, where + '.times', errors);
      if (action === 'hold') out.holdMs = rule.holdMs == null ? LIMITS.defaultHoldMs : num(rule.holdMs, LIMITS.holdMs, where + '.holdMs', errors);
      if (action === 'delay') out.delayMs = num(rule.delayMs, LIMITS.delayMs, where + '.delayMs', errors);
      if (action === 'fail') {
        out.errorReason = rule.errorReason == null ? 'Failed' : String(rule.errorReason);
        if (!ERROR_REASONS.includes(out.errorReason)) errors.push(where + '.errorReason must be one of ' + ERROR_REASONS.join(', '));
      }
      if (action === 'respond') {
        out.status = rule.status == null ? 500 : num(rule.status, [100, 599], where + '.status', errors);
        const body = rule.body == null ? '' : (typeof rule.body === 'string' ? rule.body : JSON.stringify(rule.body));
        if (utf8Length(body) > LIMITS.bodyBytes) errors.push(where + '.body is larger than ' + LIMITS.bodyBytes + ' bytes');
        out.body = body;
        out.contentType = rule.contentType != null ? label(rule.contentType, 100) : (looksJson(body) ? 'application/json' : 'text/plain; charset=utf-8');
      }
      return out;
    }).filter(Boolean);
  }
  function looksJson(text) { if (!text) return false; try { JSON.parse(text); return /^[[{]/.test(text.trim()); } catch (_) { return false; } }
  function utf8Length(text) { let n = 0; for (const ch of String(text)) { const c = ch.codePointAt(0); n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4; } return n; }

  const TZ_RE = /^[A-Za-z][A-Za-z0-9_+\-]*(\/[A-Za-z0-9_+\-]+){0,2}$/;
  const LOCALE_RE = /^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,4}$/;

  // Merges `input` (an env.set request) into `current`. A key left out keeps its value; null
  // restores that dimension to the default. Returns { conditions, role, caseId, ttlMs, changed, errors }.
  function normaliseConditions(input, current) {
    input = isObj(input) ? input : {};
    const errors = [];
    const next = current ? cloneConditions(current) : defaultConditions();
    const changed = [];
    const has = (key) => Object.prototype.hasOwnProperty.call(input, key) && input[key] !== undefined;
    if (has('network')) { next.network = normaliseNetwork(input.network, errors); changed.push('network'); }
    if (has('cpu')) {
      if (input.cpu === null) next.cpu = null;
      else {
        const rate = num(isObj(input.cpu) ? input.cpu.rate : input.cpu, LIMITS.cpuRate, 'cpu.rate', errors);
        next.cpu = rate == null || rate === 1 ? null : { rate };
      }
      changed.push('cpu');
    }
    if (has('timezone')) {
      if (input.timezone === null) next.timezone = null;
      else if (typeof input.timezone !== 'string' || !TZ_RE.test(input.timezone) || input.timezone.length > 64) errors.push('timezone must be an IANA time zone id such as Asia/Ho_Chi_Minh');
      else next.timezone = input.timezone;
      changed.push('timezone');
    }
    if (has('locale')) {
      if (input.locale === null) next.locale = null;
      else if (typeof input.locale !== 'string' || !LOCALE_RE.test(input.locale)) errors.push('locale must be a BCP 47 tag such as vi-VN');
      else next.locale = input.locale;
      changed.push('locale');
    }
    if (has('media')) { next.media = normaliseMedia(input.media, errors); changed.push('media'); }
    if (has('animation')) {
      if (input.animation === null) next.animation = null;
      else {
        const rate = num(isObj(input.animation) ? input.animation.playbackRate : input.animation, LIMITS.playbackRate, 'animation.playbackRate', errors);
        next.animation = rate == null || rate === 1 ? null : { playbackRate: rate };
      }
      changed.push('animation');
    }
    if (has('requests')) { next.requests = normaliseRules(input.requests, errors); changed.push('requests'); }
    let role = null;
    if (has('role')) {
      if (!ROLES.includes(input.role)) errors.push('role must be test or evidence');
      else role = input.role;
    }
    let ttlMs = null;
    if (has('ttlMs')) ttlMs = num(input.ttlMs, LIMITS.ttlMs, 'ttlMs', errors);
    const caseId = label(input.caseId != null ? input.caseId : input.taskId, 120);
    for (const key of Object.keys(input)) {
      if (!['network', 'cpu', 'timezone', 'locale', 'media', 'animation', 'requests', 'role', 'ttlMs', 'caseId'].includes(key) &&
          !PASSTHROUGH_KEYS.includes(key)) errors.push('unknown condition: ' + key);
    }
    return { conditions: next, role, caseId, ttlMs, changed, errors };
  }
  // Envelope fields every Dragon RPC may carry; never conditions.
  const PASSTHROUGH_KEYS = ['tabId', 'sessionId', 'nonce', 'browserInstanceId', 'session', 'taskId', 'coverageDimension', 'variant', 'correlationId', 'revision', 'correlation', 'lane', 'silent', 'timeout'];

  function cloneConditions(c) {
    return {
      network: c.network ? { ...c.network } : null,
      cpu: c.cpu ? { ...c.cpu } : null,
      timezone: c.timezone || null,
      locale: c.locale || null,
      media: c.media ? { ...c.media } : null,
      animation: c.animation ? { ...c.animation } : null,
      requests: Array.isArray(c.requests) ? c.requests.map((r) => ({ ...r })) : [],
    };
  }
  function isDefault(c) {
    return !c || (!c.network && !c.cpu && !c.timezone && !c.locale && !c.media && !c.animation && !(c.requests && c.requests.length));
  }
  function dimensionEqual(a, b, dim) {
    return JSON.stringify(a ? a[dim] : null) === JSON.stringify(b ? b[dim] : null);
  }

  // ── the receipt record ──────────────────────────────────────────────────────
  // The compact, closed shape receipt.env.conditions carries (receipt.cjs validates it with
  // validateConditionsRecord). Request bodies and counters of unrelated traffic never enter it.
  function conditionsRecord(state) {
    state = state || {};
    const c = state.conditions || defaultConditions();
    return {
      v: VERSION,
      caseId: state.caseId || null,
      role: state.role === 'evidence' ? 'evidence' : 'test',
      network: c.network ? { offline: !!c.network.offline, latencyMs: c.network.latencyMs || 0, downloadKbps: c.network.downloadKbps == null ? null : c.network.downloadKbps,
        uploadKbps: c.network.uploadKbps == null ? null : c.network.uploadKbps, urlPattern: c.network.urlPattern ? String(c.network.urlPattern).slice(0, 200) : null } : null,
      cpu: c.cpu ? { rate: c.cpu.rate } : null,
      timezone: c.timezone || null,
      locale: c.locale || null,
      media: c.media ? { type: c.media.type || null, colorScheme: c.media.colorScheme || null, reducedMotion: c.media.reducedMotion || null,
        forcedColors: c.media.forcedColors || null, contrast: c.media.contrast || null, reducedTransparency: c.media.reducedTransparency || null } : null,
      animation: c.animation ? { playbackRate: c.animation.playbackRate } : null,
      requests: (c.requests || []).map((r) => ({ id: r.id, urlPattern: String(r.urlPattern).slice(0, 200), action: r.action,
        status: r.status == null ? null : r.status, errorReason: r.errorReason || null, matched: (state.ruleStats && state.ruleStats[r.id] && state.ruleStats[r.id].matched) || 0 })),
      probes: { sensors: !!state.sensorsOn, frames: !!state.framesOn },
      verified: state.verified === true ? true : state.verified === false ? false : null,
      setAt: finite(state.setAt) ? state.setAt : null,
      expiresAt: finite(state.expiresAt) ? state.expiresAt : null,
    };
  }
  const RECORD_KEYS = ['v', 'caseId', 'role', 'network', 'cpu', 'timezone', 'locale', 'media', 'animation', 'requests', 'probes', 'verified', 'setAt', 'expiresAt'];
  function validateConditionsRecord(r, errors) {
    const err = (m) => errors.push('env.conditions.' + m);
    if (!isObj(r)) { errors.push('env.conditions must be an object'); return; }
    for (const key of RECORD_KEYS) if (!Object.prototype.hasOwnProperty.call(r, key)) err('missing ' + key);
    for (const key of Object.keys(r)) if (!RECORD_KEYS.includes(key)) err('unknown key ' + key);
    if (r.v !== VERSION) err('v must equal ' + VERSION);
    if (!(r.caseId === null || (typeof r.caseId === 'string' && r.caseId.length <= 120))) err('caseId must be a short string or null');
    if (!ROLES.includes(r.role)) err('role must be test or evidence');
    const nullOr = (key, check) => { if (r[key] !== null && !check(r[key])) err(key + ' has an unexpected shape'); };
    nullOr('network', (n) => isObj(n) && typeof n.offline === 'boolean' && finite(n.latencyMs) && (n.downloadKbps === null || finite(n.downloadKbps)) &&
      (n.uploadKbps === null || finite(n.uploadKbps)) && (n.urlPattern === null || typeof n.urlPattern === 'string') && Object.keys(n).length === 5);
    nullOr('cpu', (n) => isObj(n) && finite(n.rate) && Object.keys(n).length === 1);
    nullOr('timezone', (n) => typeof n === 'string' && n.length <= 64);
    nullOr('locale', (n) => typeof n === 'string' && n.length <= 40);
    nullOr('media', (n) => isObj(n) && Object.keys(n).length === 6 && Object.values(n).every((v) => v === null || typeof v === 'string'));
    nullOr('animation', (n) => isObj(n) && finite(n.playbackRate) && Object.keys(n).length === 1);
    if (!Array.isArray(r.requests) || r.requests.length > LIMITS.rules || !r.requests.every((q) => isObj(q) && typeof q.id === 'string' && typeof q.urlPattern === 'string' &&
      RULE_ACTIONS.includes(q.action) && (q.status === null || finite(q.status)) && (q.errorReason === null || typeof q.errorReason === 'string') && Number.isInteger(q.matched) && Object.keys(q).length === 6)) err('requests has an unexpected shape');
    if (!isObj(r.probes) || typeof r.probes.sensors !== 'boolean' || typeof r.probes.frames !== 'boolean' || Object.keys(r.probes).length !== 2) err('probes has an unexpected shape');
    if (!(r.verified === null || typeof r.verified === 'boolean')) err('verified must be boolean or null');
    for (const key of ['setAt', 'expiresAt']) if (!(r[key] === null || finite(r[key]))) err(key + ' must be a number or null');
  }

  // ── CDP command plans ───────────────────────────────────────────────────────
  const kbpsToBytes = (kbps) => (kbps == null ? -1 : Math.round(kbps * 1000 / 8));
  // byRule: whether Network.emulateNetworkConditionsByRule exists (Chrome 13x+); without it the
  // deprecated Network.emulateNetworkConditions both throttles and sets the navigator state.
  function networkCommands(network, byRule) {
    if (!network) {
      return byRule
        ? [['Network.emulateNetworkConditionsByRule', { offline: false, matchedNetworkConditions: [] }],
          ['Network.overrideNetworkState', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }]]
        : [['Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }]];
    }
    const conditions = { latency: network.latencyMs || 0, downloadThroughput: kbpsToBytes(network.downloadKbps), uploadThroughput: kbpsToBytes(network.uploadKbps) };
    if (!byRule) {
      if (network.urlPattern) throw typed('ENV_UNSUPPORTED', 'network.urlPattern needs Network.emulateNetworkConditionsByRule, which this browser does not have');
      return [['Network.emulateNetworkConditions', { offline: !!network.offline, ...conditions }]];
    }
    const rule = { urlPattern: network.urlPattern || '', ...conditions };
    const out = [['Network.emulateNetworkConditionsByRule', { offline: !!network.offline, matchedNetworkConditions: [rule] }]];
    // A page-wide condition also sets what the page reads (navigator.onLine, navigator.connection);
    // a condition on one URL pattern leaves the page's network state alone.
    out.push(['Network.overrideNetworkState', network.urlPattern
      ? { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }
      : { offline: !!network.offline, ...conditions }]);
    return out;
  }
  function mediaCommand(media) {
    if (!media) return ['Emulation.setEmulatedMedia', { media: '', features: [] }];
    const features = [];
    for (const [key, def] of Object.entries(MEDIA_FEATURES)) if (media[key]) features.push({ name: def.name, value: media[key] });
    return ['Emulation.setEmulatedMedia', { media: media.type || '', features }];
  }
  function fetchPatterns(rules) {
    const seen = new Map();
    for (const rule of rules || []) {
      const key = rule.urlPattern;
      if (!seen.has(key)) seen.set(key, new Set());
      seen.get(key).add(rule.resourceType || '*');
    }
    return [...seen.entries()].map(([urlPattern, types]) => {
      const single = types.size === 1 ? [...types][0] : '*';
      return { urlPattern, requestStage: 'Request', ...(single !== '*' ? { resourceType: single } : {}) };
    });
  }
  // Commands that put one dimension into `value` (null = its default).
  function dimensionCommands(dim, value, opts) {
    opts = opts || {};
    switch (dim) {
      case 'cpu': return [['Emulation.setCPUThrottlingRate', { rate: value ? value.rate : 1 }]];
      case 'timezone': return [['Emulation.setTimezoneOverride', { timezoneId: value || '' }]];
      case 'locale': return [['Emulation.setLocaleOverride', value ? { locale: value } : {}]];
      case 'media': return [mediaCommand(value)];
      case 'network': return networkCommands(value, opts.byRule !== false);
      case 'animation': return value
        ? [['Animation.enable', {}], ['Animation.setPlaybackRate', { playbackRate: value.playbackRate }]]
        : [['Animation.setPlaybackRate', { playbackRate: 1 }]];
      case 'requests': return value && value.length
        ? [['Fetch.enable', { patterns: fetchPatterns(value), handleAuthRequests: false }]]
        : [['Fetch.disable', {}]];
      default: throw typed('ENV_INVALID', 'unknown dimension ' + dim);
    }
  }

  // Glob as CDP's Fetch patterns read it: * any run, ? one character, \ escapes.
  function globToRegExp(pattern) {
    let re = '';
    const s = String(pattern);
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === '\\' && i + 1 < s.length) { re += s[++i].replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'); continue; }
      if (ch === '*') re += '[\\s\\S]*';
      else if (ch === '?') re += '[\\s\\S]';
      else re += ch.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    }
    return new RegExp('^' + re + '$');
  }
  function globMatch(pattern, url) { return globToRegExp(pattern).test(String(url || '')); }
  // The first rule that applies to a paused request (rules are tried in order; a rule whose
  // `times` is spent no longer applies). stats: { [ruleId]: { matched } }.
  function matchRule(rules, request, resourceType, stats) {
    const url = request && request.url;
    const method = String((request && request.method) || 'GET').toUpperCase();
    for (const rule of rules || []) {
      if (rule.method && rule.method !== method) continue;
      if (rule.resourceType && rule.resourceType !== resourceType) continue;
      const used = stats && stats[rule.id] ? stats[rule.id].matched : 0;
      if (rule.times != null && used >= rule.times) continue;
      if (globMatch(rule.urlPattern, url)) return rule;
    }
    return null;
  }

  // ── readback ────────────────────────────────────────────────────────────────
  // What the page reads, evaluated in an isolated world (a page script cannot redefine these
  // there). The time zone the page should show is canonicalised by the same ICU.
  function readbackExpression(conditions) {
    const tz = conditions && conditions.timezone ? JSON.stringify(conditions.timezone) : 'null';
    const loc = conditions && conditions.locale ? JSON.stringify(conditions.locale) : 'null';
    return '(() => { const mm = (q) => { try { return matchMedia(q).matches; } catch (e) { return null; } };' +
      ' const c = navigator.connection || null; const ro = Intl.DateTimeFormat().resolvedOptions();' +
      ' const canon = (tz) => { if (!tz) return null; try { return new Intl.DateTimeFormat("en-US", { timeZone: tz }).resolvedOptions().timeZone; } catch (e) { return "invalid"; } };' +
      ' const canonLocale = (l) => { if (!l) return null; try { return Intl.getCanonicalLocales(l)[0]; } catch (e) { return "invalid"; } };' +
      ' return { onLine: navigator.onLine, rtt: c ? c.rtt : null, downlink: c ? c.downlink : null, effectiveType: c ? c.effectiveType : null,' +
      ' timeZone: ro.timeZone, tzOffset: new Date().getTimezoneOffset(), wantTimeZone: canon(' + tz + '),' +
      ' locale: ro.locale, numberLocale: new Intl.NumberFormat().resolvedOptions().locale, wantLocale: canonLocale(' + loc + '), language: navigator.language,' +
      ' mediaType: mm("print") ? "print" : "screen",' +
      ' colorScheme: mm("(prefers-color-scheme: dark)") ? "dark" : mm("(prefers-color-scheme: light)") ? "light" : null,' +
      ' reducedMotion: mm("(prefers-reduced-motion: reduce)") ? "reduce" : "no-preference",' +
      ' forcedColors: mm("(forced-colors: active)") ? "active" : "none",' +
      ' contrast: mm("(prefers-contrast: more)") ? "more" : mm("(prefers-contrast: less)") ? "less" : mm("(prefers-contrast: custom)") ? "custom" : "no-preference",' +
      ' reducedTransparency: mm("(prefers-reduced-transparency: reduce)") ? "reduce" : "no-preference" }; })()';
  }
  // The CPU has no CDP getter: the readback times a fixed arithmetic loop (warmed, median of five)
  // in the isolated world and compares it with the same loop timed before the case.
  function cpuProbeExpression(iterations) {
    const n = Math.max(1e5, Math.min(5e7, Math.round(Number(iterations) || 2e6)));
    return '(() => { const run = (n) => { let x = 0; for (let i = 0; i < n; i++) x += Math.sqrt(i) * 1.0000001; return x; };' +
      ' for (let k = 0; k < 3; k++) run(2e5); const out = [];' +
      ' for (let k = 0; k < 5; k++) { const t0 = performance.now(); run(' + n + '); out.push(performance.now() - t0); }' +
      ' out.sort((a, b) => a - b); return out[2]; })()';
  }

  // Compares a readback with the conditions it should show. `baseline` is the readback taken
  // before the case changed anything: a dimension at its default must read as it did then.
  function verifyReadback(conditions, readback, baseline, extra) {
    const c = conditions || defaultConditions();
    const r = readback || {};
    const b = baseline || {};
    extra = extra || {};
    const mismatches = [];
    const miss = (dim, field, expected, actual) => mismatches.push({ dim, field, expected, actual });
    const net = c.network;
    if (net && !net.urlPattern) {
      if (r.onLine !== !net.offline) miss('network', 'onLine', !net.offline, r.onLine);
      if (!net.offline && net.latencyMs > 0 && !(r.rtt > 0)) miss('network', 'rtt', '>0', r.rtt);
    } else if (!net && b.onLine !== undefined) {
      if (r.onLine !== b.onLine) miss('network', 'onLine', b.onLine, r.onLine);
      if (r.rtt !== b.rtt) miss('network', 'rtt', b.rtt, r.rtt);
      if (r.downlink !== b.downlink) miss('network', 'downlink', b.downlink, r.downlink);
    }
    if (c.timezone) { if (r.timeZone !== r.wantTimeZone || r.wantTimeZone === 'invalid') miss('timezone', 'timeZone', r.wantTimeZone, r.timeZone); }
    else if (b.timeZone !== undefined && r.timeZone !== b.timeZone) miss('timezone', 'timeZone', b.timeZone, r.timeZone);
    if (c.locale) {
      const want = String(r.wantLocale || '').toLowerCase(), got = String(r.locale || '').toLowerCase();
      if (!(want && want !== 'invalid' && (got === want || got.split('-')[0] === want.split('-')[0]))) miss('locale', 'locale', r.wantLocale, r.locale);
    } else if (b.locale !== undefined && r.locale !== b.locale) miss('locale', 'locale', b.locale, r.locale);
    const media = c.media;
    for (const key of ['colorScheme', 'reducedMotion', 'forcedColors', 'contrast', 'reducedTransparency']) {
      const want = media && media[key] ? media[key] : (b[key] !== undefined ? b[key] : undefined);
      if (want !== undefined && r[key] !== want) miss('media', key, want, r[key]);
    }
    { const want = media && media.type ? media.type : (b.mediaType !== undefined ? b.mediaType : undefined); if (want !== undefined && r.mediaType !== want) miss('media', 'type', want, r.mediaType); }
    if (extra.playbackRate !== undefined) {
      const want = c.animation ? c.animation.playbackRate : 1;
      if (!(finite(extra.playbackRate) && Math.abs(extra.playbackRate - want) < 1e-6)) miss('animation', 'playbackRate', want, extra.playbackRate);
    }
    if (extra.cpuSlowdown !== undefined) {
      const rate = c.cpu ? c.cpu.rate : 1;
      if (rate > 1) { if (!(extra.cpuSlowdown >= Math.max(1.5, rate * 0.5))) miss('cpu', 'slowdown', '>=' + Math.max(1.5, rate * 0.5), extra.cpuSlowdown); }
      else if (!(extra.cpuSlowdown < 1.8)) miss('cpu', 'slowdown', '<1.8', extra.cpuSlowdown);
    }
    if (extra.fetch !== undefined) {
      const want = (c.requests || []).length > 0;
      if (extra.fetch.enabled !== want) miss('requests', 'fetch', want ? 'enabled' : 'disabled', extra.fetch.enabled ? 'enabled' : 'disabled');
      if (!want && extra.fetch.held > 0) miss('requests', 'held', 0, extra.fetch.held);
    }
    return { verified: mismatches.length === 0, mismatches };
  }

  // ── isolated-world sensors ──────────────────────────────────────────────────
  // The function below is serialised into the isolated world (sensorSource). It must stay
  // self-contained: no closure over this module.
  function sensorMain(cfg) {
    'use strict';
    const G = globalThis;
    if (G.__dragonSensors) return;
    const send = G[cfg.binding];
    if (typeof send !== 'function') return;
    const t0 = performance.timeOrigin;
    const now = () => t0 + performance.now();
    const at = (ts) => (typeof ts === 'number' && ts > 0 ? t0 + ts : now());
    const kinds = new Set(cfg.kinds);
    const own = (el) => {
      for (let n = el; n && n.nodeType === 1; n = n.parentElement || (n.parentNode && n.parentNode.host) || null) {
        const id = n.id || '';
        for (const prefix of cfg.ownPrefixes) if (id.indexOf(prefix) === 0) return true;
      }
      return false;
    };
    const part = (el) => {
      let s = String(el.localName || el.nodeName || '?').toLowerCase();
      if (el.id) s += '#' + String(el.id).slice(0, 40);
      const cls = typeof el.className === 'string' ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 2) : [];
      for (const c of cls) s += '.' + c.slice(0, 30);
      const role = el.getAttribute && el.getAttribute('role');
      if (role) s += '[role=' + role.slice(0, 20) + ']';
      const testid = el.getAttribute && (el.getAttribute('data-testid') || el.getAttribute('data-test'));
      if (testid) s += '[data-testid=' + testid.slice(0, 30) + ']';
      return s;
    };
    const sel = (el) => {
      if (!el) return null;
      if (el === document) return 'document';
      if (el.nodeType !== 1) el = el.parentElement;
      if (!el) return null;
      const parts = [];
      for (let n = el, i = 0; n && n.nodeType === 1 && i < 4; n = n.parentElement, i++) {
        parts.unshift(part(n));
        if (n.id) break;
      }
      return parts.join('>').slice(0, 160);
    };
    const doc = Math.random().toString(36).slice(2, 10);
    let batch = [], queued = false, dropped = 0, stopped = false;
    const flush = () => {
      queued = false;
      if (stopped || (!batch.length && !dropped)) return;
      const events = batch; batch = [];
      const lost = dropped; dropped = 0;
      try { send(JSON.stringify({ v: 1, doc, events, dropped: lost })); } catch (_) {}
    };
    const emit = (ev) => {
      if (stopped) return;
      if (batch.length >= cfg.maxBatch) dropped++;
      else batch.push(ev);
      if (!queued) { queued = true; queueMicrotask(flush); }
    };
    const cleanups = [];
    const listen = (target, type, fn) => {
      const opts = { capture: true, passive: true };
      target.addEventListener(type, fn, opts);
      cleanups.push(() => target.removeEventListener(type, fn, opts));
    };
    // Targets for size and visibility: interactive controls and announcement surfaces.
    let ro = null, io = null;
    const watched = new WeakSet();
    let watchedCount = 0;
    const watch = (el) => {
      if (!el || el.nodeType !== 1 || watched.has(el) || watchedCount >= cfg.maxTargets || own(el)) return;
      watched.add(el); watchedCount++;
      if (ro) try { ro.observe(el); } catch (_) {}
      if (io) try { io.observe(el); } catch (_) {}
    };
    const scan = (rootNode) => {
      if (!rootNode || !rootNode.querySelectorAll) return;
      if (rootNode.matches && rootNode.matches(cfg.watch)) watch(rootNode);
      let list = [];
      try { list = rootNode.querySelectorAll(cfg.watch); } catch (_) { return; }
      for (let i = 0; i < list.length && watchedCount < cfg.maxTargets; i++) watch(list[i]);
    };
    let lastActive = null;
    const checkFocus = (reason) => {
      if (!kinds.has('focus')) return;
      const active = document.activeElement;
      if (lastActive && lastActive !== active && !lastActive.isConnected) {
        emit({ k: 'focus', t: now(), type: 'lost', reason, target: lastActive.__dragonSel || null, active: sel(active) });
      }
      lastActive = active;
      if (active && active.nodeType === 1) { try { active.__dragonSel = sel(active); } catch (_) {} }
    };
    // Shadow roots are observed when an open one is found; closed roots stay out of reach.
    const observedRoots = new WeakSet();
    let mo = null;
    const observeRoot = (rootNode) => {
      if (!mo || !rootNode || observedRoots.has(rootNode)) return;
      observedRoots.add(rootNode);
      try { mo.observe(rootNode, { subtree: true, childList: true, attributes: true, characterData: true }); } catch (_) {}
    };
    const findShadows = (node) => {
      if (!node || node.nodeType !== 1) return;
      if (node.shadowRoot) { observeRoot(node.shadowRoot); scan(node.shadowRoot); }
      const all = node.querySelectorAll ? node.querySelectorAll('*') : [];
      for (let i = 0; i < all.length && i < 2000; i++) if (all[i].shadowRoot) { observeRoot(all[i].shadowRoot); scan(all[i].shadowRoot); }
    };
    if (kinds.has('mutation') || kinds.has('resize') || kinds.has('visibility') || kinds.has('focus') || kinds.has('animation')) {
      mo = new MutationObserver((records) => {
        let added = 0, removed = 0, attrs = 0, text = 0;
        const names = new Set(), targets = new Set();
        for (const r of records) {
          if (own(r.target)) continue;
          if (r.type === 'childList') {
            for (const n of r.addedNodes) { if (n.nodeType === 1 && !own(n)) { added++; scan(n); findShadows(n); } else if (n.nodeType === 3) text++; }
            for (const n of r.removedNodes) { if (n.nodeType === 1 && !(n.id && cfg.ownPrefixes.some((p) => n.id.indexOf(p) === 0))) removed++; else if (n.nodeType === 3) text++; }
          } else if (r.type === 'attributes') { attrs++; if (names.size < 8) names.add(r.attributeName); }
          else if (r.type === 'characterData') text++;
          if (targets.size < 8) { const s = sel(r.target); if (s) targets.add(s); }
        }
        if (kinds.has('mutation') && (added || removed || attrs || text)) emit({ k: 'mutation', t: now(), added, removed, attrs, text, attrNames: [...names], targets: [...targets] });
        checkFocus('removed');
        scanAnimations();
      });
      observeRoot(document);
    }
    if (kinds.has('resize')) {
      ro = new ResizeObserver((entries) => {
        let n = 0;
        for (const e of entries) {
          if (n++ >= 50) break;
          const box = e.borderBoxSize && e.borderBoxSize[0];
          emit({ k: 'resize', t: now(), target: sel(e.target), w: box ? box.inlineSize : e.contentRect.width, h: box ? box.blockSize : e.contentRect.height });
        }
      });
    }
    if (kinds.has('visibility')) {
      let v2 = true;
      const make = (opts) => new IntersectionObserver((entries) => {
        let n = 0;
        for (const e of entries) {
          if (n++ >= 50) break;
          const r = e.boundingClientRect;
          emit({ k: 'visibility', t: at(e.time), target: sel(e.target), ratio: Math.round(e.intersectionRatio * 1000) / 1000, intersecting: e.isIntersecting,
            visible: v2 && typeof e.isVisible === 'boolean' ? e.isVisible : null, rect: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) } });
        }
      }, opts);
      try { io = make({ threshold: [0, 0.25, 0.5, 0.75, 1], trackVisibility: true, delay: 100 }); }
      catch (_) { v2 = false; io = make({ threshold: [0, 0.25, 0.5, 0.75, 1] }); }
    }
    const perf = (type, fn, extra) => {
      try {
        const po = new PerformanceObserver((list) => { for (const e of list.getEntries()) fn(e); });
        po.observe({ type, buffered: false, ...(extra || {}) });
        cleanups.push(() => po.disconnect());
        return true;
      } catch (_) { return false; }
    };
    const srcOf = (u) => { try { const x = new URL(String(u), location.href); return x.origin + x.pathname; } catch (_) { return null; } };
    const supported = {};
    if (kinds.has('loaf')) supported.loaf = perf('long-animation-frame', (e) => emit({ k: 'loaf', t: at(e.startTime), duration: e.duration, blockingDuration: e.blockingDuration || 0,
      renderStart: e.renderStart ? at(e.renderStart) : null, styleAndLayoutStart: e.styleAndLayoutStart ? at(e.styleAndLayoutStart) : null,
      scripts: (e.scripts || []).slice(0, 3).map((s) => ({ invoker: String(s.invoker || '').slice(0, 80), invokerType: s.invokerType || null, duration: s.duration, src: srcOf(s.sourceURL) })) }));
    if (kinds.has('event')) {
      const onEvent = (e) => emit({ k: 'event', t: at(e.startTime), name: e.name, duration: e.duration, processingStart: at(e.processingStart), processingEnd: at(e.processingEnd),
        interactionId: e.interactionId || 0, target: sel(e.target), first: e.entryType === 'first-input' });
      supported.event = perf('event', onEvent, { durationThreshold: 16 });
      perf('first-input', onEvent);
    }
    if (kinds.has('input')) {
      const onInput = (e) => {
        const ev = { k: 'input', t: at(e.timeStamp), type: e.type, trusted: e.isTrusted === true, target: sel(e.composedPath ? e.composedPath()[0] : e.target) };
        if (typeof e.clientX === 'number') { ev.x = Math.round(e.clientX); ev.y = Math.round(e.clientY); }
        if (typeof e.key === 'string') ev.key = e.key.length === 1 ? 'char' : e.key.slice(0, 20);
        emit(ev);
      };
      for (const type of ['pointerdown', 'pointerup', 'click', 'keydown', 'keyup']) listen(G, type, onInput);
    }
    if (kinds.has('focus')) {
      const onFocus = (type) => (e) => { emit({ k: 'focus', t: at(e.timeStamp), type, target: sel(e.target), active: sel(document.activeElement) }); checkFocus('event'); };
      listen(G, 'focusin', onFocus('in'));
      listen(G, 'focusout', onFocus('out'));
      const onWindow = (type) => (e) => { if (e.target === G) emit({ k: 'focus', t: at(e.timeStamp), type, target: 'window', active: sel(document.activeElement) }); };
      listen(G, 'blur', onWindow('window-blur'));
      listen(G, 'focus', onWindow('window-focus'));
    }
    if (kinds.has('scroll')) {
      // One event per scroller per task: a scroll gesture fires once per frame.
      const pending = new Map();
      let scheduled = false;
      const flushScroll = () => {
        scheduled = false;
        for (const [target, ev] of pending) emit(ev);
        pending.clear();
      };
      const onScroll = (type) => (e) => {
        const el = e.target;
        const isDoc = el === document || el === document.documentElement || el === document.scrollingElement;
        const key = isDoc ? 'document' : sel(el);
        const ev = { k: 'scroll', t: at(e.timeStamp), type, target: key, x: Math.round(isDoc ? G.scrollX : el.scrollLeft), y: Math.round(isDoc ? G.scrollY : el.scrollTop) };
        pending.set(key, ev);
        if (!scheduled) { scheduled = true; queueMicrotask(flushScroll); }
      };
      listen(G, 'scroll', onScroll('scroll'));
      listen(G, 'scrollend', onScroll('scrollend'));
    }
    // The out-of-page stream, from inside the isolated world, for CDP clients without the
    // PerformanceTimeline / Animation domains (chrome.debugger has neither): same event kinds, src "page".
    const rectOf = (r) => (r ? { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) } : null);
    if (kinds.has('layout-shift')) supported['layout-shift'] = perf('layout-shift', (e) => emit({ k: 'layout-shift', t: at(e.startTime), value: e.value, hadRecentInput: !!e.hadRecentInput,
      lastInputTime: e.lastInputTime ? at(e.lastInputTime) : null, sources: (e.sources || []).slice(0, 5).map((x) => ({ node: sel(x.node), backendNodeId: null, prev: rectOf(x.previousRect), cur: rectOf(x.currentRect) })) }));
    let scanAnimations = () => {};
    if (kinds.has('animation')) {
      const known = new WeakSet();
      const info = (a) => {
        const eff = a.effect;
        let timing = {};
        try { timing = eff && eff.getComputedTiming ? eff.getComputedTiming() : {}; } catch (_) {}
        const type = a.animationName != null ? 'CSSAnimation' : a.transitionProperty != null ? 'CSSTransition' : 'WebAnimation';
        return { type, name: String(a.animationName || a.transitionProperty || a.id || '').slice(0, 80), playState: a.playState || null, playbackRate: a.playbackRate,
          startTime: typeof a.startTime === 'number' ? a.startTime : null, tStart: typeof a.startTime === 'number' ? t0 + a.startTime : null,
          duration: typeof timing.duration === 'number' ? timing.duration : null, delay: typeof timing.delay === 'number' ? timing.delay : null,
          iterations: typeof timing.iterations === 'number' && isFinite(timing.iterations) ? timing.iterations : null, target: sel(eff && eff.target) };
      };
      scanAnimations = () => {
        let list = [];
        try { list = document.getAnimations(); } catch (_) { return; }
        for (const a of list) { if (known.has(a)) continue; known.add(a); emit({ k: 'animation', t: now(), phase: 'created', ...info(a) }); }
      };
      const phases = { animationstart: 'started', animationend: 'ended', animationcancel: 'canceled', animationiteration: 'iteration', transitionstart: 'started', transitionend: 'ended', transitioncancel: 'canceled' };
      for (const type of Object.keys(phases)) {
        listen(G, type, (e) => {
          scanAnimations();
          emit({ k: 'animation', t: at(e.timeStamp), phase: phases[type], type: type.indexOf('animation') === 0 ? 'CSSAnimation' : 'CSSTransition',
            name: String(e.animationName || e.propertyName || '').slice(0, 80), elapsed: Math.round((e.elapsedTime || 0) * 1000), target: sel(e.target) });
        });
      }
      listen(G, 'transitionrun', () => scanAnimations());
      supported.animation = true;
    }
    const start = () => {
      scan(document.documentElement || document);
      if (ro && document.documentElement) { try { ro.observe(document.documentElement); } catch (_) {} }
      if (ro && document.body) { try { ro.observe(document.body); } catch (_) {} }
      findShadows(document.documentElement);
      checkFocus('start');
    };
    const late = document.readyState !== 'loading';
    if (late) start();
    else listen(document, 'DOMContentLoaded', start);
    G.__dragonSensors = {
      doc,
      stop() {
        stopped = true;
        try { if (mo) mo.disconnect(); } catch (_) {}
        try { if (ro) ro.disconnect(); } catch (_) {}
        try { if (io) io.disconnect(); } catch (_) {}
        for (const fn of cleanups.splice(0)) { try { fn(); } catch (_) {} }
        return true;
      },
    };
    emit({ k: 'hello', t: now(), timeOrigin: t0, installed: late ? 'late' : 'document-start', url: srcOf(location.href), vw: G.innerWidth, vh: G.innerHeight,
      dpr: G.devicePixelRatio, kinds: [...kinds], supported, v2: !!io && (function () { try { return 'isVisible' in IntersectionObserverEntry.prototype; } catch (_) { return false; } })() });
  }

  function sensorConfig(opts) {
    opts = isObj(opts) ? opts : {};
    const errors = [];
    let kinds = opts.kinds == null ? ALL_SENSOR_KINDS.slice() : opts.kinds;
    if (!Array.isArray(kinds) || !kinds.length || kinds.some((k) => !ALL_SENSOR_KINDS.includes(k))) {
      errors.push('kinds must be a non-empty list of ' + ALL_SENSOR_KINDS.join(', '));
      kinds = ALL_SENSOR_KINDS.slice();
    }
    let watch = DEFAULT_WATCH;
    if (opts.watch != null) {
      if (typeof opts.watch !== 'string' || !opts.watch.trim() || opts.watch.length > 1000) errors.push('watch must be a CSS selector of at most 1000 characters');
      else watch = opts.watch;
    }
    const maxTargets = opts.maxTargets == null ? LIMITS.sensorDefaultTargets : num(opts.maxTargets, LIMITS.sensorMaxTargets, 'maxTargets', errors);
    // stream: "auto" takes layout-shift and animation from CDP (PerformanceTimeline, Animation) when the
    // client has those domains and from the isolated world otherwise; "page" always from the world.
    const stream = opts.stream == null ? 'auto' : opts.stream;
    if (stream !== 'auto' && stream !== 'page') errors.push('stream must be auto or page');
    const tag = opts.tag || Math.random().toString(36).slice(2, 10);
    return {
      errors,
      kinds: [...new Set(kinds)],
      pageKinds: kinds.filter((k) => SENSOR_KINDS.includes(k) || (stream === 'page' && STREAM_KINDS.includes(k))),
      streamKinds: stream === 'page' ? [] : kinds.filter((k) => STREAM_KINDS.includes(k)),
      stream,
      worldName: '__dragon_sensors_' + tag,
      binding: '__dragonSensor_' + tag,
      watch,
      maxTargets: maxTargets || LIMITS.sensorDefaultTargets,
    };
  }
  function sensorSource(cfg) {
    const pageCfg = { binding: cfg.binding, kinds: cfg.pageKinds, watch: cfg.watch, maxTargets: cfg.maxTargets, maxBatch: LIMITS.sensorMaxBatch, ownPrefixes: OWN_ID_PREFIXES.slice() };
    return '(' + sensorMain.toString() + ')(' + JSON.stringify(pageCfg) + ');';
  }
  // A batch from the isolated world. The world is Dragon's, but the payload still crosses a
  // boundary: keep only known kinds and bounded strings and numbers.
  function parseSensorBatch(payload) {
    let data;
    try { data = JSON.parse(String(payload)); } catch (_) { return { events: [], dropped: 0, doc: null, invalid: true }; }
    if (!isObj(data) || !Array.isArray(data.events)) return { events: [], dropped: 0, doc: null, invalid: true };
    const events = [];
    for (const raw of data.events.slice(0, LIMITS.sensorMaxBatch)) {
      if (!isObj(raw) || (raw.k !== 'hello' && !ALL_SENSOR_KINDS.includes(raw.k)) || !finite(raw.t)) continue;
      events.push(boundedEvent(raw));
    }
    return { events, dropped: Number.isInteger(data.dropped) && data.dropped > 0 ? data.dropped : 0, doc: typeof data.doc === 'string' ? data.doc.slice(0, 16) : null };
  }
  function boundedEvent(value, depth) {
    depth = depth || 0;
    if (value == null || typeof value === 'boolean') return value;
    if (typeof value === 'number') return Number.isFinite(value) ? value : null;
    if (typeof value === 'string') return value.slice(0, 200);
    if (depth > 3) return null;
    if (Array.isArray(value)) return value.slice(0, 16).map((v) => boundedEvent(v, depth + 1));
    if (typeof value === 'object') { const out = {}; for (const key of Object.keys(value).slice(0, 24)) out[key.slice(0, 40)] = boundedEvent(value[key], depth + 1); return out; }
    return null;
  }
  // PerformanceTimeline.timelineEventAdded → a layout-shift sensor event (CDP time is in seconds).
  function layoutShiftEvent(params) {
    const e = params && params.event;
    if (!e || e.type !== 'layout-shift' || !e.layoutShiftDetails) return null;
    const d = e.layoutShiftDetails;
    const rect = (r) => (r ? { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) } : null);
    return { k: 'layout-shift', src: 'cdp', t: finite(e.time) ? e.time * 1000 : null, value: d.value, hadRecentInput: !!d.hadRecentInput,
      lastInputTime: finite(d.lastInputTime) && d.lastInputTime > 0 ? d.lastInputTime * 1000 : null, frameId: e.frameId || null,
      sources: (d.sources || []).slice(0, 5).map((s) => ({ backendNodeId: s.nodeId || null, prev: rect(s.previousRect), cur: rect(s.currentRect) })) };
  }
  // Animation.* → an animation sensor event. CDP gives no event time: `t` is when Dragon saw it,
  // `startTime` the animation's own start on the document timeline (ms since the time origin).
  function animationEvent(method, params, nowMs, timeOrigin) {
    const phase = { 'Animation.animationCreated': 'created', 'Animation.animationStarted': 'started', 'Animation.animationUpdated': 'updated', 'Animation.animationCanceled': 'canceled' }[method];
    if (!phase) return null;
    const a = params && params.animation;
    const id = a ? a.id : params && params.id;
    const ev = { k: 'animation', src: 'cdp', t: nowMs, phase, id: id == null ? null : String(id).slice(0, 40) };
    if (a) {
      const s = a.source || {};
      Object.assign(ev, { name: String(a.name || '').slice(0, 80), type: a.type || null, playState: a.playState || null, playbackRate: finite(a.playbackRate) ? a.playbackRate : null,
        startTime: finite(a.startTime) ? a.startTime : null, tStart: finite(a.startTime) && finite(timeOrigin) ? timeOrigin + a.startTime : null,
        duration: finite(s.duration) ? s.duration : null, delay: finite(s.delay) ? s.delay : null, iterations: finite(s.iterations) ? s.iterations : null,
        easing: s.easing ? String(s.easing).slice(0, 60) : null, backendNodeId: s.backendNodeId || null, cssId: a.cssId ? String(a.cssId).slice(0, 60) : null });
    }
    return ev;
  }

  // ── paint-ordered snapshot ──────────────────────────────────────────────────
  const PAINT_STYLES = ['display', 'visibility', 'opacity', 'background-color', 'background-image', 'overflow-x', 'overflow-y', 'pointer-events', 'content-visibility'];
  const REPLACED = new Set(['IMG', 'VIDEO', 'CANVAS', 'IFRAME', 'SVG', 'svg', 'OBJECT', 'EMBED', 'INPUT', 'BUTTON', 'SELECT', 'TEXTAREA', 'PICTURE']);
  function snapshotCommand() { return ['DOMSnapshot.captureSnapshot', { computedStyles: PAINT_STYLES, includePaintOrder: true, includeDOMRects: true }]; }
  const transparent = (color) => !color || color === 'transparent' || /^rgba\([^)]*,\s*0(\.0+)?\)$/.test(color);
  // targets: [{ backendNodeId, selector, index }]. view: { vw, vh } in CSS px.
  function analysePaintSnapshot(snapshot, targets, view, opts) {
    opts = opts || {};
    const strings = (snapshot && snapshot.strings) || [];
    const d = snapshot && snapshot.documents && snapshot.documents[0];
    if (!d) throw typed('PAINT_SNAPSHOT_FAILED', 'DOMSnapshot returned no document');
    const S = (i) => (i >= 0 && i < strings.length ? strings[i] : null);
    const nodes = d.nodes, layout = d.layout;
    const parent = nodes.parentIndex || [];
    const nodeType = nodes.nodeType || [];
    const nodeName = (nodes.nodeName || []).map(S);
    const backend = nodes.backendNodeId || [];
    const attrsOf = (i) => { const a = (nodes.attributes || [])[i] || []; const o = {}; for (let k = 0; k + 1 < a.length; k += 2) o[S(a[k])] = S(a[k + 1]); return o; };
    const sx = d.scrollOffsetX || 0, sy = d.scrollOffsetY || 0;
    const vw = view && view.vw > 0 ? view.vw : (d.contentWidth || 0), vh = view && view.vh > 0 ? view.vh : 0;
    // node index → layout entries
    const boxesOf = new Map();
    for (let li = 0; li < layout.nodeIndex.length; li++) {
      const ni = layout.nodeIndex[li];
      if (!boxesOf.has(ni)) boxesOf.set(ni, []);
      boxesOf.get(ni).push(li);
    }
    const style = (li) => { const o = {}; const s = layout.styles[li] || []; PAINT_STYLES.forEach((name, k) => { o[name] = S(s[k]); }); return o; };
    const nodeStyle = (ni) => { const boxes = boxesOf.get(ni); return boxes && boxes.length ? style(boxes[0]) : null; };
    const ancestors = (ni) => { const out = []; for (let p = parent[ni]; p != null && p >= 0; p = parent[p]) out.push(p); return out; };
    const opacityChain = (ni) => {
      let o = 1;
      for (const n of [ni, ...ancestors(ni)]) { const st = nodeStyle(n); if (st && st.opacity != null && st.opacity !== '') o *= Number(st.opacity); }
      return Math.round(o * 1000) / 1000;
    };
    const describe = (ni) => {
      const a = attrsOf(ni);
      let s = String(nodeName[ni] || '').toLowerCase();
      if (nodeType[ni] === 3) return '#text<' + (ancestors(ni)[0] != null ? describe(ancestors(ni)[0]) : '') + '>';
      if (a.id) s += '#' + a.id.slice(0, 40);
      if (a.class) for (const c of a.class.trim().split(/\s+/).slice(0, 2)) s += '.' + c.slice(0, 30);
      if (a.role) s += '[role=' + a.role.slice(0, 20) + ']';
      return s;
    };
    const backendIndex = new Map(); backend.forEach((b, i) => backendIndex.set(b, i));
    const intersect = (a, b) => { const x = Math.max(a.x, b.x), y = Math.max(a.y, b.y); const r = Math.min(a.x + a.w, b.x + b.w), btm = Math.min(a.y + a.h, b.y + b.h); return r > x && btm > y ? { x, y, w: r - x, h: btm - y } : null; };
    const unionBounds = (ni) => {
      const boxes = boxesOf.get(ni) || [];
      let u = null;
      for (const li of boxes) {
        const [x, y, w, h] = layout.bounds[li];
        if (!(w > 0 && h > 0)) continue;
        u = u ? { x: Math.min(u.x, x), y: Math.min(u.y, y), w: Math.max(u.x + u.w, x + w) - Math.min(u.x, x), h: Math.max(u.y + u.h, y + h) - Math.min(u.y, y) } : { x, y, w, h };
      }
      return u;
    };
    const paintOf = (ni) => { const boxes = boxesOf.get(ni) || []; let p = -1; for (const li of boxes) p = Math.max(p, layout.paintOrders ? layout.paintOrders[li] : -1); return p; };
    // Ancestors that clip (overflow other than visible) cut the element's visible part.
    const clipChain = (ni) => {
      let clip = null;
      for (const a of ancestors(ni)) {
        const st = nodeStyle(a);
        if (!st) continue;
        if ((st['overflow-x'] && st['overflow-x'] !== 'visible') || (st['overflow-y'] && st['overflow-y'] !== 'visible')) {
          const b = unionBounds(a);
          if (b && String(nodeName[a]).toUpperCase() !== 'HTML' && String(nodeName[a]).toUpperCase() !== 'BODY') clip = clip ? intersect(clip, b) : b;
          if (clip === null && b) return { x: 0, y: 0, w: 0, h: 0 };
        }
      }
      return clip;
    };
    // A box over the target hides it at a point only if it paints something there.
    const paints = (li) => {
      const ni = layout.nodeIndex[li];
      if (nodeType[ni] === 3) return 'text';
      const st = style(li);
      if (st.visibility === 'hidden' || st.visibility === 'collapse') return null;
      if (opacityChain(ni) <= 0.01) return null;
      if (!transparent(st['background-color'])) return 'background';
      if (st['background-image'] && st['background-image'] !== 'none') return 'image';
      if (REPLACED.has(String(nodeName[ni]).toUpperCase()) || REPLACED.has(nodeName[ni])) return 'replaced';
      return null;
    };
    const results = [];
    for (const target of targets || []) {
      const ni = backendIndex.has(target.backendNodeId) ? backendIndex.get(target.backendNodeId) : -1;
      const out = { selector: target.selector || null, index: target.index == null ? null : target.index, found: ni >= 0 };
      if (ni < 0) { results.push(Object.assign(out, { shown: false, reasons: ['not-in-snapshot'] })); continue; }
      const st = nodeStyle(ni);
      const box = unionBounds(ni);
      const reasons = [];
      out.node = describe(ni);
      out.paintOrder = paintOf(ni);
      out.style = st ? { display: st.display, visibility: st.visibility, opacity: st.opacity, contentVisibility: st['content-visibility'] } : null;
      out.opacity = opacityChain(ni);
      if (!st) reasons.push('no-layout-box');
      else {
        if (st.display === 'none') reasons.push('display-none');
        if (st.visibility === 'hidden' || st.visibility === 'collapse') reasons.push('visibility-hidden');
      }
      if (!(out.opacity > 0.01)) reasons.push('transparent');
      if (!box) reasons.push('zero-size');
      const docView = { x: sx, y: sy, w: vw, h: vh };
      let visible = box && vh > 0 ? intersect(box, docView) : null;
      const clip = box ? clipChain(ni) : null;
      if (visible && clip) visible = intersect(visible, clip);
      out.rect = box ? { x: Math.round(box.x - sx), y: Math.round(box.y - sy), w: Math.round(box.w), h: Math.round(box.h) } : null;
      out.visibleFraction = box && visible ? Math.round((visible.w * visible.h) / (box.w * box.h) * 1000) / 1000 : 0;
      if (box && !visible) reasons.push(clip && box && intersect(box, docView) ? 'clipped' : 'outside-viewport');
      out.points = [];
      if (visible && !reasons.includes('display-none') && !reasons.includes('visibility-hidden') && !reasons.includes('transparent')) {
        const fx = [0.5, 0.2, 0.8, 0.2, 0.8], fy = [0.5, 0.2, 0.2, 0.8, 0.8];
        const mine = new Set([ni]);
        const anc = new Set(ancestors(ni));
        const isMine = (n) => { if (mine.has(n)) return true; for (let p = parent[n]; p != null && p >= 0; p = parent[p]) if (p === ni) { mine.add(n); return true; } return false; };
        for (let k = 0; k < 5; k++) {
          const px = visible.x + visible.w * fx[k], py = visible.y + visible.h * fy[k];
          let top = null, topPaint = out.paintOrder;
          for (let li = 0; li < layout.nodeIndex.length; li++) {
            const po = layout.paintOrders ? layout.paintOrders[li] : -1;
            if (!(po > topPaint)) continue;
            const n = layout.nodeIndex[li];
            if (anc.has(n) || isMine(n)) continue;
            const [x, y, w, h] = layout.bounds[li];
            if (!(px >= x && px < x + w && py >= y && py < y + h)) continue;
            const how = paints(li);
            if (!how) continue;
            top = { node: describe(n), backendNodeId: backend[n], paints: how, paintOrder: po };
            topPaint = po;
          }
          out.points.push({ x: Math.round(px - sx), y: Math.round(py - sy), covered: !!top, by: top });
        }
        const covered = out.points.filter((p) => p.covered).length;
        out.coveredPoints = covered;
        if (covered === out.points.length) reasons.push('covered');
      }
      out.reasons = reasons;
      out.shown = reasons.length === 0;
      results.push(out);
    }
    return { scroll: { x: sx, y: sy }, viewport: { w: vw, h: vh }, elements: results };
  }

  // ── frame window: selection ─────────────────────────────────────────────────
  // frames: [{ seq, t, hash }] in arrival order. keep: 'all' | 'none' | [{from,to}] (epoch ms).
  // Duplicates (same bytes as the previous frame) are never kept. edges adds the clean frames:
  // the one on screen at the first mark (or the first frame) and the last one.
  function selectFrames(frames, opts) {
    opts = opts || {};
    const list = (frames || []).slice().sort((a, b) => a.t - b.t || a.seq - b.seq);
    const maxKeep = Math.max(1, Math.min(LIMITS.framesMaxKeep[1], Number(opts.maxKeep) || LIMITS.framesDefaultKeep));
    const dup = new Set();
    let prev = null;
    for (const f of list) { if (prev && f.hash && f.hash === prev.hash) dup.add(f.seq); prev = f; }
    const unique = list.filter((f) => !dup.has(f.seq));
    const reason = new Map();
    const onScreenAt = (t) => { let pick = null; for (const f of unique) { if (f.t <= t) pick = f; else break; } return pick; };
    if (opts.keep === 'all') for (const f of unique) reason.set(f.seq, 'all');
    else if (Array.isArray(opts.keep)) {
      for (const range of opts.keep) {
        if (!range || !finite(range.from) || !finite(range.to) || range.to < range.from) continue;
        const before = onScreenAt(range.from);
        if (before && !reason.has(before.seq)) reason.set(before.seq, 'range-start');
        for (const f of unique) if (f.t >= range.from && f.t <= range.to && !reason.has(f.seq)) reason.set(f.seq, 'range');
      }
    }
    const edges = [];
    if (opts.edges !== false && unique.length) {
      const marks = (opts.marks || []).filter((m) => m && finite(m.t)).sort((a, b) => a.t - b.t);
      const base = marks.length ? (onScreenAt(marks[0].t) || unique[0]) : unique[0];
      edges.push(base.seq, unique[unique.length - 1].seq);
      for (const seq of edges) if (!reason.has(seq)) reason.set(seq, 'edge');
    }
    let selected = unique.filter((f) => reason.has(f.seq));
    let truncated = 0;
    if (selected.length > maxKeep) {
      // Keep the edges, then an even spread of the rest.
      const must = selected.filter((f) => edges.includes(f.seq));
      const rest = selected.filter((f) => !edges.includes(f.seq));
      const room = Math.max(0, maxKeep - must.length);
      const pick = [];
      for (let i = 0; i < room; i++) pick.push(rest[Math.floor(i * rest.length / room)]);
      const keepSeq = new Set([...must, ...pick].map((f) => f.seq));
      truncated = selected.length - keepSeq.size;
      selected = selected.filter((f) => keepSeq.has(f.seq));
    }
    return { selected: selected.map((f) => ({ seq: f.seq, reason: reason.get(f.seq) })), duplicates: dup.size, truncated };
  }
  // The attestation pair that proves the mask around a frame: hold done before the frame, verify
  // started after it, both passed (pairs: [{ from, to, ok, geo }]).
  function bracketPair(pairs, t) {
    for (const p of pairs || []) if (p && p.ok && p.from <= t && t <= p.to) return p;
    return null;
  }

  const api = Object.freeze({
    VERSION, LIMITS, NETWORK_PRESETS, MEDIA_FEATURES, DIMENSIONS, SENSOR_KINDS, STREAM_KINDS, ALL_SENSOR_KINDS, DEFAULT_WATCH, OWN_ID_PREFIXES,
    RULE_ACTIONS, ERROR_REASONS, RESOURCE_TYPES, PAINT_STYLES,
    typed, defaultConditions, normaliseConditions, cloneConditions, isDefault, dimensionEqual,
    conditionsRecord, validateConditionsRecord,
    networkCommands, dimensionCommands, fetchPatterns, globToRegExp, globMatch, matchRule,
    readbackExpression, cpuProbeExpression, verifyReadback,
    sensorMain, sensorConfig, sensorSource, parseSensorBatch, layoutShiftEvent, animationEvent,
    snapshotCommand, analysePaintSnapshot,
    selectFrames, bracketPair,
  });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonEnv = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
