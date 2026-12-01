// Dragon Experience Layer — skill store + index + retrieval + replay (P5a).
// ----------------------------------------------------------------------------
// Gives Dragon a MEMORY: a verified flow is saved as a SKILL (Agent Skills
// SKILL.md bundle + machine skill.json), indexed lightly, retrieved
// deterministically by URL/keyword, and replayed (with self-verify asserts) so
// the next run is replay-not-reason. Lessons (semantic) live in the existing
// memory engine (markdown, scope dragon:) — this module owns the procedural
// SKILLS. Zero-dep, CommonJS.
//
// Principles (per Experience-Layer-Concept-Spec.md): index in RAM, body on
// disk, retrieval deterministic-first, standard SKILL.md, 3-scope.
// ----------------------------------------------------------------------------
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { containedPath } = require("./capabilities.cjs");
const dangerCore = require("./danger-core.cjs");

const ROOT = process.env.DRAGON_SKILLS_DIR || path.join(os.homedir(), ".dragon", "skills");
const INDEX = path.join(ROOT, "index.json");
const AUDIT = containedPath(ROOT, "audit.jsonl");
// C4: the archive is a SEPARATE plane. buildIndex() only ever walks ROOT, so an
// archived bundle leaves retrieval without being destroyed. Sibling by default.
const ARCHIVE_ROOT = process.env.DRAGON_SKILLS_ARCHIVE_DIR ||
  path.join(path.dirname(ROOT), path.basename(ROOT) + "-archive");

// C4: the archive and active planes must be entirely separate. buildIndex() walks
// only ROOT; a nested ARCHIVE_ROOT would cause archived bundles to reappear there.
(function assertRootsNonOverlapping(root, archiveRoot) {
  const r = path.resolve(root);
  const a = path.resolve(archiveRoot);
  if (r === a || a.startsWith(r + path.sep) || r.startsWith(a + path.sep)) {
    const error = new Error(
      "DRAGON_SKILLS_ARCHIVE_DIR must be on a separate plane from DRAGON_SKILLS_DIR; " +
      "equal paths or either path nested inside the other are not allowed"
    );
    error.code = "ARCHIVE_ROOT_INVALID";
    throw error;
  }
}(ROOT, ARCHIVE_ROOT));

const SECRET_REF_RE = /\{\{(secret:[\w.-]+)\}\}/g;
const SECRET_FIELD_SOURCE = String.raw`password|passwd|passcode|pwd|(?:new|old|current|confirm|confirmation|repeat)[-_\s]*pass(?:word)?\b|\bpass(?!-(?:through|thru))\b|\bsecret\b|(?<![\w-])pin(?![\w-])|[-_\s]pin(?![\w-])|\bpin[-_]?(?:code|number|num)\b|otp|2fa|mfa|verification[-_\s]*code|api[-_\s]*(?:key|token)|authorization|bearer|cookie|session(?:[-_\s]*id)?|credit[-_\s]*card|card[-_\s]*number|cc[-_\s]*number|cvv|cvc|(?:access|refresh|id|auth|csrf|reset)[-_\s]*token\b|(?<!design[-_\s])(?<!css[-_\s])(?<!theme[-_\s])(?<!color[-_\s])(?<!spacing[-_\s])\btoken\b`;
// Same field-declared PII policy used by the extension's DOM/pixel boundary.
// Values are converted to destination-supplied placeholders when a flow declares
// one of these targets; ordinary page prose is never scanned.
const PII_FIELD_SOURCE = String.raw`(?<![A-Za-z0-9])(?:e[-_]?mail|tel|telephone|phone|mobile|street[-_\s]?address|address[-_\s]?line\d?|postal[-_\s]?code|zip[-_\s]?code|bday|birthday|birth[-_\s]?date|date[-_\s]?of[-_\s]?birth|given[-_\s]?name|family[-_\s]?name|first[-_\s]?name|last[-_\s]?name|full[-_\s]?name)(?![A-Za-z0-9])`;
const SENSITIVE_FIELD_SOURCE = `${SECRET_FIELD_SOURCE}|${PII_FIELD_SOURCE}`;
const SENSITIVE_FIELD_RE = new RegExp(SENSITIVE_FIELD_SOURCE, "i");
const INLINE_SENSITIVE_ASSIGNMENT_RE = new RegExp(
  `(^|[^A-Za-z0-9_.-])([A-Za-z0-9_.-]*(?:${SENSITIVE_FIELD_SOURCE})[A-Za-z0-9_.-]*)(\\s*[:=]\\s*)(\\{\\{secret:[\\w.-]+\\}\\}|"[^"\\r\\n]*"|'[^'\\r\\n]*'|[^\\s,;)}\\]]+)`,
  "gi",
);
const VALUE_OPS = new Set(["type", "input", "paste", "setvalue", "inserttext", "trustedtype"]);
// A non-object `fill` names the field only in the skill grammar {fill: selector, value}
// (a `value` beside it and no selector). Every other shape carries a value in `fill`: the
// do-step alias {fill: value, selector}, a lone {fill}, or both companions, whatever the
// selector's type. Only the alias with a string selector executes; the dispatcher refuses
// the other value-carrying shapes, so their literal is always replaced by a secret ref.
const isFillValueAlias = (step) => !!step && typeof step === "object" && step.fill != null && typeof step.fill !== "object"
  && !(Object.prototype.hasOwnProperty.call(step, "value") && step.selector == null);
const isRefusedFillShape = (step) => isFillValueAlias(step)
  && !(typeof step.selector === "string" && !Object.prototype.hasOwnProperty.call(step, "value"));
const TARGET_KEYS = new Set(["selector", "target", "field", "name", "label"]);
const PAYLOAD_KEYS = new Set(["value", "text", "data", "content", "authorization", "cookie", "password", "passwd", "passcode", "token"]);
const STRUCTURAL_METADATA_KEYS = new Set(["id", "scope", "status", "version", "ver", "lastVerified", "provenance", "path"]);

const SKILL_STATUSES = Object.freeze(["draft", "active", "stale", "quarantined", "retired"]);
const SKILL_STATUS_SET = new Set(SKILL_STATUSES);
const STALE_AFTER_DAYS = 30;
// C4: presentation only. Crossing it renames "tombstone" to "archived"; nothing
// is ever deleted on either side of the window.
const ARCHIVE_HOT_WINDOW_DAYS = 30;
const QUARANTINE_AFTER_CONSECUTIVE_FAILURES = 3;
const SKILL_SAVE_LOCK_TIMEOUT_MS = 10000;
const SKILL_SAVE_LOCK_RETRY_MS = 20;
const SKILL_SAVE_LOCK_WAIT = new Int32Array(new SharedArrayBuffer(4));

const clone = (value) => JSON.parse(JSON.stringify(value));
const asArray = (value) => value == null ? [] : (Array.isArray(value) ? value : [value]);
const isValueOp = (op) => VALUE_OPS.has(String(op || "").toLowerCase());
const hasAssertStep = (steps) => Array.isArray(steps) && steps.some((step) => step && typeof step === "object" && Object.prototype.hasOwnProperty.call(step, "assert"));
function verificationAgeDays(lastVerified, now = Date.now()) {
  if (!lastVerified) return null;
  const verifiedAt = new Date(lastVerified).getTime();
  if (!Number.isFinite(verifiedAt)) return null;
  return Math.max(0, (now - verifiedAt) / 86400000);
}
function verificationIsStale(lastVerified, now = Date.now()) {
  const ageDays = verificationAgeDays(lastVerified, now);
  return ageDays != null && ageDays > STALE_AFTER_DAYS;
}
function statusOnRead(sk) {
  const persisted = SKILL_STATUS_SET.has(sk && sk.status);
  // W2 migration guarantee: a pre-W2 body with no status is hydrated in memory
  // only. It is not retroactively aged or rewritten until its next real write.
  const status = persisted ? sk.status : (hasAssertStep(sk && sk.steps) ? "active" : "draft");
  return persisted && status === "active" && verificationIsStale(sk.lastVerified) ? "stale" : status;
}
function hydrateSkill(sk) {
  if (!sk || typeof sk !== "object") return sk;
  return { ...sk, status: statusOnRead(sk) };
}

function replayFailureEvidence(results, err, steps, at) {
  const failedIndex = Array.isArray(results)
    ? results.findIndex((result) => result && (result.ok === false || result.value === false))
    : -1;
  const failed = failedIndex >= 0 ? results[failedIndex] : null;
  let failedAtStep = failed && Number.isInteger(failed.stepIndex) ? failed.stepIndex : null;
  if (failedAtStep == null && failed && failed.step) {
    const op = String(failed.step).toLowerCase();
    const sourceIndex = (steps || []).findIndex((step) => String(stepOp(step)).toLowerCase() === op);
    failedAtStep = sourceIndex >= 0 ? sourceIndex : failedIndex;
  }
  if (failedAtStep == null && failedIndex >= 0) failedAtStep = failedIndex;
  const reason = err || (failed && (failed.reason || failed.error || failed.message)) ||
    ((failed && failed.step ? failed.step : "verification") + " failed");
  return { failedAtStep, reason: String(reason), at };
}

// ---- C1 replay-trust: strict verification outcome classification -----------
// A persisted skill earns verified:true ONLY from a complete, clean, current
// guarded replay. Every other execution is an honest failure that never silently
// upgrades incomplete/ambiguous evidence into verification (spec C1.1).
function isDriftResult(res) {
  return !!res && (res.code === "SKILL_STALE" || (res.drift && typeof res.drift === "object"));
}
function countDeclaredAsserts(steps) {
  return (Array.isArray(steps) ? steps : []).filter(
    (step) => step && typeof step === "object" && Object.prototype.hasOwnProperty.call(step, "assert"),
  ).length;
}
function replayItemFailed(item) {
  return !!item && [item.ok, item.value].includes(false);
}
function classifyReplayEvidence(results, steps, stopReason) {
  if (results.some((item) => item && item.step !== "assert" && replayItemFailed(item))) return "blocked";
  const assertResults = results.filter((item) => item && item.step === "assert");
  if (assertResults.some(replayItemFailed)) {
    const terminalAssert = assertResults.some((item) => item && item.code);
    return terminalAssert || stopReason === "assert-denied" ? "blocked" : "failed";
  }
  if (assertResults.length < countDeclaredAsserts(steps)) return "blocked";
  return "full-guarded";
}
// Outcome classes: full-guarded | failed | drift | blocked | unverifiable.
// `unverifiable` preserves the pre-C1 rule that an assert-less skill proves
// nothing and therefore must not touch verification metrics or lifecycle.
function classifyReplayOutcome(res, steps, execError) {
  if (execError) return "blocked";
  if (isDriftResult(res)) return "drift";
  if (!res) return "blocked";
  if (res.code) return "blocked";                            // terminal result cannot verify
  if (res.ok === false) return "blocked";                    // terminal / firewall / blocked
  if (!Array.isArray(res.results)) return "blocked";         // missing evidence
  const evidence = classifyReplayEvidence(res.results, steps, res.reason);
  if (evidence !== "full-guarded") return evidence;
  if (res.completed !== true) return "blocked";              // clean but incomplete / handoff
  if (!hasAssertStep(steps)) return "unverifiable";          // nothing to self-verify
  return "full-guarded";
}
// Everything the guard reports about a target is page-derived, so it is clipped
// to the closed {count, role} shape before it can reach a persisted bundle.
const clip = (value) => value == null ? null : String(value).slice(0, 32);
function boundedObservation(value) {
  if (!value || typeof value !== "object") return null;
  const out = { count: Number.isFinite(Number(value.count)) ? Number(value.count) : null };
  if (value.role !== undefined) out.role = clip(value.role);
  return out;
}
function boundedAnchors(anchors) {
  return (Array.isArray(anchors) ? anchors : [])
    .filter((a) => a && typeof a === "object" && Number.isInteger(a.stepIndex) && a.kind === "click-text")
    .map((a) => ({ stepIndex: a.stepIndex, kind: "click-text", role: clip(a.role) }));
}
function boundedDriftEvidence(res, at) {
  const drift = (res && res.drift && typeof res.drift === "object") ? res.drift : {};
  const stepIndex = Number.isInteger(drift.stepIndex) ? drift.stepIndex
    : (Number.isInteger(res && res.driftAt) ? res.driftAt : null);
  return {
    at,
    stepIndex,
    kind: "click-text",                                    // C1 guards only text clicks
    reason: clip(drift.reason) || "replay-target-drift",
    expected: boundedObservation(drift.expected),
    observed: boundedObservation(drift.observed),
  };
}

// The single lifecycle transition point. Callers update observations/metrics,
// then describe the event here; no other function assigns a Skill status.
function transitionSkill(sk, event, details = {}) {
  if (!sk || typeof sk !== "object") throw new Error("skill required for lifecycle transition");
  const hasStatus = SKILL_STATUS_SET.has(sk.status);
  const verified = (sk.runs || 0) >= 1 && !!sk.lastVerified;
  const current = hasStatus ? sk.status : (hasAssertStep(sk.steps) && verified ? "active" : "draft");
  let next = current;

  if (event === "normalize") {
    if (current === "retired") next = "retired";
    else if (!hasAssertStep(sk.steps)) {
      next = "draft";
      sk.successRate = 0; sk.runs = 0; sk.lastVerified = null;
      sk.consecutiveVerifiedFailures = 0;
    } else if (current === "quarantined" || current === "stale") next = current;
    // C3.3: a destructive draft never normalizes itself up to active, however
    // clean its verification evidence is. Explicit promoteSkill is the only path.
    else if (current === "draft" && classifyRisk(sk.steps) === "destructive") next = "draft";
    else {
      next = verified ? "active" : "draft";
      if (next === "active" && verificationIsStale(sk.lastVerified, details.now)) {
        next = "stale";
        sk.stale = sk.stale || {
          at: new Date(details.now || Date.now()).toISOString(),
          reason: "verification-expired",
          thresholdDays: STALE_AFTER_DAYS,
          lastVerified: sk.lastVerified,
        };
      }
    }
  } else if (event === "verification-pass") {
    if (current !== "retired") {
      next = "active";
      sk.consecutiveVerifiedFailures = 0;
      if (sk.quarantine && typeof sk.quarantine === "object") sk.quarantine.recoveredAt = details.at;
    }
  } else if (event === "verification-failure") {
    if (current !== "retired") {
      const count = Math.max(0, Number(sk.consecutiveVerifiedFailures) || 0) + 1;
      const evidence = replayFailureEvidence(details.results, details.err, sk.steps, details.at);
      sk.consecutiveVerifiedFailures = count;
      sk.lastVerificationFailure = evidence;
      sk.failureEvidence = asArray(sk.failureEvidence).concat([evidence]);
      if (count >= QUARANTINE_AFTER_CONSECUTIVE_FAILURES) {
        next = "quarantined";
        sk.quarantine = {
          at: evidence.at,
          reason: "consecutive-verified-replay-failures",
          threshold: QUARANTINE_AFTER_CONSECUTIVE_FAILURES,
          count,
          failure: evidence,
        };
      }
    }
  } else if (event === "hold-draft") {
    // C3.3: hold a dangerous capture below auto-replay regardless of evidence.
    if (current !== "retired") next = "draft";
  } else if (event === "mark-stale") {
    if (current !== "retired" && current !== "quarantined") {
      next = "stale";
      sk.stale = { at: details.at || new Date().toISOString(), reason: details.reason || "verification-expired" };
    }
  } else if (event === "promote") {
    if (current !== "retired") {
      next = "active";
      sk.consecutiveVerifiedFailures = 0;
      if (sk.quarantine && typeof sk.quarantine === "object") sk.quarantine.recoveredAt = details.at;
    }
  } else if (event === "retire") {
    next = "retired";
    sk.retiredAt = sk.retiredAt || details.at || new Date().toISOString();
    if (details.reason) sk.retiredReason = details.reason;
  } else if (event === "preserve-terminal") {
    if (details.currentStatus === "retired") {
      next = "retired";
      const prior = details.currentBody || {};
      sk.retiredAt = sk.retiredAt || prior.retiredAt || new Date().toISOString();
      if (!sk.retiredReason && prior.retiredReason) sk.retiredReason = prior.retiredReason;
    }
  } else {
    throw new Error("unknown skill lifecycle event: " + event);
  }

  sk.status = next;
  return next;
}

function stepOp(step) {
  if (!step || typeof step !== "object") return "?";
  const modifiers = new Set(["value", "text", "selector", "target", "field", "name", "label", "timeout", "timeoutMs"]);
  return Object.keys(step).find((key) => !modifiers.has(key)) || Object.keys(step)[0] || "?";
}

function stepTarget(step, op = stepOp(step)) {
  if (!step || typeof step !== "object") return "";
  for (const key of ["selector", "target", "field", "name", "label"]) {
    if (typeof step[key] === "string") return step[key];
    if (Array.isArray(step[key]) && step[key].length && step[key].every((part) => typeof part === "string")) return step[key].join(" ");
  }
  const value = step[op];
  if (value && typeof value === "object") {
    for (const key of ["selector", "target", "field", "name", "label", "text"]) {
      if (typeof value[key] === "string") return value[key];
    }
  }
  if (typeof value === "string" && !isValueOp(op) && !(op === "fill" && isFillValueAlias(step))) return value;
  return "";
}

function secretHint(raw, fallback = "credential") {
  const text = String(raw || "");
  const named = text.match(/name\s*=\s*["']?([^"'\]\s]+)/i);
  const hashed = text.match(/#([A-Za-z][\w-]*)/);
  let hint = (named && named[1]) || (hashed && hashed[1]) || text || fallback;
  if (/authorization|bearer/i.test(hint)) hint = "authorization.bearer";
  else if (/otp|2fa|mfa|verification/i.test(hint)) hint = "otp";
  else if (/credit|card|cc-number|cvv|cvc/i.test(hint)) hint = "payment.card";
  else if (/cookie|session|\bsid\b/i.test(hint)) hint = "session";
  hint = hint.toLowerCase().replace(/[^a-z0-9._-]+/g, ".").replace(/^\.+|\.+$/g, "").slice(0, 48);
  return hint || fallback;
}

function luhnPlausible(value) {
  const digits = String(value).replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0; let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alternate && (n *= 2) > 9) n -= 9;
    sum += n; alternate = !alternate;
  }
  return sum % 10 === 0;
}

function highEntropy(value) {
  const chars = new Set(String(value)).size;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[+/_=-]/].filter((re) => re.test(value)).length;
  return chars >= 10 && classes >= 2;
}
function highEntropyLiteral(value) {
  const text = String(value);
  if (text.length < 24 || /\s/.test(text) || /^https?:\/\//i.test(text)) return false;
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/i.test(text)) return false;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(text)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(text)).length;
  return new Set(text).size >= 10 && classes >= 3;
}

function declaredParamNames(params) {
  if (Array.isArray(params)) return params.map((p) => typeof p === "string" ? p : p && p.name).filter(Boolean);
  if (params && typeof params === "object") return Object.keys(params);
  return [];
}

function addDeclaredParams(params, names) {
  if (!names.length) return params;
  if (params && !Array.isArray(params) && typeof params === "object") {
    const out = { ...params };
    for (const name of names) if (!(name in out)) out[name] = { required: true, secret: true };
    return out;
  }
  const out = Array.isArray(params) ? params.slice() : [];
  const existing = new Set(declaredParamNames(out));
  for (const name of names) if (!existing.has(name)) { out.push(name); existing.add(name); }
  return out;
}

function stripSecretParamDefaults(params) {
  const withoutDefault = (descriptor, name) => {
    if (!descriptor || typeof descriptor !== "object" || Array.isArray(descriptor)) return descriptor;
    if (descriptor.secret !== true && !String(name || descriptor.name || "").startsWith("secret:")) return descriptor;
    const out = { ...descriptor }; delete out.default; return out;
  };
  if (Array.isArray(params)) return params.map((descriptor) => withoutDefault(descriptor));
  if (!params || typeof params !== "object") return params;
  const out = {};
  for (const [name, descriptor] of Object.entries(params)) out[name] = withoutDefault(descriptor, name);
  return out;
}

function splitUrlAuthority(value) {
  const match = String(value).match(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)([^/?#]*)([\s\S]*)$/);
  if (!match) return null;
  const at = match[2].lastIndexOf("@");
  if (at < 0) return null;
  return { prefix: match[1], userinfo: match[2].slice(0, at), host: match[2].slice(at + 1), suffix: match[3] };
}

function stripUrlUserinfo(value) {
  const authority = splitUrlAuthority(value);
  return authority ? authority.prefix + authority.host + authority.suffix : value;
}

function redactUrlNamedParams(value, refFor, collectRefs) {
  try { new URL(value, "https://dragon.invalid"); } catch { return value; }
  const decode = (raw) => {
    try { return decodeURIComponent(String(raw).replace(/\+/g, " ")); } catch { return String(raw); }
  };
  const redactUserinfoPart = (raw, hint) => {
    if (!raw) return raw;
    const decodedValue = decode(raw);
    collectRefs(decodedValue);
    if (/^\{\{secret:[\w.-]+\}\}$/.test(decodedValue)) return decodedValue;
    return refFor(hint);
  };
  const authority = splitUrlAuthority(value);
  if (authority) {
    const colon = authority.userinfo.indexOf(":");
    const safeUserinfo = colon < 0
      ? redactUserinfoPart(authority.userinfo, "url.username")
      : redactUserinfoPart(authority.userinfo.slice(0, colon), "url.username") + ":" +
        redactUserinfoPart(authority.userinfo.slice(colon + 1), "url.password");
    value = authority.prefix + safeUserinfo + "@" + authority.host + authority.suffix;
  }
  const redactPairs = (raw) => String(raw).split("&").map((pair) => {
    const equals = pair.indexOf("=");
    if (equals < 0) return pair;
    const rawName = pair.slice(0, equals);
    const rawValue = pair.slice(equals + 1);
    const name = decode(rawName);
    if (!rawValue || !SENSITIVE_FIELD_RE.test(name)) return pair;
    const decodedValue = decode(rawValue);
    collectRefs(decodedValue);
    if (/^\{\{secret:[\w.-]+\}\}$/.test(decodedValue)) return pair;
    return rawName + "=" + refFor(name);
  }).join("&");
  const hashAt = value.indexOf("#");
  const beforeHash = hashAt < 0 ? value : value.slice(0, hashAt);
  const rawHash = hashAt < 0 ? "" : value.slice(hashAt + 1);
  const queryAt = beforeHash.indexOf("?");
  const safeBeforeHash = queryAt < 0
    ? beforeHash
    : beforeHash.slice(0, queryAt + 1) + redactPairs(beforeHash.slice(queryAt + 1));
  if (hashAt < 0) return safeBeforeHash;
  const hashQueryAt = rawHash.indexOf("?");
  const safeHash = hashQueryAt < 0
    ? redactPairs(rawHash)
    : rawHash.slice(0, hashQueryAt + 1) + redactPairs(rawHash.slice(hashQueryAt + 1));
  return safeBeforeHash + "#" + safeHash;
}

function redactSteps(steps, params) {
  const out = clone(Array.isArray(steps) ? steps : []);
  const names = new Set(declaredParamNames(params).filter((name) => String(name).startsWith("secret:")));
  const refsByHint = new Map();
  const refFor = (rawHint) => {
    const base = secretHint(rawHint);
    if (refsByHint.has(base)) return refsByHint.get(base);
    let suffix = base; let n = 2;
    if (names.has("secret:" + base)) {
      const existing = "{{secret:" + base + "}}"; refsByHint.set(base, existing); return existing;
    }
    while (names.has("secret:" + suffix)) suffix = base + "-" + n++;
    const name = "secret:" + suffix;
    names.add(name); refsByHint.set(base, "{{" + name + "}}");
    return refsByHint.get(base);
  };
  const collectRefs = (value) => {
    if (typeof value !== "string") return;
    for (const match of value.matchAll(SECRET_REF_RE)) names.add(match[1]);
  };
  const redactString = (value, force, hint, assertion, payload) => {
    collectRefs(value);
    if (/^\{\{secret:[\w.-]+\}\}$/.test(value)) return value;
    if (force) return refFor(hint);
    if (payload && highEntropyLiteral(value)) return refFor(hint);
    let redacted = assertion && SENSITIVE_FIELD_RE.test(value)
      ? value.replace(/((?:===?|!==?)\s*)(["'])(.*?)\2/g, (_, prefix, quote) => prefix + quote + refFor(hint) + quote)
      : value;
    redacted = redacted.replace(/(Authorization\s*:\s*Bearer\s+)([^\s"'`,;]+)/gi, (_, prefix) => prefix + refFor("authorization.bearer"));
    redacted = redacted.replace(/\b((?:sid|session(?:id)?|cookie)\s*=\s*)([^;\s]+)/gi, (_, prefix) => prefix + refFor("session"));
    redacted = redacted.replace(/(?:\d[ -]?){13,19}/g, (candidate) => luhnPlausible(candidate) ? refFor("payment.card") : candidate);
    redacted = redacted.replace(/[A-Za-z0-9+/_=-]{32,}/g, (candidate) => highEntropyLiteral(candidate) || highEntropy(candidate) && !/^[0-9a-f-]{36}$/i.test(candidate) ? refFor(hint || "credential") : candidate);
    return redacted;
  };
  const visit = (value, context) => {
    if (typeof value === "string") return redactString(value, context.force, context.hint, context.assertion, context.payload);
    // A number typed into a secret field (a PIN) is as secret as the string form.
    if ((typeof value === "number" || typeof value === "bigint") && context.force) return refFor(context.hint);
    if (Array.isArray(value)) return value.map((item) => visit(item, context));
    if (!value || typeof value !== "object") return value;
    const result = {};
    for (const [key, child] of Object.entries(value)) {
      const targetOnly = TARGET_KEYS.has(key);
      const payload = context.payload || PAYLOAD_KEYS.has(key) || SENSITIVE_FIELD_RE.test(key);
      result[key] = visit(child, {
        payload,
        force: !targetOnly && payload && context.sensitiveTarget,
        sensitiveTarget: context.sensitiveTarget,
        hint: context.hint || key,
        assertion: context.assertion,
      });
    }
    return result;
  };
  for (let i = 0; i < out.length; i++) {
    const step = out[i]; if (!step || typeof step !== "object") continue;
    const op = stepOp(step); const target = stepTarget(step, op);
    const sensitiveTarget = SENSITIVE_FIELD_RE.test(target);
    const redacted = {};
    for (const [key, value] of Object.entries(step)) {
      const fillValue = key === "fill" && isFillValueAlias(step);
      const directValue = fillValue || (key === op && isValueOp(op) && typeof value !== "object");
      const targetOnly = TARGET_KEYS.has(key) || (!fillValue && key === op && !isValueOp(op) && typeof value !== "object");
      const payload = directValue || PAYLOAD_KEYS.has(key) || SENSITIVE_FIELD_RE.test(key);
      const navigationUrl = key === op && /^(?:goto|navigate)$/i.test(op) && typeof value === "string"
        ? redactUrlNamedParams(value, refFor, collectRefs)
        : value;
      redacted[key] = visit(navigationUrl, {
        payload,
        force: (fillValue && isRefusedFillShape(step)) || (!targetOnly && payload && sensitiveTarget),
        sensitiveTarget,
        hint: target || key || ("step-" + (i + 1)),
        assertion: key === op && String(op).toLowerCase() === "assert",
      });
    }
    out[i] = redacted;
  }
  return { steps: out, paramNames: [...names].sort() };
}

function redactInlineSensitiveAssignments(value, refs) {
  return value.replace(INLINE_SENSITIVE_ASSIGNMENT_RE, (match, prefix, field, separator, rawValue) => {
    const quote = rawValue[0] === '"' || rawValue[0] === "'" ? rawValue[0] : "";
    const literal = quote ? rawValue.slice(1, -1) : rawValue;
    if (!literal || /^\{\{secret:[\w.-]+\}\}$/.test(literal)) return match;
    if (/authorization/i.test(field) && /^bearer$/i.test(literal)) return match;
    const name = "secret:" + secretHint(field);
    refs.add(name);
    const replacement = "{{" + name + "}}";
    return prefix + field + separator + (quote ? quote + replacement + quote : replacement);
  });
}

function redactMetadata(value, key, refs) {
  if (key === "steps") return value;
  if (typeof value === "string") {
    for (const match of value.matchAll(SECRET_REF_RE)) refs.add(match[1]);
    if (/^\{\{secret:[\w.-]+\}\}$/.test(value)) return value;
    if (STRUCTURAL_METADATA_KEYS.has(key)) return value;
    const force = SENSITIVE_FIELD_RE.test(key || "");
    if (force) { const name = "secret:" + secretHint(key); refs.add(name); return "{{" + name + "}}"; }
    let out = /^(?:https?:)?\/\//i.test(value)
      ? redactUrlNamedParams(
        value,
        (hint) => { const name = "secret:" + secretHint(hint); refs.add(name); return "{{" + name + "}}"; },
        (literal) => { for (const match of String(literal).matchAll(SECRET_REF_RE)) refs.add(match[1]); },
      )
      : value;
    if (highEntropyLiteral(out)) { const name = "secret:" + secretHint(key, "credential"); refs.add(name); return "{{" + name + "}}"; }
    out = redactInlineSensitiveAssignments(out, refs);
    out = out.replace(/(Authorization\s*:\s*Bearer\s+)([^\s"'`,;]+)/gi, (_, prefix) => { const name = "secret:authorization.bearer"; refs.add(name); return prefix + "{{" + name + "}}"; });
    out = out.replace(/\b((?:sid|session(?:id)?|cookie)\s*=\s*)([^;\s]+)/gi, (_, prefix) => { const name = "secret:session"; refs.add(name); return prefix + "{{" + name + "}}"; });
    out = out.replace(/(?:\d[ -]?){13,19}/g, (candidate) => { if (!luhnPlausible(candidate)) return candidate; const name = "secret:payment.card"; refs.add(name); return "{{" + name + "}}"; });
    out = out.replace(/[A-Za-z0-9+/_=-]{32,}/g, (candidate) => { if (!highEntropy(candidate) || /^[0-9a-f-]{36}$/i.test(candidate)) return candidate; const name = "secret:" + secretHint(key, "credential"); refs.add(name); return "{{" + name + "}}"; });
    return out;
  }
  if (Array.isArray(value)) return value.map((item) => redactMetadata(item, key, refs));
  if (!value || typeof value !== "object") return value;
  const out = {};
  for (const [childKey, child] of Object.entries(value)) out[childKey] = redactMetadata(child, childKey, refs);
  return out;
}

function normalizeForWrite(input) {
  const base = clone(input);
  base.params = stripSecretParamDefaults(base.params);
  const redacted = redactSteps(base.steps, base.params);
  base.steps = redacted.steps;
  const refs = new Set(redacted.paramNames);
  for (const key of Object.keys(base)) if (key !== "steps") base[key] = redactMetadata(base[key], key, refs);
  base.params = stripSecretParamDefaults(addDeclaredParams(base.params, [...refs].sort()));
  base.version = Number.isInteger(Number(base.version)) && Number(base.version) > 0 ? Number(base.version) : 1;
  base.successRate = Number.isFinite(Number(base.successRate)) ? Number(base.successRate) : 0;
  base.runs = Number.isFinite(Number(base.runs)) ? Number(base.runs) : 0;
  base.lastVerified = base.lastVerified || null;
  base.provenance = base.provenance || "authored";
  base.consecutiveVerifiedFailures = Math.max(0, Number(base.consecutiveVerifiedFailures) || 0);
  transitionSkill(base, "normalize");
  return base;
}

// ---- C2: one pre-persist redaction boundary --------------------------------
// Every disk writer sends its artifact through redactBeforePersist() before the
// first write. Kinds are closed: an unknown kind is a programming error, never a
// silent pass-through of unredacted data.
const REDACTED = "[REDACTED]";
// Dragon chooses these; keeping them verbatim is what makes a restarted job resumable.
const FLOW_JOB_STRUCTURAL_KEYS = new Set([
  "jobId", "id", "flowDigest", "status", "phase", "reason", "terminal", "polling", "budgetMs",
  "startedAt", "finishedAt", "updatedAt", "recoveredAt", "recoveredFrom", "idempotencyHash",
  "completedStep", "completedSteps", "pollAttempts",
  "submitMayHaveFired", "submitCompleted", "submitStartedAt", "submitCompletedAt",
]);
const RECORDING_EVENT_PAYLOAD_KEYS = new Set([...PAYLOAD_KEYS, "key", "code", "input"]);
const NAVIGATION_KEY_RE = /^(?:Enter|Tab|Escape|Backspace|Delete|Insert|Home|End|PageUp|PageDown|Arrow(?:Up|Down|Left|Right)|Shift|Control|Alt|Meta|CapsLock|F\d{1,2})$/;
// Network capture is metadata-only by contract; anything else (headers, cookies,
// bodies) is dropped rather than redacted, so it can never reach disk.
const NETWORK_CAPTURE_KEYS = ["at", "t", "time", "method", "url", "status", "statusText",
  "type", "resourceType", "failed", "canceled", "errorText", "durationMs", "requestId"];
const AUDIT_VOCABULARY = ["kind", "decision", "reason", "dialogType", "at"];

function redactFlowRecord(flow) {
  const base = clone(flow);
  const redacted = redactSteps(base.steps, base.params);
  base.steps = redacted.steps;
  const refs = new Set(redacted.paramNames);
  for (const key of Object.keys(base)) if (key !== "steps") base[key] = redactMetadata(base[key], key, refs);
  return base;
}

function redactJobField(value, key, refs) {
  // The flow's logical name is caller text, so the durable record keeps only the
  // digest the writer supplies alongside it.
  if (key === "flow") return REDACTED;
  if (FLOW_JOB_STRUCTURAL_KEYS.has(key)) return value;
  if (Array.isArray(value)) return value.map((item) => redactJobField(item, key, refs));
  if (value && typeof value === "object") {
    const out = {};
    for (const [childKey, child] of Object.entries(value)) out[childKey] = redactJobField(child, childKey, refs);
    return out;
  }
  return redactMetadata(value, key, refs);
}

// Printable keystrokes are the typed text; navigation keys and timing stay useful.
function redactRecordingEvent(value, key) {
  if (Array.isArray(value)) return value.map((item) => redactRecordingEvent(item, key));
  if (value && typeof value === "object") {
    const out = {};
    for (const [childKey, child] of Object.entries(value)) out[childKey] = redactRecordingEvent(child, childKey);
    return out;
  }
  if (value == null || !RECORDING_EVENT_PAYLOAD_KEYS.has(key)) return value;
  if (key === "key" && NAVIGATION_KEY_RE.test(String(value))) return value;
  return REDACTED;
}

function redactAuditRecord(record) {
  // Redaction follows who chose each value. Dragon chooses the closed audit
  // vocabulary below, so it stays readable even when a reason is long. Callers
  // choose skillId/confirmedBy, so those strings pass through W2 redaction.
  // Arbitrary page prose is never accepted into this permanent log.
  const safe = {};
  for (const key of AUDIT_VOCABULARY) {
    if (Object.prototype.hasOwnProperty.call(record, key)) safe[key] = record[key];
  }
  const refs = new Set();
  for (const key of ["skillId", "confirmedBy"]) {
    if (Object.prototype.hasOwnProperty.call(record, key)) safe[key] = redactMetadata(record[key], key, refs);
  }
  if (Object.prototype.hasOwnProperty.call(record, "messagePresent")) safe.messagePresent = Boolean(record.messagePresent);
  if (Object.prototype.hasOwnProperty.call(record, "messageLength")) {
    safe.messageLength = Math.max(0, Number(record.messageLength) || 0);
  }
  return safe;
}

function redactNetworkCapture(capture) {
  const refs = new Set();
  const out = {};
  for (const key of NETWORK_CAPTURE_KEYS) {
    if (Object.prototype.hasOwnProperty.call(capture, key)) out[key] = redactMetadata(capture[key], key, refs);
  }
  return out;
}

function redactBeforePersist(artifact, kind) {
  if (!artifact || typeof artifact !== "object") throw new TypeError("redactBeforePersist needs an object artifact");
  switch (kind) {
    case "skill-body": return normalizeForWrite(artifact);
    case "flow": return redactFlowRecord(artifact);
    case "flow-job": return redactJobField(artifact, null, new Set());
    case "recording-event": return redactRecordingEvent(artifact, null);
    case "audit": return redactAuditRecord(artifact);
    case "network-capture": return redactNetworkCapture(artifact);
    default: throw new Error("redactBeforePersist: unknown persistence kind " + kind);
  }
}

// ---- schema validate -------------------------------------------------------
const REQUIRED = ["id", "version", "scope", "trigger", "steps"];
function validate(sk) {
  for (const k of REQUIRED) if (sk[k] == null) return "missing " + k;
  if (!/^(global|org:.+|user:.+)$/.test(sk.scope)) return "scope must be global | org:<id> | user:<id>";
  const t = sk.trigger || {};
  if (!(t.urlGlob || t.domain || t.keywords)) return "trigger needs urlGlob/domain/keywords";
  if (!Array.isArray(sk.steps)) return "steps must be an array (do-grammar)";
  return null;
}
function skillDir(sk) {
  const domain = (sk.trigger.domain && sk.trigger.domain[0]) || "_";
  return containedPath(ROOT, sk.scope.replace(":", "_"), domain, sk.id);
}

function canonicalJson(value) {
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map((key) => JSON.stringify(key) + ":" + canonicalJson(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}
function sameSteps(a, b) { return canonicalJson(a || []) === canonicalJson(b || []); }
function writeFileAtomic(file, contents) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + ".tmp-" + process.pid + "-" + Math.random().toString(36).slice(2);
  fs.writeFileSync(tmp, contents);
  fs.renameSync(tmp, file);
}
function skillSaveConflict(message) {
  const error = new Error(message);
  error.code = "SKILL_SAVE_CONFLICT";
  error.retryable = true;
  return error;
}
function withSkillWriteLock(dir, work) {
  fs.mkdirSync(dir, { recursive: true });
  const lockDir = path.join(dir, ".save.lock");
  const deadline = Date.now() + SKILL_SAVE_LOCK_TIMEOUT_MS;
  while (true) {
    try {
      fs.mkdirSync(lockDir);
      break;
    } catch (error) {
      if (!error || error.code !== "EEXIST") throw error;
      if (Date.now() >= deadline) {
        throw skillSaveConflict("skill save is busy; retry without discarding the caller edit");
      }
      Atomics.wait(SKILL_SAVE_LOCK_WAIT, 0, 0, SKILL_SAVE_LOCK_RETRY_MS);
    }
  }
  try {
    return work();
  } finally {
    try { fs.rmdirSync(lockDir); }
    catch (error) { if (!error || error.code !== "ENOENT") throw error; }
  }
}
function existingSkillFile(id, preferredDir) {
  const preferred = path.join(preferredDir, "skill.json");
  if (fs.existsSync(preferred)) return preferred;
  const entry = getIndex().find((item) => item.id === id);
  if (!entry) return null;
  const indexed = path.join(ROOT, entry.path, "skill.json");
  return fs.existsSync(indexed) ? indexed : null;
}
function historyDirFor(dir) { return path.join(dir, "history"); }
function historyPathFor(dir, version) { return path.join(historyDirFor(dir), String(version) + ".json"); }
function preserveHistoryBody(dir, body) {
  const version = Number(body && body.version);
  if (!Number.isInteger(version) || version < 1) throw new Error("cannot preserve skill history without a valid version");
  const file = historyPathFor(dir, version);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const safeBody = normalizeForWrite(body);
  const serialized = JSON.stringify(safeBody, null, 2);
  try {
    fs.writeFileSync(file, serialized, { flag: "wx" });
    return file;
  } catch (error) {
    if (!error || error.code !== "EEXIST") throw error;
  }

  const prior = JSON.parse(fs.readFileSync(file, "utf8"));
  const safePrior = normalizeForWrite(prior);
  if (canonicalJson(safePrior) !== canonicalJson(safeBody)) {
    throw skillSaveConflict("skill history collision at version " + version);
  }
  // A history body created by the first W3 implementation may itself be raw.
  // Replace only that equivalent body with its redacted form.
  if (canonicalJson(prior) !== canonicalJson(safePrior)) {
    writeFileAtomic(file, JSON.stringify(safePrior, null, 2));
  }
  return file;
}

function skillMarkdown(sk) {
  const desc = (sk.description || sk.id).replace(/\n/g, " ");
  return `---\nname: ${sk.id}\ndescription: ${desc}\nscope: ${sk.scope}\nversion: ${sk.version}\nlicense: proprietary\n---\n\n# ${sk.id}\n\n${desc}\n\n- Trigger: \`${JSON.stringify(sk.trigger)}\`\n- Replay: Dragon \`do\`-grammar in \`skill.json\` (run via runSkill / bridge runSkill RPC).\n- Self-verify: \`assert\` steps must pass; successRate + lastVerified updated each run.\n`;
}
function writeSkillBundle(dir, sk) {
  writeFileAtomic(path.join(dir, "skill.json"), JSON.stringify(sk, null, 2));
  writeFileAtomic(path.join(dir, "SKILL.md"), skillMarkdown(sk));
}

// ---- save (SKILL.md + skill.json) + rebuild index --------------------------
function saveSkill(sk, options = {}) {
  sk = normalizeForWrite(sk);
  const err = validate(sk);
  if (err) throw new Error("invalid skill: " + err);
  const proposedDir = skillDir(sk);
  const locatedBeforeLock = existingSkillFile(sk.id, proposedDir);
  const dir = locatedBeforeLock ? path.dirname(locatedBeforeLock) : proposedDir;
  return withSkillWriteLock(dir, () => {
    // Re-read only after owning the lock. A concurrent writer may have advanced
    // the current version while this caller was waiting.
    const previousFile = existingSkillFile(sk.id, dir);
    if (previousFile) {
      const previous = JSON.parse(fs.readFileSync(previousFile, "utf8"));
      transitionSkill(sk, "preserve-terminal", { currentStatus: statusOnRead(previous), currentBody: previous });
      const previousVersion = Number.isInteger(Number(previous.version)) && Number(previous.version) > 0 ? Number(previous.version) : 1;
      if (!sameSteps(previous.steps, sk.steps) || options.forceVersion === true) {
        preserveHistoryBody(dir, previous);
        sk.version = previousVersion + 1;
      } else sk.version = previousVersion;
    }
    writeSkillBundle(dir, sk);
    buildIndex();
    return { saved: sk.id, dir, version: sk.version };
  });
}

// ---- index (light, always-loaded) ------------------------------------------
// Advisory only: this label helps choose a cautious default, but is not a
// security boundary. Native confirm/prompt dialogs remain the page-originated
// signal that a human decision is required.
function classifyRisk(steps) {
  return dangerCore.classifySteps(steps);
}
function indexEntry(sk, relativePath) {
  sk = hydrateSkill(sk);
  const safeSteps = redactSteps(sk.steps || [], sk.params).steps;
  const refs = new Set();
  const safeTrigger = redactMetadata(sk.trigger, "trigger", refs);
  const safeOneLine = redactMetadata((sk.description || sk.id).slice(0, 80), "description", refs);
  return {
    id: sk.id, scope: sk.scope, trigger: safeTrigger,
    oneLine: safeOneLine, ver: sk.version,
    successRate: sk.successRate || 0, runs: sk.runs || 0,
    lastVerified: sk.lastVerified || null, status: sk.status,
    risk: classifyRisk(safeSteps), flowSig: flowSig(safeSteps), path: relativePath,
  };
}
function buildIndex() {
  const entries = [];
  (function walk(d) {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name === "skill.json") {
        try {
          const sk = JSON.parse(fs.readFileSync(p, "utf8"));
          entries.push(indexEntry(sk, path.relative(ROOT, path.dirname(p))));
        } catch {}
      }
    }
  })(ROOT);
  fs.mkdirSync(ROOT, { recursive: true });
  writeFileAtomic(INDEX, JSON.stringify(entries));
  _index = entries;
  return entries.length;
}
let _index = null;
function enrichLegacyIndexEntry(entry) {
  if (entry && entry.status && entry.flowSig && entry.risk && Object.prototype.hasOwnProperty.call(entry, "lastVerified")) {
    return { ...entry, status: statusOnRead(entry) };
  }
  try {
    const sk = JSON.parse(fs.readFileSync(path.join(ROOT, entry.path, "skill.json"), "utf8"));
    return indexEntry(sk, entry.path);
  } catch { return entry; }
}
function loadIndex() {
  try { _index = JSON.parse(fs.readFileSync(INDEX, "utf8")).map(enrichLegacyIndexEntry); }
  catch { _index = []; }
  return _index;
}
function getIndex() { return _index || loadIndex(); }

// ---- retrieval (deterministic, 0-LLM) --------------------------------------
function globToRe(glob) { return new RegExp("^" + glob.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i"); }
function freshness(lastVerified) {
  if (!lastVerified) return 0;
  const ageDays = Math.max(0, (Date.now() - new Date(lastVerified).getTime()) / 86400000);
  if (!Number.isFinite(ageDays)) return 0;
  if (ageDays <= 30) return 1;
  if (ageDays <= 90) return 0.75;
  if (ageDays <= 180) return 0.5;
  if (ageDays <= 365) return 0.25;
  return 0;
}
function matchReason(entry, { url, keywords }) {
  const trigger = entry.trigger || {};
  if (url && asArray(trigger.urlGlob).some((glob) => globToRe(String(glob)).test(url))) return { reasonMatched: "urlGlob", specificity: 0.72 };
  if (url && asArray(trigger.domain).some((domain) => String(url).toLowerCase().includes(String(domain).toLowerCase()))) return { reasonMatched: "domain", specificity: 0.52 };
  if (keywords) {
    const wanted = asArray(keywords).map((word) => String(word).toLowerCase());
    if (asArray(trigger.keywords).some((keyword) => wanted.some((word) => String(keyword).toLowerCase().includes(word) || word.includes(String(keyword).toLowerCase())))) {
      return { reasonMatched: "keyword", specificity: 0.47 };
    }
  }
  return null;
}
function findSkills({ url, keywords, includeDrafts = false } = {}) {
  const out = [];
  for (const original of getIndex()) {
    const e = enrichLegacyIndexEntry(original);
    if (e.status === "quarantined" || e.status === "retired") continue;
    if (!includeDrafts && e.status === "draft") continue;
    const reason = matchReason(e, { url, keywords });
    if (!reason) continue;
    const success = Math.max(0, Math.min(1, Number(e.successRate) || 0));
    const confidence = Math.max(0, Math.min(1, reason.specificity + (success * 0.2) + (freshness(e.lastVerified) * 0.08)));
    // C4: stale stays VISIBLE and flagged — assisted, with a bounded reason — so a
    // human can still pick it. runMatch is what refuses to fire it unattended.
    const stale = e.status === "stale";
    out.push({ ...e, confidence: Math.round(confidence * 1000) / 1000, reasonMatched: reason.reasonMatched,
      risk: e.risk || "safe", stale, assisted: stale,
      staleReason: stale ? "verification-expired-after-" + STALE_AFTER_DAYS + "-days" : null });
  }
  return out.sort((a, b) => (b.confidence - a.confidence) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}
function loadSkill(id) {
  const e = getIndex().find((x) => x.id === id);
  if (!e) return null;
  try { return hydrateSkill(JSON.parse(fs.readFileSync(path.join(ROOT, e.path, "skill.json"), "utf8"))); }
  catch { return null; }
}

// ---- replay + self-verify (executor injected: exec(steps)->{results}) ------
function subst(value, params) {
  if (typeof value === "string") return value.replace(/\{\{([\w:.-]+)\}\}/g, (_, key) => params && params[key] != null ? String(params[key]) : "");
  if (Array.isArray(value)) return value.map((item) => subst(item, params));
  if (!value || typeof value !== "object") return value;
  const out = {}; for (const [key, child] of Object.entries(value)) out[key] = subst(child, params); return out;
}

function appendAudit(record) {
  const safe = redactBeforePersist(record, "audit");
  fs.mkdirSync(ROOT, { recursive: true });
  fs.appendFileSync(AUDIT, JSON.stringify(safe) + "\n", { encoding: "utf8", mode: 0o600 });
  return safe;
}

function auditDialogs(skillId, res, confirmedBy) {
  const dialogs = [];
  if (res && Array.isArray(res.dialogs)) dialogs.push(...res.dialogs);
  if (res && res.dialogHandled && typeof res.dialogHandled === "object") dialogs.push(res.dialogHandled);
  for (const dialog of dialogs) {
    const message = String(dialog && dialog.message || "");
    appendAudit({
      at: new Date().toISOString(), skillId, kind: "dialog",
      dialogType: String(dialog && (dialog.type || dialog.dialogType) || "unknown"),
      decision: String(dialog && (dialog.action || dialog.decision) || "unknown"),
      reason: "page-native-dialog", confirmedBy: confirmedBy || null,
      messagePresent: message.length > 0, messageLength: message.length,
    });
  }
}

async function runSkill(id, params, exec, options = {}) {
  const sk = loadSkill(id);
  if (!sk) throw new Error("skill not found: " + id);
  if (sk.status === "retired") throw new Error("skill is retired: " + id);
  if (sk.status === "quarantined") {
    return {
      ran: null, refused: id, pass: false, verified: false,
      runs: sk.runs || 0, successRate: sk.successRate || 0,
      lastVerified: sk.lastVerified || null, status: "quarantined",
      reason: "skill-quarantined", err: "skill is quarantined; promoteSkill is required: " + id,
      results: null,
    };
  }
  const steps = subst(sk.steps, params || {});
  // C3: the label describes the SUBSTITUTED sequence — a template that only turns
  // destructive through runtime params must not read as safe here either.
  const risk = classifyRisk(steps);
  const confirmedBy = typeof options.confirmedBy === "string" ? options.confirmedBy.trim() : "";
  if (risk === "destructive") {
    // C3: no string unlocks dispatch. The whole Skill is still delegated — the
    // per-step Lane-B gate decides — and the claim is recorded as attribution.
    appendAudit({ at: new Date().toISOString(), skillId: id, kind: "gate", dialogType: null,
      decision: dangerCore.enforcesHandoff() ? "gated" : "advisory",
      reason: dangerCore.enforcesHandoff() ? "dangerous-step-requires-manual-handoff; confirmedBy is attribution only"
        : "operator-selected-advisory; destructive label does not block dispatch",
      confirmedBy: confirmedBy || null });
  }
  // C1: the guard is an internal option carried to the Lane-B executor. Anchors,
  // when present, let the guard also reject a role change; without them the
  // baseline zero/ambiguous text guard still protects legacy skills.
  const replayGuard = { enabled: true,
    anchors: (sk.replayTrust && Array.isArray(sk.replayTrust.anchors)) ? sk.replayTrust.anchors : [] };
  // C3: derived here from the stored Skill, so a caller field can never forge it.
  const dangerGate = { v: 1, skillId: id, skillVersion: sk.version,
    confirmedBy: confirmedBy || null, resume: options.resume || null };
  let results = null, err = null, res = null;
  try {
    res = await exec(steps, { replayGuard, dangerGate });
    auditDialogs(id, res, confirmedBy);
    results = res && res.results;
  } catch (e) { err = e.message; }

  const outcome = classifyReplayOutcome(res, sk.steps, err);
  const at = new Date().toISOString();
  let pass = outcome === "unverifiable";  // an assert-less run passes mechanically but never verifies

  if (outcome === "full-guarded") {
    pass = true;
    const priorRuns = sk.runs || 0;
    sk.runs = priorRuns + 1;
    sk.successRate = Math.round((((sk.successRate || 0) * priorRuns) + 1) / sk.runs * 100) / 100;
    sk.lastVerified = at;
    transitionSkill(sk, "verification-pass", { at });
    delete sk.drift;                            // a clean replay retires the old drift evidence
    // Bootstrap bounded replay-trust metadata after one clean guarded success.
    // Only stepIndex/kind/role anchors are stored — never new page text/name;
    // the click text already lives in the saved step.
    const anchors = boundedAnchors(res && res.replayTrust && res.replayTrust.anchors);
    if (anchors.length) sk.replayTrust = { v: 1, anchoredAt: at, anchors };
    saveSkill(sk);
  } else if (outcome === "failed") {
    const priorRuns = sk.runs || 0;
    sk.runs = priorRuns + 1;
    sk.successRate = Math.round(((sk.successRate || 0) * priorRuns) / sk.runs * 100) / 100;
    transitionSkill(sk, "verification-failure", { at, results, err });
    saveSkill(sk);
  } else if (outcome === "drift") {
    sk.drift = boundedDriftEvidence(res, at);   // bounded evidence only
    transitionSkill(sk, "mark-stale", { at, reason: "replay-target-drift" });
    saveSkill(sk);                              // runs / successRate / failure streak unchanged
  }
  // "blocked" and "unverifiable": honest failure, no lifecycle or metric mutation.

  const out = {
    ran: id, pass, verified: outcome === "full-guarded",
    runs: sk.runs || 0, successRate: sk.successRate || 0,
    lastVerified: sk.lastVerified || null, status: statusOnRead(sk),
    err, results, verification: outcome,
    destructivePolicy: dangerCore.decisionForSteps(steps),
  };
  if (outcome === "drift") { out.code = "SKILL_STALE"; out.drift = sk.drift; }
  else if (res && res.code && outcome === "blocked") out.code = res.code;
  // A per-step handoff (B3 challenge or C3 danger) is not a verification outcome.
  // Carry the executor's handoff fields through so the caller can act on them.
  if (res && typeof res === "object") {
    for (const key of ["step", "evidence", "checkpoint", "completed"]) {
      if (res[key] !== undefined) out[key] = res[key];
    }
  }
  return out;
}

// ---- P5b auto-capture: decide WHEN to remember a flow as a skill -----------
// Trigger: verified success (assert steps passed) + non-trivial + not a dup.
// Repetition suggests; explicit remember:true saves. Detected secrets are references.
const TRACKER = path.join(ROOT, ".capture.json");
const readTracker = () => { try { return JSON.parse(fs.readFileSync(TRACKER, "utf8")); } catch { return {}; } };
const writeTracker = (t) => { try { fs.mkdirSync(ROOT, { recursive: true }); fs.writeFileSync(TRACKER, JSON.stringify(t)); } catch {} };
function normalizeSignaturePart(value) {
  return String(value == null ? "" : value)
    .trim().replace(/\s+/g, " ")
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<id>")
    .replace(/\d+/g, "<id>")
    .replace(/\{\{[^{}]+\}\}/g, "<param>")
    .toLowerCase();
}
function flowSig(steps) {
  steps = redactSteps(Array.isArray(steps) ? steps : []).steps;
  let host = "_"; let normalizedPath = "/";
  const navigation = steps.find((step) => step && (step.goto || step.navigate));
  if (navigation) {
    const raw = navigation.goto || navigation.navigate;
    try {
      const url = new URL(raw);
      host = String(url.hostname || "_").toLowerCase();
      normalizedPath = normalizeSignaturePart((url.pathname || "/").replace(/\/{2,}/g, "/").replace(/\/$/, "") || "/");
    } catch { normalizedPath = normalizeSignaturePart(raw) || "/"; }
  }
  const signatureSteps = steps.map((step) => {
    const rawOp = stepOp(step); const op = rawOp.toLowerCase();
    let target = stepTarget(step, rawOp);
    if (isValueOp(rawOp) && !target) target = "<value>";
    if (op === "goto" || op === "navigate") {
      try { target = new URL(step[rawOp]).pathname || "/"; } catch {}
    }
    return op + "(" + normalizeSignaturePart(target) + ")";
  });
  return host + "|" + normalizedPath + "|" + signatureSteps.join(">");
}

// ---- C4 behavior fingerprint ------------------------------------------------
// flowSig deliberately normalises {{param}} to <param>, so two skills that fill
// DIFFERENT fields can collide. The fingerprint is the second, behavioural half
// of merge identity: parameter NAMES + descriptor flags (never values), which
// steps are dangerous, what the skill asserts, and any bounded replay-anchor
// roles. Pure and computed on demand — never cached, never persisted.
function paramSchemaFingerprint(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return declaredParamNames(params).map(String).sort();
  }
  return Object.keys(params).sort().map((name) => {
    const descriptor = params[name] && typeof params[name] === "object" ? params[name] : {};
    const flags = [];
    if (descriptor.required === true) flags.push("required");
    if (descriptor.secret === true) flags.push("secret");
    return flags.length ? name + "!" + flags.join("+") : name;
  });
}
function anchorRoles(replayTrust) {
  const anchors = replayTrust && Array.isArray(replayTrust.anchors) ? replayTrust.anchors : [];
  return anchors
    .filter((anchor) => anchor && typeof anchor.role === "string" && anchor.role)
    .map((anchor) => (Number.isInteger(anchor.stepIndex) ? anchor.stepIndex : -1) + ":" + clip(anchor.role))
    .sort();
}
function behaviorFingerprint(skill) {
  const steps = Array.isArray(skill && skill.steps) ? skill.steps : [];
  return {
    v: 1,
    paramSchema: paramSchemaFingerprint(skill && skill.params),
    dangerousStepIndexes: steps.map((step, index) => dangerCore.stepIsDangerous(step) ? index : -1).filter((index) => index >= 0),
    asserts: steps
      .filter((step) => step && typeof step === "object" && Object.prototype.hasOwnProperty.call(step, "assert"))
      .map((step) => String(step.assert)),
    // Missing anchor data contributes the same deterministic empty component; no
    // page name or snapshot is invented to fill it.
    targetRoles: anchorRoles(skill && skill.replayTrust),
  };
}
// Roles only take part when BOTH sides actually carry anchor data (plan lock §5):
// one anchored and one unanchored skill must not read as divergent for that alone.
function fingerprintsMatch(a, b) {
  const roleAware = a.targetRoles.length > 0 && b.targetRoles.length > 0;
  const comparable = (fingerprint) => roleAware ? fingerprint : { ...fingerprint, targetRoles: [] };
  return canonicalJson(comparable(a)) === canonicalJson(comparable(b));
}
function fingerprintDiff(kept, candidate) {
  const diff = {};
  for (const key of Object.keys(kept)) {
    if (canonicalJson(kept[key]) !== canonicalJson(candidate[key])) diff[key] = { kept: kept[key], candidate: candidate[key] };
  }
  return diff;
}

function deriveSkill(steps, verified, params) {
  const g = steps.find((s) => s.goto || s.navigate); const url = g ? (g.goto || g.navigate) : "";
  const triggerUrl = stripUrlUserinfo(url);
  let host = "site"; try { const u = new URL(url); host = (u.hostname || u.pathname.split("/").pop() || "site").replace(/^www\./, ""); } catch {}
  return {
    id: "learned-" + host.split(".")[0] + "-" + Math.random().toString(36).slice(2, 6),
    version: 1, scope: "user:auto", description: "auto-learned flow on " + host,
    trigger: { urlGlob: [triggerUrl ? triggerUrl.replace(/[?#].*$/, "").replace(/\/$/, "") + "*" : "*"], domain: [host], keywords: [host.split(".")[0]] },
    steps, asserts: steps.filter((step) => step && Object.prototype.hasOwnProperty.call(step, "assert")).map((step) => step.assert),
    params: addDeclaredParams(undefined, params || []), provenance: "learned",
    successRate: verified ? 1 : 0, runs: verified ? 1 : 0, lastVerified: verified ? new Date().toISOString() : null,
  };
}
function existingSkillForSig(sig) {
  return getIndex().some((entry) => enrichLegacyIndexEntry(entry).flowSig === sig);
}
function maybeCapture(steps, doResult, opts = {}) {
  if (!Array.isArray(steps)) return null;
  const redacted = redactSteps(steps);
  const safeSteps = redacted.steps;
  const results = (doResult && doResult.results) || [];
  const asserts = results.filter((r) => r && r.step === "assert");
  const verified = hasAssertStep(safeSteps) && asserts.length > 0 && asserts.every((r) => r.ok !== false && r.value !== false);
  const nontrivial = safeSteps.length >= 2 && safeSteps.some((s) => s.goto || s.navigate) && safeSteps.some((s) => s.click || s.type || s.fill);
  if (!nontrivial) return { skipped: "trivial" };
  if (!verified && !opts.remember) return { skipped: "unverified" };             // only remember what self-verified
  const sig = flowSig(safeSteps); const t = readTracker(); t[sig] = (t[sig] || 0) + 1; writeTracker(t);
  if (existingSkillForSig(sig)) return { tracked: sig, count: t[sig], dedup: true };
  if (opts.remember !== true) {
    if (t[sig] >= 2) return { suggested: { sig, count: t[sig], reason: "repeated-flow" } };
    return { tracked: sig, count: t[sig] };
  }
  const sk = deriveSkill(safeSteps, verified, redacted.paramNames);
  // C3.3: a learned destructive flow is never an auto-replay candidate, however
  // clean the verification was. findSkills hides drafts; promoteSkill is the
  // only upgrade, and every step is still gated at dispatch after it.
  if (classifyRisk(safeSteps) === "destructive") transitionSkill(sk, "hold-draft");
  saveSkill(sk);
  delete t[sig]; writeTracker(t);
  return { captured: sk.id, provenance: "learned", verified };
}

// ---- management (view + delete, "like managing cookies") -------------------
function listDetailed() {
  return getIndex().map((e) => {
    const sk = loadSkill(e.id) || {};
    const status = sk.status || statusOnRead(sk);
    return { id: e.id, scope: e.scope, description: sk.description || e.oneLine, provenance: sk.provenance || "authored",
      successRate: sk.successRate || 0, runs: sk.runs || 0, lastVerified: sk.lastVerified || null,
      status, version: sk.version || e.ver || 1, consecutiveVerifiedFailures: sk.consecutiveVerifiedFailures || 0,
      failureEvidence: sk.lastVerificationFailure || null, trigger: e.trigger, stepCount: (sk.steps || []).length };
  });
}
function skillFileById(id) {
  const entry = getIndex().find((item) => item.id === id);
  if (!entry) return null;
  const file = path.join(ROOT, entry.path, "skill.json");
  return fs.existsSync(file) ? file : null;
}
function versionSummary(body, current, file) {
  let savedAt = null;
  try { savedAt = fs.statSync(file).mtime.toISOString(); } catch {}
  return {
    version: Number(body.version), current, status: statusOnRead(body), savedAt,
    stepCount: Array.isArray(body.steps) ? body.steps.length : 0,
  };
}
function listVersions(id) {
  const currentFile = skillFileById(id);
  if (!currentFile) return [];
  const dir = path.dirname(currentFile);
  const current = JSON.parse(fs.readFileSync(currentFile, "utf8"));
  const versions = [];
  const historyDir = historyDirFor(dir);
  if (fs.existsSync(historyDir)) {
    for (const name of fs.readdirSync(historyDir)) {
      if (!/^\d+\.json$/.test(name)) continue;
      const file = path.join(historyDir, name);
      try { versions.push(versionSummary(JSON.parse(fs.readFileSync(file, "utf8")), false, file)); } catch {}
    }
  }
  versions.push(versionSummary(current, true, currentFile));
  return versions.sort((a, b) => a.version - b.version);
}
function loadVersionBody(id, version) {
  const currentFile = skillFileById(id);
  if (!currentFile) return null;
  const current = JSON.parse(fs.readFileSync(currentFile, "utf8"));
  if (Number(current.version) === version) return current;
  const historical = historyPathFor(path.dirname(currentFile), version);
  if (!fs.existsSync(historical)) return null;
  try { return JSON.parse(fs.readFileSync(historical, "utf8")); } catch { return null; }
}
function rollbackSkill(id, toVersion) {
  const version = Number(toVersion);
  const current = loadSkill(id);
  if (!current) return { ok: false, reason: "skill-not-found", id };
  if (!Number.isInteger(version) || version < 1) return { ok: false, reason: "invalid-version", id, toVersion };
  const target = loadVersionBody(id, version);
  if (!target) return { ok: false, reason: "version-not-found", id, toVersion: version, available: listVersions(id).map((item) => item.version) };
  const fromVersion = Number(current.version);
  const result = saveSkill({ ...target, id }, { forceVersion: true });
  return { ok: true, id, fromVersion, restoredVersion: version, version: result.version };
}
function exportSkill(id) {
  const currentFile = skillFileById(id);
  if (!currentFile) return null;
  const current = normalizeForWrite(JSON.parse(fs.readFileSync(currentFile, "utf8")));
  const versions = [];
  const byVersion = new Map();
  const historyDir = historyDirFor(path.dirname(currentFile));
  if (fs.existsSync(historyDir)) {
    for (const name of fs.readdirSync(historyDir)) {
      if (!/^\d+\.json$/.test(name)) continue;
      try {
        const body = normalizeForWrite(JSON.parse(fs.readFileSync(path.join(historyDir, name), "utf8")));
        byVersion.set(Number(body.version), body);
      } catch {}
    }
  }
  byVersion.set(Number(current.version), current);
  for (const version of [...byVersion.keys()].sort((a, b) => a - b)) versions.push(clone(byVersion.get(version)));
  return { id: current.id, skill: clone(current), versions, exportedAt: new Date().toISOString() };
}
function importSkill(bundle, options = {}) {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle) || !bundle.skill || typeof bundle.skill !== "object") {
    throw new Error("invalid skill bundle: skill required");
  }
  if (bundle.id != null && bundle.id !== bundle.skill.id) throw new Error("invalid skill bundle: id mismatch");
  const id = bundle.skill.id;
  const scope = options.scope == null ? bundle.skill.scope : options.scope;
  const normalizeImported = (body) => {
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("invalid skill bundle: version body required");
    if (body.id !== id) throw new Error("invalid skill bundle: version id mismatch");
    const safe = normalizeForWrite({ ...body, scope });
    const err = validate(safe);
    if (err) throw new Error("invalid imported skill: " + err);
    skillDir(safe); // SEC containment applies to every untrusted imported body.
    return safe;
  };
  const current = normalizeImported(bundle.skill);
  const targetDir = skillDir(current);
  if (existingSkillFile(id, targetDir) || fs.existsSync(targetDir)) throw new Error("skill already exists: " + id);

  const byVersion = new Map();
  for (const raw of Array.isArray(bundle.versions) ? bundle.versions : []) {
    const body = normalizeImported(raw);
    const version = Number(body.version);
    const prior = byVersion.get(version);
    if (prior && canonicalJson(prior) !== canonicalJson(body)) throw new Error("skill bundle has conflicting version " + version);
    byVersion.set(version, body);
  }
  const currentVersion = Number(current.version);
  const bundledCurrent = byVersion.get(currentVersion);
  if (bundledCurrent && canonicalJson(bundledCurrent) !== canonicalJson(current)) {
    throw new Error("skill bundle current body conflicts with version " + currentVersion);
  }
  byVersion.set(currentVersion, current);
  if ([...byVersion.keys()].some((version) => version > currentVersion)) {
    throw new Error("skill bundle contains a version newer than its current body");
  }

  let ownsTarget = false;
  try {
    return withSkillWriteLock(targetDir, () => {
      if (fs.existsSync(path.join(targetDir, "skill.json"))) throw new Error("skill already exists: " + id);
      ownsTarget = true;
      for (const version of [...byVersion.keys()].sort((a, b) => a - b)) {
        if (version !== currentVersion) preserveHistoryBody(targetDir, byVersion.get(version));
      }
      writeSkillBundle(targetDir, current);
      buildIndex();
      return { imported: id, dir: targetDir, version: currentVersion, versions: byVersion.size };
    });
  } catch (error) {
    if (ownsTarget) { try { fs.rmSync(targetDir, { recursive: true, force: true }); } catch {} }
    try { buildIndex(); } catch {}
    throw error;
  }
}
function promoteSkill(id) {
  const sk = loadSkill(id);
  if (!sk) return { promoted: false, reason: "not-found" };
  if (sk.status === "retired") return { promoted: false, reason: "retired-terminal" };
  if (!hasAssertStep(sk.steps)) return { promoted: false, reason: "no-assert" };
  if ((sk.runs || 0) < 1 || !sk.lastVerified) return { promoted: false, reason: "never-verified" };
  transitionSkill(sk, "promote", { at: new Date().toISOString() });
  saveSkill(sk);
  return { promoted: true, id, status: (loadSkill(id) || sk).status };
}
function retireSkill(id, reason) {
  const sk = loadSkill(id);
  if (!sk) return { retired: false, reason: "not-found" };
  transitionSkill(sk, "retire", { at: new Date().toISOString(), reason });
  saveSkill(sk);
  return { retired: true, id, status: "retired", retiredAt: sk.retiredAt };
}
// ---- C4 PII scan (deterministic, best-effort) -------------------------------
// Anchored free-text patterns on top of the existing sensitive-key vocabulary.
// Best-effort by construction: a clean scan is NOT a PII-free guarantee, which is
// why human approvedBy attribution stays required on top of it.
const PII_TEXT_PATTERNS = [
  { type: "email", re: /(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])/ },
  { type: "ssn", re: /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/ },
  { type: "phone", re: /(?<![\w.])(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?![\w.])/ },
  { type: "iban", re: /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){3,7}(?: ?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])/ },
];
const PII_CARD_CANDIDATE_RE = /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/g;
const PII_PLACEHOLDER_RE = /\{\{[^{}]*\}\}/g;

function scanPiiText(text, location, hits) {
  // A reference is the ABSENCE of a raw value — strip placeholders before matching.
  const cleaned = String(text).replace(SECRET_REF_RE, " ").replace(PII_PLACEHOLDER_RE, " ");
  for (const { type, re } of PII_TEXT_PATTERNS) {
    if (re.test(cleaned)) hits.push({ type, location });
  }
  PII_CARD_CANDIDATE_RE.lastIndex = 0;
  let candidate;
  while ((candidate = PII_CARD_CANDIDATE_RE.exec(cleaned)) !== null) {
    if (luhnPlausible(candidate[0])) { hits.push({ type: "payment-card", location }); break; }
  }
}
function isRawSensitiveValue(key, value) {
  if (!SENSITIVE_FIELD_RE.test(String(key))) return false;
  const text = String(value).trim();
  if (!text || text === REDACTED) return false;
  return !/^\{\{[^{}]*\}\}$/.test(text);
}
function skillPiiScan(body) {
  const hits = [];
  const visit = (value, location) => {
    if (typeof value === "string") { scanPiiText(value, location, hits); return; }
    if (Array.isArray(value)) { value.forEach((item, index) => visit(item, location + "[" + index + "]")); return; }
    if (!value || typeof value !== "object") return;
    for (const [key, child] of Object.entries(value)) {
      const childLocation = location + "." + key;
      if (typeof child === "string" && isRawSensitiveValue(key, child)) hits.push({ type: "sensitive-key", location: childLocation });
      visit(child, childLocation);
    }
  };
  visit(body, "$");
  return { hasPii: hits.length > 0, hits };
}
function skillPiiTypes(scan) {
  return [...new Set(scan.hits.map((hit) => hit.type))].sort();
}

function scopePromotionEligible(sk) {
  return !!sk && sk.provenance === "learned" && /^user:/.test(sk.scope) &&
    (sk.successRate || 0) >= 0.8 && (sk.runs || 0) >= 3;
}
function errorReason(error, fallback) {
  if (!error) return fallback;
  const message = String(error.message || error);
  return error.code ? String(error.code) + ": " + message : message;
}
function promoteScope(id, { approvedBy } = {}) {
  const approver = typeof approvedBy === "string" ? approvedBy.trim() : "";
  if (!approver) return { promoted: false, reason: "no-approver" };
  const sk = loadSkill(id);
  if (!sk) return { promoted: false, reason: "not-found" };
  if (!scopePromotionEligible(sk)) return { promoted: false, reason: "not-eligible" };
  // C4: widening scope to machine-wide is the one-way step. A body that still
  // carries raw personal data never takes it, however clean its metrics are.
  const scan = skillPiiScan(sk);
  if (scan.hasPii) {
    return { promoted: false, code: "PROMOTE_BLOCKED_PII", reason: "pii-detected-in-skill-body",
      types: skillPiiTypes(scan) };
  }

  const fromScope = sk.scope;
  const toScope = "global";
  const at = new Date().toISOString();
  const currentFile = skillFileById(id);
  if (!currentFile) return { promoted: false, reason: "not-found" };
  const sourceDir = containedPath(ROOT, path.relative(ROOT, path.dirname(currentFile)));
  const promoted = normalizeForWrite({
    ...sk,
    scope: toScope,
    scopePromotion: { fromScope, toScope, approvedBy: approver, at },
  });
  const err = validate(promoted);
  if (err) return { promoted: false, reason: "invalid-skill: " + err };
  const targetDir = skillDir(promoted);
  if (fs.existsSync(targetDir)) return { promoted: false, reason: "target-exists" };

  fs.mkdirSync(path.dirname(targetDir), { recursive: true });
  try {
    fs.renameSync(sourceDir, targetDir);
  } catch (error) {
    buildIndex();
    return { promoted: false, reason: errorReason(error, "scope move failed") };
  }
  try {
    saveSkill(promoted);
  } catch (error) {
    try { fs.renameSync(targetDir, sourceDir); } catch {}
    try { buildIndex(); } catch {}
    return { promoted: false, reason: errorReason(error, "scope save failed") };
  }
  return { promoted: true, id, scope: toScope, scopePromotion: { fromScope, toScope, approvedBy: approver, at } };
}
function deleteSkill(id) {
  const e = getIndex().find((x) => x.id === id);
  if (!e) return { deleted: false, reason: "not found" };
  const dir = containedPath(ROOT, e.path);
  let removalError = null;
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch (error) { removalError = error; }
  buildIndex();
  if (fs.existsSync(dir)) return { deleted: false, id, reason: errorReason(removalError, "bundle still exists after removal") };
  return { deleted: true, id };
}
function clearLearned() {
  let n = 0;
  for (const e of getIndex().slice()) {
    const sk = loadSkill(e.id);
    if (sk && sk.provenance === "learned" && deleteSkill(e.id).deleted) n++;
  }
  return { cleared: n };
}

// ---- auto-replay: retrieve best matching skill for a URL and replay it ------
async function runMatch(queryOrUrl, paramsOrExec, maybeExec, maybeOptions) {
  const query = queryOrUrl && typeof queryOrUrl === "object" ? queryOrUrl : { url: queryOrUrl };
  const exec = typeof paramsOrExec === "function" ? paramsOrExec : maybeExec;
  const params = typeof paramsOrExec === "function" ? (query.params || {}) : (paramsOrExec || query.params || {});
  const options = typeof paramsOrExec === "function" ? (maybeExec || {}) : (maybeOptions || {});
  // C5 rollback kill-switch: DRAGON_RUNMATCH_HANDOFF_ALL=1 disables auto-replay
  // entirely without shipping a new build. Nothing is dispatched, so ranking may
  // also surface the drafts a human is still allowed to pick manually.
  const handoffAll = process.env.DRAGON_RUNMATCH_HANDOFF_ALL === "1";
  const ranked = findSkills({ url: query.url, keywords: query.keywords, includeDrafts: handoffAll });
  if (!ranked.length) return { matched: null };
  // C1 remains the stricter truth even during rollback: a stale top match must be
  // re-verified before it can be offered as a manual pick. The kill-switch disables
  // execution; it does not turn stale evidence into a healthy candidate.
  if (ranked[0].stale) {
    return { matched: ranked[0].id, ran: null, ambiguous: true, code: "SKILL_STALE", status: "stale",
      reason: "stale-skill-requires-explicit-reverify", candidates: ranked };
  }
  // Every match becomes a manual handoff: the pick is reported so a human can run
  // it, and the executor — and therefore Lane B input — is never reached.
  if (handoffAll) {
    return { matched: ranked[0].id, ran: null, completed: false, handoffAll: true,
      code: "RUNMATCH_HANDOFF_ALL", status: ranked[0].status,
      reason: "auto-replay-disabled-handoff-all", candidates: ranked };
  }
  // Confidence and the close-second gap are measured over non-stale candidates
  // only: a skill that can never be auto-run must not veto the one that can.
  const usable = ranked.filter((candidate) => !candidate.stale);
  const belowThreshold = usable[0].confidence < 0.75;
  const closeSecond = usable.length > 1 && (usable[0].confidence - usable[1].confidence) <= 0.08;
  if (belowThreshold || closeSecond) return { ambiguous: true, candidates: ranked };
  const r = await runSkill(usable[0].id, params, exec, options);
  return { matched: usable[0].id, ...r };
}

// ---- C4 archive plane: reversible removal, never destruction -----------------
// Everything from here to storageInfo() is the unattended-consolidation path. It
// MOVES bundles between two planes and never deletes one: no deleteSkill, no
// rmSync/unlinkSync/rmdirSync, no TTL sweep. Restore stays possible forever.
function archiveEntryDir(id) { return containedPath(ARCHIVE_ROOT, id); }
function archiveBundleDir(id) { return path.join(archiveEntryDir(id), "bundle"); }
function archiveRecordPath(id) { return path.join(archiveEntryDir(id), "archive.json"); }
function readArchiveRecord(id) {
  try { return JSON.parse(fs.readFileSync(archiveRecordPath(id), "utf8")); } catch { return null; }
}
function archiveAgeDays(archivedAt, now) {
  const at = new Date(archivedAt).getTime();
  if (!Number.isFinite(at)) return Infinity;
  return Math.max(0, (now - at) / 86400000);
}
function archiveDisplayState(archivedAt, now = Date.now()) {
  return archiveAgeDays(archivedAt, now) > ARCHIVE_HOT_WINDOW_DAYS ? "archived" : "tombstone";
}
function archiveSkill(id, reason) {
  const entry = getIndex().find((item) => item.id === id);
  const body = entry && loadSkill(id);
  if (!body) return { archived: false, code: "ARCHIVE_NOT_FOUND", id };
  if (fs.existsSync(archiveBundleDir(id))) return { archived: false, code: "ARCHIVE_CONFLICT", id };
  const archivedAt = new Date().toISOString();
  try {
    fs.mkdirSync(archiveEntryDir(id), { recursive: true });
  } catch (error) {
    return { archived: false, code: "ARCHIVE_SETUP_FAILED", id, reason: errorReason(error, "archive setup failed") };
  }
  // Persist the record before moving the bundle: if the rename fails, the live
  // bundle stays indexed and a subsequent retry can overwrite this record and
  // succeed. listArchived ignores records with no accompanying bundle.
  try {
    writeFileAtomic(archiveRecordPath(id), JSON.stringify({
      v: 1, id, archivedAt, reason, status: body.status, scope: body.scope,
      fromPath: entry.path, flowSig: entry.flowSig,
    }, null, 2));
  } catch (error) {
    return { archived: false, code: "ARCHIVE_RECORD_FAILED", id, reason: errorReason(error, "archive record write failed") };
  }
  try {
    // A rename keeps skill.json, SKILL.md and history/ intact as one bundle. If it
    // cannot move, the skill stays where it is — the record above is the durable
    // breadcrumb that lets a retry complete without a hard-delete.
    fs.renameSync(containedPath(ROOT, entry.path), archiveBundleDir(id));
  } catch (error) {
    return { archived: false, code: "ARCHIVE_MOVE_FAILED", id, reason: errorReason(error, "archive move failed") };
  }
  buildIndex();
  return { archived: true, id, archivedAt, state: "tombstone" };
}
function listArchived(options = {}) {
  const now = Date.now();
  const includeArchived = options.includeArchived === true;
  const sinceDays = Number.isFinite(Number(options.sinceDays)) ? Number(options.sinceDays) : null;
  let names = [];
  try { names = fs.readdirSync(ARCHIVE_ROOT, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name); }
  catch { return []; }
  const out = [];
  for (const name of names.sort()) {
    const record = readArchiveRecord(name);
    if (!record || record.restoredAt) continue;
    if (!fs.existsSync(archiveBundleDir(name))) continue;
    const state = archiveDisplayState(record.archivedAt, now);
    if (state === "archived" && !includeArchived) continue;
    if (sinceDays != null && archiveAgeDays(record.archivedAt, now) > sinceDays) continue;
    out.push({ id: record.id, state, archivedAt: record.archivedAt, reason: record.reason,
      status: record.status, scope: record.scope, restorable: true });
  }
  return out;
}
// A restore must never silently overwrite live memory: same id, or same flow with
// the same behaviour, means a human has to resolve it first.
function restoreConflicts(body) {
  if (loadSkill(body.id)) return true;
  const fingerprint = behaviorFingerprint(body);
  const sig = flowSig(body.steps || []);
  return getIndex().some((entry) => {
    if (entry.flowSig !== sig) return false;
    const live = loadSkill(entry.id);
    return !!live && fingerprintsMatch(behaviorFingerprint(live), fingerprint);
  });
}
function restoreSkill(id, options = {}) {
  const skillId = typeof id === "string" ? id.trim() : "";
  const reason = typeof options.reason === "string" ? options.reason.trim() : "";
  const restoredBy = typeof options.restoredBy === "string" ? options.restoredBy.trim() : "";
  // Attribution, not authentication — but it is still required, and fail-closed.
  if (!skillId || !reason || !restoredBy) return { ok: false, code: "RESTORE_INVALID_ATTRIBUTION", id: skillId };
  const record = readArchiveRecord(skillId);
  if (!record || record.restoredAt) return { ok: false, code: "RESTORE_NOT_FOUND", id: skillId };
  let body = null;
  try { body = hydrateSkill(JSON.parse(fs.readFileSync(path.join(archiveBundleDir(skillId), "skill.json"), "utf8"))); }
  catch { return { ok: false, code: "RESTORE_NOT_FOUND", id: skillId }; }
  const targetDir = containedPath(ROOT, record.fromPath);
  if (fs.existsSync(targetDir) || restoreConflicts(body)) return { ok: false, code: "RESTORE_CONFLICT", id: skillId };

  const fromState = archiveDisplayState(record.archivedAt, Date.now());
  const ts = new Date().toISOString();
  fs.mkdirSync(path.dirname(targetDir), { recursive: true });
  fs.renameSync(archiveBundleDir(skillId), targetDir);
  // The record survives the restore only as a spent marker: `restoredAt` is machine-owned,
  // so caller attribution (reason / restoredBy) is answered to the caller and never persisted.
  writeFileAtomic(archiveRecordPath(skillId), JSON.stringify({ ...record, restoredAt: ts }, null, 2));
  buildIndex();
  // The bundle is written back verbatim: a pruned stale skill comes back STALE and
  // still owes C1 its guarded re-verification before it can be auto-run.
  return { ok: true, id: skillId, restored: true, fromState, skill: loadSkill(skillId), restoredBy, ts };
}

// ---- dream consolidation for skills: merge dups / prune stale / suggest scope
function consolidationStrength(a, b) {
  return (b.successRate || 0) - (a.successRate || 0) || (b.runs || 0) - (a.runs || 0) ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}
// Same flowSig is not enough to merge. Split a flow group into behaviour clusters;
// the first cluster (strongest member) wins, every other cluster is divergent.
function behaviorClusters(group) {
  const clusters = [];
  for (const sk of group) {
    const fingerprint = behaviorFingerprint(sk);
    const cluster = clusters.find((item) => fingerprintsMatch(item.fingerprint, fingerprint));
    if (cluster) cluster.members.push(sk);
    else clusters.push({ fingerprint, members: [sk] });
  }
  return clusters;
}
function consolidateSkills(opts = {}) {
  const staleDays = opts.staleDays || 30;
  const now = Date.now();
  // Only active|stale are considered. draft / quarantined / retired never enter a
  // group, never win a merge, and are never pruned.
  const considered = getIndex().slice()
    .map((entry) => loadSkill(entry.id))
    .filter((sk) => sk && (sk.status === "active" || sk.status === "stale"));

  let merged = 0;
  const divergent = [];
  const archived = new Set();
  const groups = new Map();
  for (const sk of considered) {
    const sig = flowSig(sk.steps || []);
    if (!groups.has(sig)) groups.set(sig, []);
    groups.get(sig).push(sk);
  }
  for (const [sig, group] of groups) {
    if (group.length < 2) continue;
    group.sort(consolidationStrength);
    const clusters = behaviorClusters(group);
    const winner = clusters[0];
    for (const loser of winner.members.slice(1)) {
      // A stale duplicate is handed to the prune rules instead, which carry their
      // own provenance / success / danger safeguards. Merge only retires an active one.
      if (loser.status !== "active") continue;
      if (archiveSkill(loser.id, "merge-loser-of:" + winner.members[0].id).archived) { merged++; archived.add(loser.id); }
    }
    for (const cluster of clusters.slice(1)) {
      for (const other of cluster.members) {
        divergent.push({ code: "MERGE_BEHAVIOR_DIVERGENT", flowSig: sig, id: other.id,
          kept: winner.members[0].id, fingerprintDiff: fingerprintDiff(winner.fingerprint, cluster.fingerprint) });
      }
    }
  }

  // Prune is deliberately narrow: stale AND low-success AND auto-learned AND not
  // destructive. Anything a human authored, or that still works, or that could
  // destroy something on replay, stays put.
  let pruned = 0;
  for (const sk of considered) {
    if (archived.has(sk.id)) continue;
    if (sk.status !== "stale" || sk.provenance !== "learned") continue;
    if ((sk.successRate || 0) >= 0.5) continue;
    if (classifyRisk(sk.steps) === "destructive") continue;
    const ageDays = sk.lastVerified ? (now - new Date(sk.lastVerified).getTime()) / 86400000 : Infinity;
    if (ageDays <= staleDays) continue;
    if (archiveSkill(sk.id, "prune-stale-low-success").archived) { pruned++; archived.add(sk.id); }
  }

  // Suggest proven user-learned -> global. Only promoteScope can move it.
  const suggestions = [];
  for (const e of getIndex().slice()) {
    const sk = loadSkill(e.id);
    if (!sk || !scopePromotionEligible(sk)) continue;
    // Never invite a human to widen the scope of a body that still holds raw PII.
    if (skillPiiScan(sk).hasPii) continue;
    suggestions.push({
      id: sk.id, fromScope: sk.scope, toScope: "global",
      successRate: sk.successRate || 0, runs: sk.runs || 0,
      reason: "learned skill meets the successRate >= 0.8 and runs >= 3 promotion threshold",
    });
  }
  return { merged, pruned, divergent, suggestions, total: getIndex().length };
}

function storageInfo(resolved = {}) {
  const flows = resolved.flows || process.env.DRAGON_FLOWS_DIR || path.join(os.homedir(), ".dragon-browser", "flows");
  const jobs = resolved.jobs || process.env.DRAGON_JOBS_DIR || path.join(path.dirname(flows), "jobs");
  const recordings = resolved.recordings || process.env.DRAGON_REC_DIR || path.join(os.homedir(), ".dragon-browser", "recordings");
  const skills = resolved.skills || ROOT;
  const laneB = resolved.laneB || path.join(os.homedir(), ".dragon", "lane-b");
  const skillArchive = resolved.skillArchive || ARCHIVE_ROOT;
  return { planes: [
    { plane: "skills", root: path.resolve(skills), envVar: "DRAGON_SKILLS_DIR", holds: "skill bundles, index, capture tracker, and version history" },
    { plane: "skillArchive", root: path.resolve(skillArchive), envVar: "DRAGON_SKILLS_ARCHIVE_DIR", holds: "archived skill bundles (tombstone/archived) kept out of the index and restorable; never auto-deleted" },
    { plane: "flows", root: path.resolve(flows), envVar: "DRAGON_FLOWS_DIR", holds: "named flow JSON" },
    { plane: "jobs", root: path.resolve(jobs), envVar: "DRAGON_JOBS_DIR", holds: "durable flow job JSON" },
    { plane: "recordings", root: path.resolve(recordings), envVar: "DRAGON_REC_DIR", holds: "recording frames, events, frame manifests, and MP4 output" },
    { plane: "laneB", root: path.resolve(laneB), envVar: null, holds: "bridge-owned Chrome profile and audit log" },
  ] };
}

module.exports = {
  validate, saveSkill, buildIndex, loadIndex, getIndex, findSkills, loadSkill, runSkill, runMatch, maybeCapture,
  flowSig, redactSteps, redactMetadata, redactBeforePersist, classifyRisk, appendAudit, listDetailed, listVersions, rollbackSkill, exportSkill, importSkill,
  promoteSkill, promoteScope, retireSkill, deleteSkill, clearLearned, consolidateSkills, storageInfo,
  behaviorFingerprint, skillPiiScan, archiveDisplayState, listArchived, restoreSkill,
  transitionSkill, SKILL_STATUSES, STALE_AFTER_DAYS, ARCHIVE_HOT_WINDOW_DAYS, QUARANTINE_AFTER_CONSECUTIVE_FAILURES,
  ROOT, INDEX, AUDIT, ARCHIVE_ROOT,
};
