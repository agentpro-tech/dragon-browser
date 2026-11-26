// Dragon Browser — C3 dangerous-step core (pure helpers + handoff identity).
// ----------------------------------------------------------------------------
// Shared text/URL heuristics label saved Skills and substituted steps.
// Manual policy enforces a per-step handoff; operator-selected advisory policy
// retains the label as information without blocking dispatch or changing lanes.
// Zero-dep, CommonJS.
// ----------------------------------------------------------------------------
const crypto = require("node:crypto");

// Operator choice is fixed at process startup; RPC fields cannot change it.
const destructivePolicy = process.env.DRAGON_DESTRUCTIVE_POLICY === "advisory" ? "advisory" : "manual";
const enforcesHandoff = () => destructivePolicy === "manual";

const normalize = (value) => String(value == null ? "" : value)
  .normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/đ/g, "d").replace(/\s+/g, " ").trim();

// A selector is machinery, not a human label: "submit" inside `#submit-search`
// must not read as a destructive control (W6 D1).
const selectorLike = (value) => {
  const text = String(value || "").trim();
  return /^[.#\[]/.test(text) || /[.#\[\]>+~=:]/.test(text);
};

// Named read-only controls whose words overlap the destructive vocabulary.
// Anchored, so "Remove filter and delete account" is still destructive.
const SAFE_LABELS = [
  /^(remove|clear) (all )?(filters?|sorting|selection|highlights?)$/,
  /^(submit|cancel|clear) search$/,
  /^(view|show) (payment|purchase|transfer|charge) (history|details)$/,
  /^(open|view) (checkout|purchase orders?|transfer history)$/,
  /^(xoa|huy)( bo)? (bo loc|tim kiem|lua chon)$/,
  /^huy (chinh sua|nhap lieu)$/,
  /^chuyen (tab|trang|che do xem)$/,
];
const DESTRUCTIVE_WORD =
  /(^|[^a-z0-9])(delete|remove|pays?|purchase|checkout|charge|submit|transfer|sends?|erase|xoa|huy|chuyen|gui)([^a-z0-9]|$)/;
const DESTRUCTIVE_PHRASE = /(^|[^a-z0-9])(thanh[\s_-]+toan|cancel order)([^a-z0-9]|$)/;
const DANGER_AFFORDANCE = /(^|[^a-z0-9])(danger|destructive)([^a-z0-9]|$)/;
// A click that only completes a dangerous action a human just performed.
const CONFIRMATION_LABEL = /^(ok|okay|confirm|yes|continue|dong y)$/;
// Path segments that make a navigation a money context. Matched per whole
// segment, so `/checkout/pay` counts and `/payment/history` does not.
const MONEY_PATH_SEGMENTS = new Set(["pay", "checkout", "transfer", "purchase", "charge"]);
const WRITE_KEYS = ["click", "clickSelector", "type", "fill", "submit", "setValue", "clickVision", "raw"];
const NESTED_KEYS = ["steps", "then", "else"];

const dangerAffordance = (value) => DANGER_AFFORDANCE.test(normalize(value));

function dangerousLabel(value) {
  const text = normalize(value);
  if (!text) return false;
  if (SAFE_LABELS.some((pattern) => pattern.test(text))) return false;
  return DESTRUCTIVE_WORD.test(text) || DESTRUCTIVE_PHRASE.test(text);
}

// One step, judged on its own payload. Nested branches are deliberately NOT
// followed here: the executor treats nested danger as a separate, non-resumable
// outcome and needs to tell the two apart.
function stepIsDangerous(step) {
  if (!step || typeof step !== "object") return false;
  const click = step.click;
  if (typeof click === "string") {
    if (dangerAffordance(click)) return true;
    if (!selectorLike(click) && dangerousLabel(click)) return true;
  } else if (click && typeof click === "object") {
    if (dangerAffordance(click.selector)) return true;
    if (typeof click.text === "string" && dangerousLabel(click.text)) return true;
  }
  if (dangerAffordance(step.clickSelector)) return true;
  // 1.6.11 raw trusted input: an event aimed at a danger affordance is that affordance's click.
  if (Array.isArray(step.raw) && step.raw.some((ev) => ev && typeof ev === "object" &&
    (dangerAffordance(ev.selector) || (ev.wheel && typeof ev.wheel === "object" && dangerAffordance(ev.wheel.selector))))) return true;
  if (step.menuSelect && typeof step.menuSelect === "object") {
    const item = step.menuSelect.item;
    if (item && typeof item === "object" && dangerousLabel(item.text)) return true;
    if (typeof item === "string" && dangerousLabel(item)) return true;
  }
  return false;
}

const nestedBranches = (step) => (step && typeof step === "object")
  ? NESTED_KEYS.map((key) => step[key]).filter(Array.isArray) : [];
const hasNestedSteps = (step) => nestedBranches(step).length > 0;
function nestedDanger(step) {
  return nestedBranches(step).some((branch) => classifySteps(branch) === "destructive");
}

function isMoneyNavigation(step) {
  if (!step || typeof step !== "object") return false;
  const raw = step.goto || step.navigate;
  if (typeof raw !== "string") return false;
  let pathname;
  try { pathname = new URL(raw).pathname; } catch { pathname = raw; }
  return normalize(pathname).split("/").filter(Boolean).some((segment) => MONEY_PATH_SEGMENTS.has(segment));
}
function nestedMoneyNavigation(step) {
  return nestedBranches(step).some((branch) =>
    branch.some((child) => isMoneyNavigation(child) || nestedMoneyNavigation(child)));
}

const isWriteAction = (step) => !!step && typeof step === "object" &&
  WRITE_KEYS.some((key) => step[key] != null);
function nestedWrite(step) {
  return nestedBranches(step).some((branch) =>
    branch.some((child) => isWriteAction(child) || nestedWrite(child)));
}

// Editing a checkout field prepares a transaction; activation may commit it.
// Unknown buttons/selectors still gate. A safe label never clears an explicit
// submit or danger affordance bundled into the same step.
function isMoneyCommitAction(step) {
  if (!step || typeof step !== "object") return false;
  if (stepIsDangerous(step)) return true;
  if (["clickSelector", "submit", "clickVision", "raw"].some((key) => step[key] != null)) return true;
  if (step.key != null && /^(enter|return|space|spacebar| )$/i.test(String(step.key))) return true;
  if (step.click != null) {
    const label = typeof step.click === "string" ? step.click : step.click && step.click.text;
    return typeof label !== "string" || !SAFE_LABELS.some((pattern) => pattern.test(normalize(label)));
  }
  if (step.menuSelect != null) {
    const item = step.menuSelect.item;
    const label = typeof item === "string" ? item : item && item.text;
    return typeof label !== "string" || !SAFE_LABELS.some((pattern) => pattern.test(normalize(label)));
  }
  return false;
}
function nestedMoneyCommit(step) {
  return nestedBranches(step).some((branch) =>
    branch.some((child) => isMoneyCommitAction(child) || nestedMoneyCommit(child)));
}

// Requested destinations do not prove where a redirect actually lands.
function moneyContextBefore(steps, end) {
  return steps.slice(0, end).some((step) => isMoneyNavigation(step) || nestedMoneyNavigation(step));
}

function isConfirmationClick(step) {
  if (!step || typeof step !== "object" || step.click == null) return false;
  const click = step.click;
  const text = typeof click === "string" ? click
    : (click && typeof click === "object" ? click.text : null);
  if (typeof text !== "string" || selectorLike(text)) return false;
  return CONFIRMATION_LABEL.test(normalize(text));
}

// Whole-sequence label. A money-context navigation never gates on its own — it
// raises risk only when a later step actually writes.
function classifySteps(steps) {
  const sequence = Array.isArray(steps) ? steps : [];
  let moneyContext = false;
  for (const step of sequence) {
    if (stepIsDangerous(step) || nestedDanger(step)) return "destructive";
    if (moneyContext && (isMoneyCommitAction(step) || nestedMoneyCommit(step))) return "destructive";
    if (isMoneyNavigation(step) || nestedMoneyNavigation(step)) moneyContext = true;
  }
  return "safe";
}

function decisionForSteps(steps) {
  const risk = classifySteps(steps);
  return { mode: destructivePolicy, risk, enforced: enforcesHandoff() && risk === "destructive" };
}

// ---- process-local single-use handoff identity ------------------------------
// A handoff is an outstanding claim that a human is acting on one step of one
// substituted sequence. It lives only in the issuing bridge process: a restart
// invalidates every outstanding continuation, which is the intended failure.
//
// C3.1 bounds that claim in time and in number. An abandoned handoff expires
// after 15 minutes, and a session keeps at most 10 outstanding claims — the
// oldest is dropped first. Expiry and drop are the same act: the identity is
// revoked, so the checkpoint that carried it can no longer be spent.
const HANDOFF_TTL_MS = 15 * 60 * 1000;
const HANDOFF_CAP_PER_SESSION = 10;
// A retired handoff is kept only as a status tombstone, so a caller learns why
// its checkpoint died instead of getting a bare "unknown". The tombstones are
// themselves bounded; without this the map would grow for the process lifetime.
const RETIRED_HISTORY_CAP = 100;
// The registry stores identity and lifecycle only. Screenshot and elementTree
// evidence is handed to the caller and never copied here, so an abandoned or
// dropped handoff cannot leave captured page content behind.
const HANDOFF_FIELDS = ["handoffId", "sessionId", "tabId", "skillId", "skillVersion",
  "stepsDigest", "nextStep", "issuedAt", "status"];
const handoffs = new Map();
const retiredOrder = [];

function handoffSession(sessionId) {
  return typeof sessionId === "string" && sessionId ? sessionId : "default";
}

function retireHandoff(record, status) {
  record.status = status;
  retiredOrder.push(record.handoffId);
  while (retiredOrder.length > RETIRED_HISTORY_CAP) handoffs.delete(retiredOrder.shift());
}

// Lazy sweep: every read and every write of the registry passes through here, so
// a handoff is expired by the clock rather than by a timer that a sleeping or
// restarted process would never fire.
function sweepExpired() {
  const now = Date.now();
  for (const record of handoffs.values()) {
    if (record.status === "active" && now - record.issuedAt > HANDOFF_TTL_MS) {
      retireHandoff(record, "expired");
    }
  }
}

// Map iteration is insertion-ordered, so this is oldest-first — which is what
// makes the cap a FIFO drop rather than an arbitrary eviction.
function activeHandoffIds(sessionId) {
  const ids = [];
  for (const record of handoffs.values()) {
    if (record.status !== "active") continue;
    if (sessionId != null && record.sessionId !== sessionId) continue;
    ids.push(record.handoffId);
  }
  return ids;
}

function issueHandoff(binding) {
  sweepExpired();
  const sessionId = handoffSession(binding.sessionId);
  const handoffId = "dh-" + crypto.randomBytes(16).toString("hex");
  handoffs.set(handoffId, {
    handoffId,
    sessionId,
    tabId: binding.tabId,
    skillId: binding.skillId,
    skillVersion: binding.skillVersion,
    stepsDigest: binding.stepsDigest,
    nextStep: binding.nextStep,
    issuedAt: Date.now(),
    status: "active",
  });
  const active = activeHandoffIds(sessionId);
  while (active.length > HANDOFF_CAP_PER_SESSION) {
    retireHandoff(handoffs.get(active.shift()), "dropped");
  }
  return handoffId;
}

// Single use only after every binding field matches, and only while the identity
// is still active. A wrong-skill caller must not be able to spend another
// skill's legitimate continuation as a denial of service. The compare+retire is
// synchronous and therefore atomic in Node.
function consumeHandoff(handoffId, expected) {
  if (typeof handoffId !== "string" || !handoffId) return null;
  sweepExpired();
  const record = handoffs.get(handoffId);
  if (!record || record.status !== "active") return null;
  if (!expected || ["tabId", "skillId", "skillVersion", "stepsDigest", "nextStep"]
    .some((key) => record[key] !== expected[key])) return null;
  retireHandoff(record, "consumed");
  return record;
}

// "active" | "expired" | "dropped" | "consumed" | "unknown". Anything but
// "active" is unspendable, so a caller reading this must still fail closed.
function handoffStatus(handoffId) {
  sweepExpired();
  const record = handoffs.get(handoffId);
  return record ? record.status : "unknown";
}

// Measured, not asserted: if a record ever grew a field outside the identity and
// lifecycle set, this reports that instead of claiming the registry is clean.
function handoffEvidenceRetention() {
  for (const record of handoffs.values()) {
    if (Object.keys(record).some((key) => !HANDOFF_FIELDS.includes(key))) return "payload-retained";
  }
  return "identity-only";
}

module.exports = {
  destructivePolicy, enforcesHandoff, decisionForSteps,
  classifySteps, stepIsDangerous, hasNestedSteps, nestedDanger, nestedWrite,
  isMoneyNavigation, nestedMoneyNavigation, isWriteAction, isConfirmationClick,
  isMoneyCommitAction, nestedMoneyCommit, moneyContextBefore,
  issueHandoff, consumeHandoff, handoffStatus, handoffEvidenceRetention,
  HANDOFF_TTL_MS, HANDOFF_CAP_PER_SESSION,
  // No session id counts every session, which is what the C3 leak tests measure.
  outstandingHandoffCount: (sessionId) => {
    sweepExpired();
    return activeHandoffIds(sessionId == null ? null : handoffSession(sessionId)).length;
  },
};
