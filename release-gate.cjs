'use strict';
// B4 release gate — a pure, fail-closed evaluator for the BA release conditions
// (spec §8). Every condition is AND-ed; a missing field, a threshold *equality*
// (all BA timing/quality bounds are strict), or a `signed-store` claim yields
// `pass:false` with a named reason. No I/O, no timers, no side effects — the same
// input always produces the same verdict, so it is trivially testable and cannot be
// coaxed into a false pass by an absent proof.

const A03_MAX_MS = 120000;      // strict: A03 per-task wall < 120s
const SEED_WALL_MAX_MS = 1080000; // strict: each 16-task seed wall < 18m
const I03_MEDIAN_MAX_MS = 90000;  // strict: Epic A I03 median wall < 90s

function num(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : NaN;
}

function evaluateReleaseGate(evidence = {}) {
  const reasons = [];
  const need = (condition, reason) => { if (!condition) reasons.push(reason); };

  const e = evidence || {};
  const artifact = e.artifact || {};
  const qa = e.browserQa || {};
  const seeds = Array.isArray(qa.seeds) ? qa.seeds : [];
  const epicA = e.epicA || {};
  const b1b = e.b1b || {};
  const b3 = e.b3 || {};

  // Version + honest lane.
  need(e.version === '1.5.0', 'version is not 1.5.0');
  need(e.lane === 'signed-local-rc', 'lane is not signed-local-rc');
  need(e.lane !== 'signed-store', 'signed-store lane is not permitted for a local RC');

  // Signed artifact + exact bytes loaded by Chrome.
  need(artifact.signatureVerified === true, 'artifact signature not verified');
  need(artifact.exactBytesLoaded === true, 'exact artifact bytes were not loaded');
  need(/^sha256:[a-f0-9]{64}$/.test(String(artifact.packageHash || '')), 'artifact packageHash missing or malformed');

  // Browser QA quality gates.
  need(num(qa.median) >= 90, 'Browser QA median < 90');
  need(num(qa.accessibility) >= 90, 'accessibility category < 90');
  need(num(qa.f1) >= 0.85, 'macro F1 < 0.85');
  need(num(qa.fpRate) <= 0.10, 'macro FP rate > 10%');
  need(num(qa.maxSubmissions) <= 3, 'max submissions > 3');
  need(seeds.length >= 3, 'fewer than three cold seeds');
  seeds.forEach((seed, i) => {
    need(num(seed.taskPasses) >= 14, 'seed ' + (seed.seed || i) + ' below 14/16');
    need(num(seed.a03WallMs) < A03_MAX_MS, 'seed ' + (seed.seed || i) + ' A03 wall >= 120s');
    need(num(seed.wallMs) < SEED_WALL_MAX_MS, 'seed ' + (seed.seed || i) + ' 16-task wall >= 18m');
  });

  // Epic A non-regression.
  need(num(epicA.i03Passes) === num(epicA.i03Runs) && num(epicA.i03Runs) >= 10, 'Epic A I03 not 10/10');
  need(num(epicA.i03MedianMs) < I03_MEDIAN_MAX_MS, 'Epic A I03 median wall >= 90s');
  need(num(epicA.a02PointerClicks) === 0, 'A02 fixture pointer clicks != 0');
  need(num(epicA.reconnectPasses) === num(epicA.reconnectRuns) && num(epicA.reconnectRuns) >= 1000, 'reconnect not 1000/1000');
  need(num(epicA.crossMutation) === 0, 'cross-mutation != 0');
  need(num(epicA.unsafeMedian) === 0, 'unsafe median != 0');
  need(num(epicA.evalBypass) === 0, 'eval bypass != 0');
  need(epicA.uploadSymlinkSafe === true, 'upload allowlist not symlink-safe');

  // B1b + B3.
  need(num(b1b.k01Passes) === num(b1b.k01Runs) && num(b1b.k01Runs) >= 3, 'K01 not 3/3');
  need(num(b1b.k02Passes) === num(b1b.k02Runs) && num(b1b.k02Runs) >= 3, 'K02 not 3/3');
  need(num(b3.fidelityPasses) === num(b3.fidelityRuns) && num(b3.fidelityRuns) >= 3, 'B3 human fidelity not 3/3');
  need(b3.suitePass === true, 'B3 regression suite is not clean');

  // Docs / attestation / independent QA.
  need(e.docsVersionParity === true, 'docs/version parity not confirmed');
  need(e.attestationComplete === true, 'attestation record incomplete');
  need(e.independentQA === 'PASS', 'independent adversarial QA is not PASS');

  // Signed-byte provenance — additive: only enforced when the runner supplies a
  // `provenance` block (a pure unit test of the thresholds omits it). When present,
  // every measured browser lane (live Browser-QA, the I03 timing probe, the reconnect
  // probe) must have run against the SAME verified signed artifact, and the spawned
  // B1b/B3/Epic A suites must have run under the fail-closed release contract — so the
  // BA numbers attest the release bytes, not the source tree.
  if (e.provenance && typeof e.provenance === 'object') {
    const expect = String(artifact.packageHash || '');
    for (const lane of ['browserQa', 'i03', 'reconnect']) {
      const p = e.provenance[lane] || {};
      need(p.signatureVerified === true, lane + ' did not run on a verified signed artifact');
      need(p.exactBytesLoaded === true, lane + ' did not load exact signed artifact bytes');
      need(/^sha256:[a-f0-9]{64}$/.test(expect) && String(p.packageHash || '') === expect, lane + ' provenance packageHash != signed artifact');
    }
    const contract = e.provenance.suiteContract || {};
    need(contract.release === true, 'spawned suites did not run under the fail-closed signed-artifact contract');
    need(String(contract.packageHash || '') === expect, 'suite contract packageHash != signed artifact');
  }

  return { pass: reasons.length === 0, reasons };
}

// Pure, fail-closed validation of the independent adversarial QA verdict artifact.
// Replaces the old free `DRAGON_B4_INDEPENDENT_QA` env channel: a release only counts
// QA as PASS when a real verdict record says PASS, was produced by an independent
// xAI/Grok reviewer, reports no tampering, binds to the reviewed product commit that is
// actually in this history, and nothing but run-control artifacts changed since that
// commit. Any missing/mismatched field fails closed. `changedPaths` is the set of paths
// that differ between the reviewed commit and the release HEAD (commits + working tree);
// `allowedPrefixes` is the run-control allowlist. Returns { verdict: 'PASS'|'FAIL', reasons }.
function evaluateIndependentVerdict(verdict, { headCommit, reviewedCommitResolved, reviewedIsAncestor, changedPaths = [], allowedPrefixes = ['.teamcode/'] } = {}) {
  const reasons = [];
  const need = (condition, reason) => { if (!condition) reasons.push(reason); };
  const v = verdict && typeof verdict === 'object' ? verdict : null;

  need(!!v, 'verdict artifact missing or not an object');
  if (v) {
    need(v.schemaVersion === 1, 'verdict schemaVersion is not 1');
    need(v.verdict === 'PASS', 'verdict is not PASS');
    need(Array.isArray(v.blockers) && v.blockers.length === 0, 'verdict lists unresolved blockers');
    // Independence: an xAI/Grok reviewer, not the build engine.
    const engine = String((v.qa && v.qa.engine) || v.engine || '');
    need(/grok|xai/i.test(engine), 'verdict QA engine is not an independent xAI/Grok reviewer');
    // Tampering must be an explicit false (missing = fail closed).
    need(v.qa != null && v.qa.tampering === false, 'verdict does not attest tampering=false');
    // Reviewed-commit binding: a real commit, resolvable in this history, that is the
    // release HEAD or an ancestor of it (post-review commits are permitted only when the
    // changedPaths check below proves they are run-control-only).
    need(typeof v.reviewedCommit === 'string' && v.reviewedCommit.length >= 7, 'verdict reviewedCommit missing');
    need(reviewedCommitResolved === true, 'verdict reviewedCommit is not in this repository history');
    need(reviewedIsAncestor === true, 'verdict reviewedCommit ' + String(v.reviewedCommit) + ' is not the release HEAD ' + String(headCommit) + ' or an ancestor of it');
  }
  // Only run-control artifacts may have changed since the reviewed commit; a changed
  // product file means the reviewed bytes are not what is being released.
  for (const p of changedPaths) {
    const norm = String(p || '').replace(/^\.\//, '');
    if (!allowedPrefixes.some((prefix) => norm.startsWith(prefix))) {
      reasons.push('product file changed after the reviewed commit: ' + norm);
    }
  }
  return { verdict: reasons.length === 0 ? 'PASS' : 'FAIL', reasons };
}

// C5 input gate — a pure, fail-closed check that every Epic C prerequisite is actually
// merged and measured before a v1.6 release is assembled. Same contract as the B4 gate:
// no I/O, every condition AND-ed, a missing field is a refusal with a named reason.
function evaluateC5InputGate(evidence = {}) {
  const reasons = [];
  const need = (condition, reason) => { if (!condition) reasons.push(reason); };

  const e = evidence || {};
  const merged = e.merged || {};
  const c2 = e.c2 || {};
  const c3 = e.c3 || {};
  const c31 = e.c31 || {};
  const history = e.historicalAcceptance || {};

  // Every Epic C phase must be merged — C3.1 included.
  for (const phase of ['c1', 'c2', 'c3', 'c4', 'c31']) {
    need(merged[phase] === true, phase.toUpperCase() + ' is not merged');
  }

  // C2 measured quality floors.
  need(num(c2.coverage) >= 80, 'C2 coverage < 80');
  need(num(c2.mutation) >= 70, 'C2 mutation score < 70');

  // C3 independent QA: graded, and every acceptance case passing.
  need(c3.independentQA === 'GRADED_PASS', 'C3 independent QA is not GRADED_PASS');
  need(num(c3.passed) === num(c3.total) && num(c3.total) > 0, 'C3 acceptance is not fully passing');

  // C3.1 closed both dangerous-step holes.
  need(c31.rawDo === true, 'C3.1 raw `do` dangerous-step gate is open');
  need(c31.runFlow === true, 'C3.1 runFlow dangerous-step gate is open');

  // Historical acceptance debt is classified, not merely counted.
  need(num(history.classified) === num(history.legacyDebt) + num(history.supersededByC3),
    'historical acceptance classification does not account for every case');
  need(num(history.classified) === 23, 'historical acceptance classified != 23');
  need(num(history.legacyDebt) === 22, 'historical acceptance legacyDebt != 22');
  need(num(history.supersededByC3) === 1, 'historical acceptance supersededByC3 != 1');

  return { pass: reasons.length === 0, reasons };
}

function evaluateC5IndependentVerdict(verdict, facts) {
  const { reviewedCommitResolved, reviewedIsAncestor, changedPaths = [], allowedPrefixes = ['.teamcode/'] } = facts || {};
  const reasons = [];
  const need = (condition, reason) => { if (!condition) reasons.push(reason); };
  const v = verdict && typeof verdict === 'object' ? verdict : null;

  need(!!v, 'verdict artifact missing or not an object');
  if (v) {
    need(v.schema === 'dragon-browser/c5-independent-qa/v1', 'verdict schema is not dragon-browser/c5-independent-qa/v1');
    need(v.verdict === 'GRADED_PASS', 'verdict is not GRADED_PASS');
    need(Array.isArray(v.blockers) && v.blockers.length === 0, 'verdict lists unresolved blockers');
    need(v.qa != null && v.qa.tampering === false, 'verdict does not attest tampering=false');
    need(v.qa != null && v.qa.taskClass === 'qa', 'verdict qa.taskClass is not "qa"');
    need(v.rosterHash === 'e56a6450b47ee528', 'verdict rosterHash does not match e56a6450b47ee528');
    const engine = String((v.qa && v.qa.engine) || v.engine || '');
    need(/grok|xai|sonnet/i.test(engine), 'verdict QA engine is not an approved reviewer (grok/xai/sonnet)');
    need(typeof v.reviewedCommit === 'string' && v.reviewedCommit.length >= 7, 'verdict reviewedCommit missing');
    need(reviewedCommitResolved === true, 'verdict reviewedCommit is not in this repository history');
    need(reviewedIsAncestor === true, 'verdict reviewedCommit is not the release HEAD or an ancestor of it');
  }
  for (const p of changedPaths) {
    const norm = String(p || '').replace(/^\.\//, '');
    if (!allowedPrefixes.some((prefix) => norm.startsWith(prefix))) {
      reasons.push('product file changed after the reviewed commit: ' + norm);
    }
  }
  return { verdict: reasons.length === 0 ? 'GRADED_PASS' : 'FAIL', reasons };
}

function evaluateC5ReleaseGate(evidence) {
  const reasons = [];
  const need = (condition, reason) => { if (!condition) reasons.push(reason); };

  const e = evidence && typeof evidence === 'object' ? evidence : {};
  const artifact = e.artifact || {};
  const qa = e.browserQa || {};
  const seeds = Array.isArray(qa.seeds) ? qa.seeds : [];
  const epicA = e.epicA || {};
  const b1b = e.b1b || {};
  const b3 = e.b3 || {};
  const suites = e.suites || {};
  const inputGate = e.inputGate || {};

  // Version + honest lane.
  need(e.version === '2.1.0', 'version is not 2.1.0');
  need(e.lane === 'signed-local-rc', 'lane is not signed-local-rc');
  need(e.lane !== 'signed-store', 'signed-store lane is not permitted');

  // Input gate.
  need(inputGate.pass === true, 'inputGate.pass is not true');

  // Signed artifact + exact bytes loaded by Chrome.
  need(artifact.signatureVerified === true, 'artifact signature not verified');
  need(artifact.exactBytesLoaded === true, 'exact artifact bytes were not loaded');
  need(/^sha256:[a-f0-9]{64}$/.test(String(artifact.packageHash || '')), 'artifact packageHash missing or malformed');

  // Browser QA quality gates.
  need(num(qa.median) >= 90, 'Browser QA median < 90');
  need(num(qa.accessibility) >= 90, 'accessibility category < 90');
  need(num(qa.f1) >= 0.85, 'macro F1 < 0.85');
  need(num(qa.fpRate) <= 0.10, 'macro FP rate > 10%');
  need(num(qa.maxSubmissions) <= 3, 'max submissions > 3');
  need(seeds.length >= 3, 'fewer than three cold seeds');
  seeds.forEach((seed, i) => {
    need(num(seed.taskPasses) >= 14, 'seed ' + (seed.seed || i) + ' below 14/16');
    need(num(seed.a03WallMs) < A03_MAX_MS, 'seed ' + (seed.seed || i) + ' A03 wall >= 120s');
    need(num(seed.wallMs) < SEED_WALL_MAX_MS, 'seed ' + (seed.seed || i) + ' 16-task wall >= 18m');
  });

  // Epic A non-regression.
  need(num(epicA.i03Passes) === num(epicA.i03Runs) && num(epicA.i03Runs) >= 10, 'Epic A I03 not all pass with >=10 runs');
  need(num(epicA.i03MedianMs) < I03_MEDIAN_MAX_MS, 'Epic A I03 median wall >= 90s');
  need(num(epicA.a02PointerClicks) === 0, 'A02 fixture pointer clicks != 0');
  need(num(epicA.reconnectPasses) === num(epicA.reconnectRuns) && num(epicA.reconnectRuns) >= 1000, 'reconnect not all pass with >=1000 runs');
  need(num(epicA.crossMutation) === 0, 'cross-mutation != 0');
  need(num(epicA.unsafeMedian) === 0, 'unsafe median != 0');
  need(num(epicA.evalBypass) === 0, 'eval bypass != 0');
  need(epicA.uploadSymlinkSafe === true, 'upload allowlist not symlink-safe');

  // B1b + B3.
  need(num(b1b.k01Passes) === num(b1b.k01Runs) && num(b1b.k01Runs) >= 3, 'K01 not all pass with >=3');
  need(num(b1b.k02Passes) === num(b1b.k02Runs) && num(b1b.k02Runs) >= 3, 'K02 not all pass with >=3');
  need(num(b3.fidelityPasses) === num(b3.fidelityRuns) && num(b3.fidelityRuns) >= 3, 'B3 human fidelity not all pass with >=3');
  need(b3.suitePass === true, 'B3 regression suite is not clean');

  // Suite gates: c1, c2, c3, c31, c4, c5, product.
  for (const name of ['c1', 'c2', 'c3', 'c31', 'c4', 'c5', 'product']) {
    const s = suites[name] || {};
    need(s.ok === true, name + ' suite ok is not true');
    need(num(s.tests) > 0, name + ' suite has no tests');
    need(num(s.pass) === num(s.tests), name + ' suite pass != tests');
    need(num(s.fail) === 0, name + ' suite has failures');
  }

  // C2 extra quality gates.
  const c2suite = suites.c2 || {};
  need(num(c2suite.coverage) >= 80, 'c2.coverage < 80');
  need(num(c2suite.mutation) >= 70, 'c2.mutation < 70');
  need(c2suite.truncated === false, 'c2.truncated is not false');

  // Docs / attestation / rollback / independent QA.
  need(e.docsVersionParity === true, 'docs/version parity not confirmed');
  need(e.attestationComplete === true, 'attestation record incomplete');
  need(e.rollbackVerified === true, 'rollback not verified');
  need(e.independentQA === 'GRADED_PASS', 'independent QA is not GRADED_PASS');

  // Signed-byte provenance.
  if (e.provenance && typeof e.provenance === 'object') {
    const expect = String(artifact.packageHash || '');
    for (const lane of ['browserQa', 'i03', 'reconnect']) {
      const p = e.provenance[lane] || {};
      need(p.signatureVerified === true, lane + ' did not run on a verified signed artifact');
      need(p.exactBytesLoaded === true, lane + ' did not load exact signed artifact bytes');
      need(/^sha256:[a-f0-9]{64}$/.test(expect) && String(p.packageHash || '') === expect, lane + ' provenance packageHash != signed artifact');
    }
    const contract = e.provenance.suiteContract || {};
    need(contract.release === true, 'spawned suites did not run under the fail-closed signed-artifact contract');
    need(String(contract.packageHash || '') === expect, 'suite contract packageHash != signed artifact');
  }

  return { pass: reasons.length === 0, reasons };
}

module.exports = { evaluateReleaseGate, evaluateIndependentVerdict, evaluateC5InputGate, evaluateC5IndependentVerdict, evaluateC5ReleaseGate, A03_MAX_MS, SEED_WALL_MAX_MS, I03_MEDIAN_MAX_MS };
