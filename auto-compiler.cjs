'use strict';
// Dragon Browser 2.0 · auto-compiler.cjs
// Silent Observer + "Show Once, Run Forever" Teach Mode.
// Automatically compiles repeated successful `do` chains (or 1 human teach demo) into
// parameterized 0-LLM skills via experience.cjs — with mandatory PII/secret blocking.

const crypto = require('node:crypto');
const usageHints = require('./usage-hints.cjs');

const TYPING_KEYS = new Set(['type', 'fill', 'typeText', 'text', 'value']);

function normalizeValue(key, v) {
  if (typeof v === 'number') return '#';
  if (typeof v === 'string') {
    if (TYPING_KEYS.has(key)) return '<text>';
    if (key === 'ref' || /^@?e\d+$/.test(v)) return '<ref>';
    return v;
  }
  if (Array.isArray(v)) return v.map((x) => normalizeValue(key, x));
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = normalizeValue(k, v[k]);
    return out;
  }
  return v;
}

function signatureOf(steps) {
  if (typeof usageHints.signatureOf === 'function') return usageHints.signatureOf(steps);
  return JSON.stringify((steps || []).map((s) => normalizeValue('', s)));
}

function templateOf(steps) {
  if (typeof usageHints.templateOf === 'function') return usageHints.templateOf(steps);
  let n = 0;
  const walk = (key, v) => {
    if (typeof v === 'string' && TYPING_KEYS.has(key)) { n += 1; return '{{p' + n + '}}'; }
    if (Array.isArray(v)) return v.map((x) => walk(key, x));
    if (v && typeof v === 'object') {
      const o = {};
      for (const k of Object.keys(v)) o[k] = walk(k, v[k]);
      return o;
    }
    return v;
  };
  return {
    steps: (steps || []).map((s) => walk('', s)),
    params: Array.from({ length: n }, (_, i) => 'p' + (i + 1)),
  };
}

function hasStepFailure(result) {
  if (!result || typeof result !== 'object') return true;
  if (result.completed === false || result.ok === false) return true;
  if (Array.isArray(result.results)) {
    for (const item of result.results) {
      if (item && (item.ok === false || item.error)) return true;
    }
  }
  return false;
}

function slugify(s) {
  return String(s || 'skill')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'skill';
}

function createAutoCompiler({ experience, flowReuse, minSteps = 3, autoCompileAfter = 2, windowMs = 30 * 60 * 1000 } = {}) {
  if (!experience || typeof experience.saveSkill !== 'function') {
    throw new Error('auto-compiler requires experience with saveSkill()');
  }
  const seen = new Map(); // sigKey -> { count, firstTs, lastTs, compiledSkillId? }
  const teachSessions = new Map(); // sessionId -> { name, url, steps[], startedAt }

  function resolveDomain(url, steps) {
    const candidate = url || (flowReuse && flowReuse.siteFromSteps ? flowReuse.siteFromSteps(steps) : null);
    if (!candidate) return 'local';
    if (flowReuse && flowReuse.hostOf) return flowReuse.hostOf(candidate) || 'local';
    try { return new URL(candidate).hostname.toLowerCase().replace(/^www\./, ''); } catch { return 'local'; }
  }

  function compileSkill({ id, name, url, steps, provenance, scope = 'user:local' }) {
    const tpl = templateOf(steps);
    const domain = resolveDomain(url, steps);
    const sk = {
      id: id || ('auto-' + slugify(domain) + '-' + crypto.createHash('sha256').update(signatureOf(steps)).digest('hex').slice(0, 8)),
      version: 1,
      scope,
      provenance,
      status: 'draft',
      description: name || `Auto-compiled ${domain} workflow (${tpl.steps.length} steps)`,
      trigger: { domain: [domain], keywords: [slugify(name || domain)] },
      params: tpl.params,
      steps: tpl.steps,
      risk: typeof experience.classifyRisk === 'function' ? experience.classifyRisk(tpl.steps) : 'safe',
    };

    // Mandatory PII/secret gate before persisting any auto-compiled or taught skill.
    if (typeof experience.skillPiiScan === 'function') {
      const pii = experience.skillPiiScan(sk);
      if (pii && pii.hasPii) {
        return { ok: false, skippedReason: 'PII_BLOCKED', piiTypes: (pii.hits || []).map((h) => h.type) };
      }
    }

    const saved = experience.saveSkill(sk);
    return { ok: true, compiledSkillId: (saved && saved.saved) || sk.id, skill: sk };
  }

  function observeDo({ sessionId = 'default', url = null, steps = [], result = null } = {}) {
    if (!Array.isArray(steps) || steps.length < minSteps) {
      return { observed: false, skippedReason: 'TOO_SHORT' };
    }
    if (hasStepFailure(result)) {
      return { observed: false, skippedReason: 'STEP_FAILED' };
    }
    const now = Date.now();
    const domain = resolveDomain(url, steps);
    const sig = crypto.createHash('sha256').update(domain + '|' + signatureOf(steps)).digest('hex').slice(0, 24);
    const key = sessionId + '|' + sig;
    let rec = seen.get(key);
    if (!rec || now - rec.lastTs > windowMs) {
      rec = { count: 0, firstTs: now, lastTs: now, compiledSkillId: null };
    }
    rec.count += 1;
    rec.lastTs = now;
    seen.set(key, rec);

    if (rec.compiledSkillId) {
      return { observed: true, count: rec.count, alreadyCompiled: rec.compiledSkillId };
    }
    if (rec.count < autoCompileAfter) {
      return { observed: true, count: rec.count };
    }

    const out = compileSkill({ url, steps, provenance: 'learned' });
    if (!out.ok) {
      return { observed: true, count: rec.count, skippedReason: out.skippedReason, piiTypes: out.piiTypes };
    }
    rec.compiledSkillId = out.compiledSkillId;
    return { observed: true, count: rec.count, compiledSkillId: out.compiledSkillId, params: out.skill.params };
  }

  function startTeach({ sessionId = 'default', name = 'taught-skill', url = null } = {}) {
    teachSessions.set(sessionId, { name: slugify(name), url, steps: [], startedAt: Date.now() });
    return { ok: true, sessionId, name: slugify(name) };
  }

  function recordTeachStep({ sessionId = 'default', step } = {}) {
    const sess = teachSessions.get(sessionId);
    if (!sess) return { ok: false, code: 'NO_TEACH_SESSION' };
    if (!step || typeof step !== 'object') return { ok: false, code: 'INVALID_STEP' };
    sess.steps.push(step);
    return { ok: true, count: sess.steps.length };
  }

  function stopTeach({ sessionId = 'default' } = {}) {
    const sess = teachSessions.get(sessionId);
    if (!sess) return { ok: false, code: 'NO_TEACH_SESSION' };
    teachSessions.delete(sessionId);
    if (sess.steps.length < 1) return { ok: false, code: 'EMPTY_TEACH_SESSION' };
    return compileSkill({
      id: 'teach-' + sess.name + '-' + crypto.randomBytes(3).toString('hex'),
      name: sess.name,
      url: sess.url,
      steps: sess.steps,
      provenance: 'human',
    });
  }

  function matchForUrl({ url, intent = '' } = {}) {
    if (!url || typeof experience.findSkills !== 'function') return [];
    const list = experience.findSkills({ url, keywords: intent ? [intent] : undefined, includeDrafts: true }) || [];
    return list.slice().sort((a, b) => (Number(b.successRate) || 0) - (Number(a.successRate) || 0));
  }

  return {
    observeDo,
    startTeach,
    recordTeachStep,
    stopTeach,
    matchForUrl,
  };
}

module.exports = {
  createAutoCompiler,
  signatureOf,
  templateOf,
};
