'use strict';
// Dragon Browser 2.0 · decision-client.cjs
// Unified zero-dep System-1 Decision API adapter:
//   - openai-decisions: POST /v1/decisions (model gpt-6-luna, text + imageBase64, ~$0.10/M input tokens)
//   - jev: TypeSafe Jev Decision API (text-only, ~$0.042/M input tokens)
//   - local-heuristic: deterministic zero-cost offline scorer (for offline/test/fallback)
// Enforces v2-config daily USD cap + kill-switch BEFORE any network call.

const v2Config = require('./v2-config.cjs');

const PROVIDER_COST_PER_1M_INPUT = Object.freeze({
  jev: 0.042,
  'openai-decisions': 0.10,
  'local-heuristic': 0,
});

const DEFAULT_ENDPOINTS = Object.freeze({
  jev: 'https://api.typesafe.ai/v1/decisions',
  'openai-decisions': 'https://api.openai.com/v1/decisions',
});

function normText(s) {
  return String(s || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/gi, 'd')
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function estimateTokens(evidenceText, choices, hasImage) {
  const chars = String(evidenceText || '').length + JSON.stringify(choices || []).length + 200;
  return Math.ceil(chars / 4) + (hasImage ? 350 : 0);
}

function estimateUsd(provider, inputTokens) {
  const rate = PROVIDER_COST_PER_1M_INPUT[provider] || 0;
  return Number(((inputTokens / 1_000_000) * rate).toFixed(6));
}

function scoreLocalHeuristic({ question, evidenceText, choices, kind }) {
  const qNorm = normText(question);
  const eNorm = normText(evidenceText);
  const qTokens = new Set(qNorm.split(' ').filter((t) => t.length > 1));

  if (kind === 'yesno') {
    const negWords = ['loi', 'error', 'fail', 'failed', 'tu choi', 'rejected', 'denied', 'invalid', 'khong thanh cong', 'that bai'];
    const posWords = ['thanh cong', 'success', 'confirmed', 'completed', 'da dat', 'hoan tat', 'ok', 'paid'];
    const hasNeg = negWords.some((w) => eNorm.includes(w));
    const hasPos = posWords.some((w) => eNorm.includes(w));
    let yesProb = 0.5;
    if (hasNeg && !hasPos) yesProb = 0.08;
    else if (hasPos && !hasNeg) yesProb = 0.93;
    else if (hasPos && hasNeg) yesProb = 0.45;
    const choiceId = yesProb >= 0.5 ? (choices[0]?.id || 'yes') : (choices[1]?.id || 'no');
    const confidence = Math.max(yesProb, 1 - yesProb);
    return {
      choiceId,
      confidence: Number(confidence.toFixed(4)),
      scores: { [choices[0]?.id || 'yes']: yesProb, [choices[1]?.id || 'no']: Number((1 - yesProb).toFixed(4)) },
    };
  }

  const rawScores = (choices || []).map((c) => {
    const cNorm = normText((c.label || '') + ' ' + (c.hint || ''));
    const cTokens = cNorm.split(' ').filter((t) => t.length > 1);
    let overlap = 0;
    for (const t of cTokens) {
      if (qTokens.has(t)) overlap += 2;
      else if (eNorm.includes(t)) overlap += 0.35;
    }
    if (cNorm && qNorm.includes(cNorm)) overlap += 4;
    if (c.bonus) overlap += Number(c.bonus) || 0;
    return { id: c.id, raw: Math.max(0.01, overlap) };
  });

  if (!rawScores.length) {
    return { choiceId: null, confidence: 0, scores: {} };
  }
  rawScores.sort((a, b) => b.raw - a.raw);
  const total = rawScores.reduce((acc, x) => acc + x.raw, 0) || 1;
  const top = rawScores[0];
  const second = rawScores[1];
  const margin = second ? (top.raw - second.raw) / Math.max(1, top.raw) : 1;
  // Calibrate confidence conservatively: strong clear winner -> >= 0.88, ambiguous -> < 0.7
  const confidence = top.raw <= 0.1
    ? 0.3
    : Math.min(0.96, Number((0.55 + 0.41 * Math.max(0, Math.min(1, margin))).toFixed(4)));
  const scores = {};
  for (const s of rawScores) scores[s.id] = Number((s.raw / total).toFixed(4));
  return { choiceId: top.id, confidence, scores };
}

function resolveDefaultProvider(opts, env) {
  if (opts.provider) return opts.provider;
  if (env.DRAGON_DECISION_PROVIDER) return env.DRAGON_DECISION_PROVIDER;
  if (env.OPENAI_API_KEY) return 'openai-decisions';
  if (env.JEV_API_KEY || env.TYPESAFE_API_KEY) return 'jev';
  return 'local-heuristic';
}

function parseBoolOption(val, envVal, defaultVal) {
  if (val !== undefined) return Boolean(val);
  if (envVal !== undefined && envVal !== '') {
    const s = String(envVal).trim().toLowerCase();
    return s !== '0' && s !== 'false';
  }
  return defaultVal;
}

function createDecisionClient(options = {}) {
  const env = options.env || process.env;
  const provider = resolveDefaultProvider(options, env);
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const v2Dir = options.v2Dir;
  const defaultThreshold = Number(options.confidenceThreshold ?? 0.85);
  const cascade = parseBoolOption(options.cascade, env.DRAGON_DECISION_CASCADE, false);
  const fallbackOnCap = parseBoolOption(options.fallbackOnCap, env.DRAGON_V2_BUDGET_FALLBACK, false);
  const model = options.model || (provider === 'openai-decisions' ? 'gpt-6-luna' : 'jev-1.13.0');
  const endpoint = options.endpoint || env.DRAGON_DECISION_ENDPOINT || DEFAULT_ENDPOINTS[provider] || null;
  const apiKey = options.apiKey || (provider === 'openai-decisions' ? env.OPENAI_API_KEY : (env.JEV_API_KEY || env.TYPESAFE_API_KEY)) || '';

  async function decide(req = {}) {
    const startedAt = Date.now();
    const kind = req.kind || 'choice';
    const choices = Array.isArray(req.choices) ? req.choices : [];
    const threshold = Number(req.confidenceThreshold ?? defaultThreshold);
    const hasImage = Boolean(req.imageBase64);
    const useCascade = req.cascade !== undefined ? Boolean(req.cascade) : cascade;
    const useFallbackOnCap = req.fallbackOnCap !== undefined ? Boolean(req.fallbackOnCap) : fallbackOnCap;
    const estTokens = estimateTokens(req.evidenceText, choices, hasImage);
    const estUsd = estimateUsd(provider, estTokens);

    // Fail-closed kill-switch + feature flag check ALWAYS runs first and can NEVER be bypassed.
    v2Config.assertAllowed({
      dir: v2Dir,
      env,
      feature: 'reflex',
      estimatedUsd: 0,
      now: options.now,
    });

    const isRemote = provider !== 'local-heuristic' && Boolean(endpoint) && Boolean(apiKey);
    if (!isRemote) {
      const local = scoreLocalHeuristic({
        question: req.question,
        evidenceText: req.evidenceText,
        choices,
        kind,
      });
      const escalated = local.choiceId == null || local.confidence < threshold;
      return {
        ok: true,
        provider: 'local-heuristic',
        choiceId: local.choiceId,
        confidence: local.confidence,
        scores: local.scores,
        latencyMs: Date.now() - startedAt,
        estimatedUsd: 0,
        escalated,
        ...(escalated ? { reason: local.choiceId == null ? 'NO_CHOICES' : 'LOW_CONFIDENCE' } : {}),
      };
    }

    // Cascade mode: try zero-cost local-heuristic first on text-only decisions;
    // vision requests (imageBase64) bypass text-only heuristic and go straight to remote.
    if (useCascade && !hasImage) {
      const local = scoreLocalHeuristic({
        question: req.question,
        evidenceText: req.evidenceText,
        choices,
        kind,
      });
      if (local.choiceId != null && local.confidence >= threshold) {
        return {
          ok: true,
          provider: 'local-heuristic',
          requestedProvider: provider,
          cascadeHit: 'local',
          choiceId: local.choiceId,
          confidence: local.confidence,
          scores: local.scores,
          latencyMs: Date.now() - startedAt,
          estimatedUsd: 0,
          escalated: false,
        };
      }
    }

    // Daily budget check BEFORE any paid remote I/O.
    try {
      v2Config.assertAllowed({
        dir: v2Dir,
        env,
        feature: 'reflex',
        estimatedUsd: estUsd,
        now: options.now,
      });
    } catch (err) {
      if (useFallbackOnCap && err && err.code === 'V2_BUDGET_EXCEEDED') {
        const local = scoreLocalHeuristic({
          question: req.question,
          evidenceText: req.evidenceText,
          choices,
          kind,
        });
        // Image requests cannot be visually verified by text heuristic -> escalate cleanly to System-2.
        const escalated = hasImage || local.choiceId == null || local.confidence < threshold;
        const reason = hasImage
          ? 'VISION_BUDGET_FALLBACK'
          : (local.choiceId == null ? 'NO_CHOICES' : 'LOW_CONFIDENCE');
        return {
          ok: true,
          provider: 'local-heuristic',
          requestedProvider: provider,
          budgetFallback: true,
          fallbackReason: 'V2_BUDGET_EXCEEDED',
          choiceId: local.choiceId,
          confidence: local.confidence,
          scores: local.scores,
          latencyMs: Date.now() - startedAt,
          estimatedUsd: 0,
          escalated,
          ...(escalated ? { reason } : {}),
        };
      }
      throw err;
    }

    const timeoutMs = Math.max(250, Number(req.timeoutMs || 2500));
    try {
      let body;
      if (provider === 'openai-decisions') {
        const evidence = [{ type: 'input_text', text: String(req.evidenceText || '') }];
        if (req.imageBase64) {
          evidence.push({
            type: 'input_image',
            image_url: req.imageBase64.startsWith('data:')
              ? req.imageBase64
              : 'data:image/png;base64,' + req.imageBase64,
          });
        }
        body = {
          model,
          evidence,
          questions: [{
            id: 'q1',
            prompt: String(req.question || ''),
            kind,
            choices: choices.map((c) => ({ id: String(c.id), label: String(c.label || c.id) })),
          }],
        };
      } else {
        // Jev (TypeSafe AI) text decision payload
        body = {
          model,
          kind,
          question: String(req.question || ''),
          context: String(req.evidenceText || ''),
          choices: choices.map((c) => ({ id: String(c.id), label: String(c.label || c.id) })),
        };
      }

      const res = await fetchImpl(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Bearer ' + apiKey,
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!res || !res.ok) {
        return {
          ok: false,
          provider,
          choiceId: null,
          confidence: 0,
          scores: {},
          latencyMs: Date.now() - startedAt,
          estimatedUsd: 0,
          escalated: true,
          reason: 'PROVIDER_HTTP_' + (res ? res.status : 'ERROR'),
        };
      }

      const data = await res.json();
      let choiceId = null;
      let confidence = 0;
      let scores = {};
      if (provider === 'openai-decisions' && Array.isArray(data.decisions) && data.decisions[0]) {
        const d0 = data.decisions[0];
        choiceId = d0.choice_id ?? d0.choiceId ?? null;
        confidence = Number(d0.confidence ?? 0);
        scores = d0.probabilities || d0.scores || {};
      } else {
        choiceId = data.choice ?? data.choiceId ?? data.choice_id ?? null;
        confidence = Number(data.confidence ?? 0);
        scores = data.scores || data.probabilities || {};
      }

      const actualTokens = Number(data && data.usage && data.usage.input_tokens) || estTokens;
      const actualUsd = estimateUsd(provider, actualTokens);
      if (actualUsd > 0) {
        v2Config.recordSpend({
          dir: v2Dir,
          env,
          usd: actualUsd,
          provider,
          feature: 'reflex',
          now: options.now,
        });
      }

      const escalated = choiceId == null || !Number.isFinite(confidence) || confidence < threshold;
      return {
        ok: true,
        provider,
        ...(useCascade ? { cascadeHit: 'remote' } : {}),
        choiceId,
        confidence,
        scores,
        latencyMs: Date.now() - startedAt,
        estimatedUsd: actualUsd,
        escalated,
        ...(escalated ? { reason: 'LOW_CONFIDENCE' } : {}),
      };
    } catch (e) {
      return {
        ok: false,
        provider,
        choiceId: null,
        confidence: 0,
        scores: {},
        latencyMs: Date.now() - startedAt,
        estimatedUsd: 0,
        escalated: true,
        reason: 'PROVIDER_ERROR: ' + String((e && e.message) || e).slice(0, 120),
      };
    }
  }

  return { provider, model, cascade, fallbackOnCap, decide };
}

module.exports = {
  createDecisionClient,
  estimateUsd,
  scoreLocalHeuristic,
  PROVIDER_COST_PER_1M_INPUT,
};
