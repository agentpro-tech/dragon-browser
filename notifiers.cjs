'use strict';
// Dragon Browser 2.0 · notifiers.cjs
// Pluggable fail-silent notification dispatchers for 1-Tap Human-in-the-Loop Handoffs
// (RIVER local webhook, generic webhook / Telegram / Buzz). Zero external dependencies.

function createNotifiers({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  async function postJson(url, payload, timeoutMs = 2000) {
    if (!url || typeof fetchImpl !== 'function') return { ok: false, skipped: true };
    try {
      const r = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { ok: Boolean(r && r.ok), status: r ? r.status : 0 };
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e).slice(0, 120) };
    }
  }

  async function notifyHandoff({ handoffId, kind, reason, url, queueSize = 1 } = {}) {
    const payload = {
      type: 'dragon_handoff_required',
      handoffId,
      kind,
      reason,
      url,
      queueSize,
      ts: new Date().toISOString(),
    };
    const results = [];
    if (env.DRAGON_HANDOFF_WEBHOOK_URL) {
      results.push({ target: 'webhook', ...(await postJson(env.DRAGON_HANDOFF_WEBHOOK_URL, payload)) });
    }
    if (env.DRAGON_RIVER_ALERT_URL) {
      results.push({ target: 'river', ...(await postJson(env.DRAGON_RIVER_ALERT_URL, payload)) });
    }
    return { ok: true, results };
  }

  return { notifyHandoff };
}

module.exports = { createNotifiers };
