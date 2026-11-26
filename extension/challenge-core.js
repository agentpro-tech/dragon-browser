(function installDragonChallenge(root) {
  'use strict';

  const hashApi = root.DragonContentHash ||
    (typeof require === 'function' ? require('./content-hash.js') : null);

  function typed(code, message) {
    const error = new Error(message);
    error.code = code;
    return error;
  }

  function classifyChallenge(input) {
    input = input && typeof input === 'object' ? input : {};
    const frames = Array.isArray(input.iframeUrls)
      ? input.iframeUrls.map((value) => String(value || '').toLowerCase()) : [];
    const selectors = Array.isArray(input.selectors)
      ? input.selectors.map((value) => String(value || '').toLowerCase()) : [];
    if (frames.some((value) => /(?:google\.com\/recaptcha|recaptcha\.net\/recaptcha)/.test(value)))
      return { detected: true, type: 'recaptcha' };
    if (frames.some((value) => /hcaptcha\.com\/captcha/.test(value)))
      return { detected: true, type: 'hcaptcha' };
    if (frames.some((value) => /challenges\.cloudflare\.com\/.*turnstile/.test(value)))
      return { detected: true, type: 'turnstile' };
    if (selectors.some((value) => /g-recaptcha|recaptcha/.test(value)))
      return { detected: true, type: 'recaptcha' };
    if (selectors.some((value) => /hcaptcha|data-hcaptcha-widget-id/.test(value)))
      return { detected: true, type: 'hcaptcha' };
    if (selectors.some((value) => /cf-turnstile|turnstile/.test(value)))
      return { detected: true, type: 'turnstile' };
    if (selectors.some((value) =>
      /autocomplete\s*=\s*["']?one-time-code|input[^\n]*(?:otp|mfa|verification[-_ ]?code)/.test(value)))
      return { detected: true, type: 'mfa' };
    const hardMarkers = selectors.filter((value) =>
      /(?:challenge-form|cf-challenge|data-hcaptcha-widget-id|g-recaptcha|cf-turnstile)/.test(value));
    if (hardMarkers.length >= 2) return { detected: true, type: 'unknown' };
    return { detected: false, type: null };
  }

  function stepsDigest(steps) {
    if (!hashApi || typeof hashApi.contentHash !== 'function')
      throw typed('INTERNAL', 'content hash runtime unavailable');
    return hashApi.contentHash(Array.isArray(steps) ? steps : []);
  }

  function validateCompleted(completed, nextStep, stepCount) {
    if (!Array.isArray(completed)) throw typed('HANDOFF_CHECKPOINT_INVALID', 'completed must be an array');
    if (!Number.isInteger(nextStep) || nextStep < 0 || nextStep > stepCount)
      throw typed('HANDOFF_CHECKPOINT_INVALID', 'nextStep is outside the step range');
    if (completed.length !== nextStep)
      throw typed('HANDOFF_CHECKPOINT_INVALID', 'completed indexes must be contiguous through nextStep');
    for (let index = 0; index < completed.length; index++) {
      if (completed[index] !== index)
        throw typed('HANDOFF_CHECKPOINT_INVALID', 'completed indexes must be contiguous from zero');
    }
  }

  function makeHandoffCheckpoint(input) {
    input = input && typeof input === 'object' ? input : {};
    const steps = Array.isArray(input.steps) ? input.steps : [];
    const tabId = Number(input.tabId);
    const nextStep = Number(input.nextStep);
    const completed = Array.isArray(input.completed) ? input.completed.slice() : [];
    if (!Number.isInteger(tabId) || tabId < 0) throw typed('HANDOFF_CHECKPOINT_INVALID', 'tabId must be a non-negative integer');
    validateCompleted(completed, nextStep, steps.length);
    return Object.freeze({
      v: 1,
      tabId,
      nextStep,
      stepCount: steps.length,
      stepsDigest: stepsDigest(steps),
      completed: Object.freeze(completed),
    });
  }

  function validateHandoffCheckpoint(checkpoint, input) {
    input = input && typeof input === 'object' ? input : {};
    const steps = Array.isArray(input.steps) ? input.steps : [];
    if (!checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint))
      throw typed('HANDOFF_CHECKPOINT_INVALID', 'checkpoint must be an object');
    if (checkpoint.v !== 1) throw typed('HANDOFF_CHECKPOINT_INVALID', 'checkpoint version is unsupported');
    if (checkpoint.tabId !== input.tabId) throw typed('HANDOFF_CHECKPOINT_INVALID', 'checkpoint tab does not match');
    if (checkpoint.stepCount !== steps.length) throw typed('HANDOFF_CHECKPOINT_INVALID', 'checkpoint step count does not match');
    if (checkpoint.stepsDigest !== stepsDigest(steps)) throw typed('HANDOFF_CHECKPOINT_INVALID', 'checkpoint steps digest does not match');
    validateCompleted(checkpoint.completed, checkpoint.nextStep, steps.length);
    return {
      v: 1,
      tabId: checkpoint.tabId,
      nextStep: checkpoint.nextStep,
      stepCount: checkpoint.stepCount,
      stepsDigest: checkpoint.stepsDigest,
      completed: checkpoint.completed.slice(),
    };
  }

  const api = Object.freeze({ classifyChallenge, makeHandoffCheckpoint, validateHandoffCheckpoint });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonChallenge = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
