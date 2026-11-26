(function installDragonChallengeVisibility(root) {
  'use strict';
  // 1.8 A1 (BA-1.8-Agent-Control §A1): a challenge only stops an agent when a person is actually needed.
  // classifyChallenge (challenge-core.js, B3, unchanged) says WHICH kind of marker is on the page. This module says
  // whether it BLOCKS: a visible checkbox / image challenge / interstitial does; an invisible reCAPTCHA (v3 badge,
  // size=invisible, 0x0 ad iframe, hidden bframe) does not. Observe-only: no solver, no token, nothing is clicked.
  // Input (collected by detectChallenge): frames[{url, w, h, visible}], marks[{selector, w, h, visible}].
  const PROVIDER = [
    { type: 'recaptcha', re: /(?:google\.com|recaptcha\.net)\/recaptcha\//i },
    { type: 'hcaptcha', re: /hcaptcha\.com\/captcha/i },
    { type: 'turnstile', re: /challenges\.cloudflare\.com\/.*turnstile/i },
  ];
  const providerOf = (url) => (PROVIDER.find((p) => p.re.test(String(url || ''))) || {}).type || null;
  const invisibleSize = (url) => /[?&]size=invisible\b/i.test(String(url || ''));
  const shown = (g, minW, minH) => !!g && g.visible === true && Number(g.w) >= minW && Number(g.h) >= minH;

  function assessChallenge(input) {
    input = input && typeof input === 'object' ? input : {};
    const frames = Array.isArray(input.frames) ? input.frames : [];
    const marks = Array.isArray(input.marks) ? input.marks : [];
    const blocking = [], passive = [];
    for (const f of frames) {
      const type = providerOf(f.url);
      if (!type) continue;
      const bframe = /\/bframe\b/i.test(String(f.url || ''));
      const why = bframe ? 'image challenge' : 'widget';
      // An image challenge (bframe) shows big; a checkbox widget is ~300x74. Invisible ones never count.
      const isBlocking = !invisibleSize(f.url) && (bframe ? shown(f, 150, 150) : shown(f, 60, 40));
      (isBlocking ? blocking : passive).push({ type, kind: why, w: Math.round(Number(f.w) || 0), h: Math.round(Number(f.h) || 0), visible: f.visible === true });
    }
    for (const m of marks) {
      const sel = String(m.selector || '').toLowerCase();
      if (/#challenge-form|\.cf-challenge/.test(sel)) { blocking.push({ type: 'interstitial', kind: 'page' }); continue; }
      // A code field the user can see blocks (B3 contract: the next input waits for the person); a hidden one does not.
      if (/one-time-code|otp|verification-code|mfa/.test(sel)) { (shown(m, 1, 1) ? blocking : passive).push({ type: 'mfa', kind: 'code field', visible: m.visible === true }); continue; }
      // div.g-recaptcha / .h-captcha / .cf-turnstile containers are placed on purpose: shown at all = blocks (B3 contract).
      // [data-sitekey][data-callback] is the invisible-v2 binding on a normal button and never blocks by itself.
      const type = /recaptcha/.test(sel) ? 'recaptcha' : /hcaptcha/.test(sel) ? 'hcaptcha' : /turnstile/.test(sel) ? 'turnstile' : 'unknown';
      const container = /div\.g-recaptcha|\.h-captcha|\.cf-turnstile/.test(sel);
      (container && shown(m, 1, 1) ? blocking : passive).push({ type, kind: container ? 'widget' : 'binding', visible: m.visible === true });
    }
    return { blocking: blocking.length > 0, blockers: blocking, passive };
  }
  // Does this step list put text into the page (the only thing an OTP field needs a person for)?
  function stepsType(steps) {
    const TYPE_KEYS = ['type', 'fill', 'typeText', 'trustedType', 'text', 'insertText'];
    const walk = (list) => (Array.isArray(list) ? list : []).some((s) => s && typeof s === 'object' && (TYPE_KEYS.some((k) => k in s) || (Array.isArray(s.do) && walk(s.do))));
    return walk(steps);
  }
  // Final word for `do`: strict (QA) sessions keep B3 behaviour (any detected marker hands off); otherwise only a marker
  // a person can see and must act on.
  function mustHandOff(classified, assessed, gate) {
    if (!classified || !classified.detected) return false;
    if (gate && gate.strict) return true;
    return !!(assessed && assessed.blocking);
  }
  const api = Object.freeze({ assessChallenge, stepsType, mustHandOff });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.DragonChallengeVisibility = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
