'use strict';
// Dragon Browser 2.0 · smart-router.cjs
// 4-Lane Execution Priority Router:
//   0A_OAUTH_API      (~120ms, zero UI)
//   0B_WEBMCP         (~150ms, structured site-native tool)
//   0C_XRAY           (~80ms, live-session JSON API tool)
//   1_COMPILED_FLOW   (~300ms, 0-LLM parameterized skill)
//   1_UI              (fallback GUI/Reflex/LLM)
// Strict QA sessions stay on UI verification path so visual/DOM QA is never silently bypassed.

function createSmartRouter({ oauthConnectors = null, webmcp = null, xray = null, autoCompiler = null } = {}) {
  function plan({ origin = '', url = '', intent = '', methodHint = null, webmcpTools = [], strict = false, allowFastInStrict = false } = {}) {
    const resolvedOrigin = origin || (() => { try { return new URL(url).origin; } catch { return ''; } })();

    // Hard QA invariant: strict sessions verify real UI unless caller explicitly opts into fast lane.
    if (strict && !allowFastInStrict) {
      return {
        lane: '1_UI',
        candidate: null,
        estimatedMs: 900,
        reason: 'STRICT_QA_UI_VERIFICATION',
      };
    }

    // Lane 0A · Direct OAuth API connector
    if (oauthConnectors && typeof oauthConnectors.find === 'function') {
      const apiMatches = oauthConnectors.find({ origin: resolvedOrigin, url, intent }) || [];
      if (apiMatches.length > 0) {
        return {
          lane: '0A_OAUTH_API',
          candidate: apiMatches[0],
          estimatedMs: 120,
          reason: 'DIRECT_OAUTH_API_AVAILABLE',
        };
      }
    }

    // Lane 0B · WebMCP native site tool
    const normWebmcp = Array.isArray(webmcpTools) && webmcpTools.length
      ? (webmcp && typeof webmcp.normalizeCatalog === 'function' ? webmcp.normalizeCatalog(webmcpTools) : webmcpTools)
      : [];
    if (normWebmcp.length > 0) {
      return {
        lane: '0B_WEBMCP',
        candidate: normWebmcp[0],
        candidates: normWebmcp,
        estimatedMs: 150,
        reason: 'WEBMCP_NATIVE_TOOL_AVAILABLE',
      };
    }

    // Lane 0C · Network X-Ray compiled JSON tool
    if (xray && typeof xray.listTools === 'function' && resolvedOrigin) {
      const xrayTools = xray.listTools({ origin: resolvedOrigin }) || [];
      const preferred = methodHint
        ? xrayTools.find((t) => t.method === String(methodHint).toUpperCase())
        : (xrayTools.find((t) => t.readOnly) || xrayTools[0]);
      if (preferred) {
        return {
          lane: '0C_XRAY',
          candidate: preferred,
          candidates: xrayTools,
          estimatedMs: 80,
          reason: 'NETWORK_XRAY_TOOL_AVAILABLE',
        };
      }
    }

    // Lane 1A · Compiled 0-LLM Skill
    if (autoCompiler && typeof autoCompiler.matchForUrl === 'function' && (url || resolvedOrigin)) {
      const skills = autoCompiler.matchForUrl({ url: url || resolvedOrigin, intent }) || [];
      if (skills.length > 0) {
        return {
          lane: '1_COMPILED_FLOW',
          candidate: skills[0],
          candidates: skills,
          estimatedMs: 300,
          reason: 'COMPILED_0LLM_SKILL_AVAILABLE',
        };
      }
    }

    // Lane 1B · Standard GUI / Reflex / System-2 fallback
    return {
      lane: '1_UI',
      candidate: null,
      estimatedMs: 1200,
      reason: 'UI_FALLBACK',
    };
  }

  return { plan };
}

module.exports = { createSmartRouter };
