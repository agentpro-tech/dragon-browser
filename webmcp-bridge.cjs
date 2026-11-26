'use strict';
// Dragon Browser 2.0 · webmcp-bridge.cjs
// Lane 0B: Discovers & invokes W3C/Chromium WebMCP tools (`document.modelContext` / `navigator.modelContext`
// and declarative `[toolname]` forms) with C3 protection on consequential tools.

const dangerCore = require('./danger-core.cjs');

function buildDiscoverScript() {
  return `(() => {
  const ctx = (typeof navigator !== 'undefined' && navigator.modelContext) || (typeof document !== 'undefined' && document.modelContext) || null;
  const imperative = [];
  if (ctx && typeof ctx.listTools === 'function') {
    for (const t of (ctx.listTools() || [])) {
      imperative.push({
        source: 'imperative',
        name: String(t.name || ''),
        description: String(t.description || ''),
        inputSchema: t.inputSchema || null,
        annotations: t.annotations || {},
      });
    }
  }
  const declarative = [];
  if (typeof document !== 'undefined' && document.querySelectorAll) {
    for (const form of document.querySelectorAll('form[toolname]')) {
      declarative.push({
        source: 'declarative',
        name: String(form.getAttribute('toolname') || ''),
        description: String(form.getAttribute('tooldescription') || ''),
        annotations: { consequentialHint: form.getAttribute('method')?.toLowerCase() === 'post' },
      });
    }
  }
  return { supported: Boolean(ctx) || declarative.length > 0, tools: imperative.concat(declarative) };
})()`;
}

function normalizeCatalog(raw) {
  const list = Array.isArray(raw) ? raw : (raw && Array.isArray(raw.tools) ? raw.tools : []);
  const out = [];
  for (const item of list) {
    if (!item || typeof item.name !== 'string' || !item.name.trim()) continue;
    const ann = (item.annotations && typeof item.annotations === 'object') ? item.annotations : {};
    const inferredDanger = dangerCore.stepIsDangerous({ click: `${item.name} ${item.description || ''}` });
    const consequentialHint = Boolean(ann.consequentialHint || item.consequentialHint || inferredDanger);
    const readOnlyHint = consequentialHint ? false : Boolean(ann.readOnlyHint || item.readOnlyHint);
    out.push({
      name: item.name.trim().slice(0, 120),
      description: String(item.description || '').slice(0, 400),
      inputSchema: item.inputSchema || null,
      readOnlyHint,
      consequentialHint,
      source: item.source || 'imperative',
    });
  }
  return out;
}

function buildInvokeScript({ tool, name, args = {}, c3Approved = false } = {}) {
  const toolName = (tool && tool.name) || name;
  if (!toolName) return { ok: false, code: 'WEBMCP_TOOL_REQUIRED', error: 'missing WebMCP tool name' };
  const consequential = Boolean((tool && tool.consequentialHint) || dangerCore.stepIsDangerous({ click: toolName }));
  if (consequential && c3Approved !== true) {
    return {
      ok: false,
      code: 'WEBMCP_CONSEQUENTIAL_REQUIRES_C3',
      error: `Consequential WebMCP tool "${toolName}" requires explicit C3 approval`,
      toolName,
    };
  }
  const script = `(async () => {
  const ctx = (typeof navigator !== 'undefined' && navigator.modelContext) || (typeof document !== 'undefined' && document.modelContext) || null;
  if (!ctx || typeof ctx.callTool !== 'function') return { ok: false, code: 'WEBMCP_UNAVAILABLE' };
  const result = await ctx.callTool(${JSON.stringify(toolName)}, ${JSON.stringify(args || {})});
  return { ok: true, tool: ${JSON.stringify(toolName)}, result };
})()`;
  return { ok: true, toolName, consequential, script };
}

module.exports = {
  buildDiscoverScript,
  normalizeCatalog,
  buildInvokeScript,
};
