'use strict';
// QA identity reads (eval lane, 2026-10-29). A deployed-build identity check needs a few facts from a page and its
// traffic, not the page itself. Team QA's verifier read the whole outerHTML (getPageHtml) and every request
// (getNetwork) out of the root's transcript to find one Vite module entry or one Next.js buildId, the page's assets
// and one 2xx/3xx request to the backend: 23 reads of each, about 250,000 characters, in one canary run.
//
// getPageIdentity reads the HTML exactly as getPageHtml does and returns only:
//   html_sha256 / html_length / html_bytes   the HTML that was read (sha256 of its UTF-8 bytes)
//   complete    the read starts at <html and ends at </html>, and carries no cut marker
//   truncated   the page was longer than the read (Dragon cut it and appended its marker)
//   scripts     every <script …>…</script> block in document order: its raw attributes, and for a block whose
//               attributes name __NEXT_DATA__, whether its body is JSON and the buildId it carries
//   tags        every <script …> / <link …> start tag in document order: tag name and raw attributes
// The two scans are the verifier's own first stage, with the same regular expressions in the same order, so a
// verifier that derives the identity from these parts reaches the answer it would reach from the whole HTML.
// getNetwork {summary:true} returns the window's counts per origin instead of every request: requests that
// succeeded (2xx/3xx, not failed, no error text, a timestamp) with the latest such timestamp, failed ones, others.
// Nothing here decides a verdict; both reads are observe-only and keep the evidence envelope.

const crypto = require('node:crypto');

const MAX_HTML_CHARS = 1048576;
const MAX_PARTS = 2000;
const TRUNCATED_MARKER = '<!-- truncated -->';
const NEXT_DATA = '__NEXT_DATA__';
// Large enough for any window the verifier accepts from a plain getNetwork (maxBytes ≤ 200000); the extension caps
// a request at 256 KiB and says so with truncated/omitted, which the summary keeps.
const NETWORK_SUMMARY_BYTES = 262144;

function typed(code, message) { const error = new Error(message); error.code = code; return error; }

function htmlOf(value) {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof value.value === 'string') return value.value;
  return null;
}

function nextDataOf(body) {
  try {
    const data = JSON.parse(body);
    return { json: true, build_id: data && typeof data.buildId === 'string' ? data.buildId : null };
  } catch {
    return { json: false, build_id: null };
  }
}

function pageIdentity(value) {
  const html = htmlOf(value);
  if (html == null) throw typed('PAGE_IDENTITY_NO_HTML', 'getPageIdentity: the page read returned no HTML');
  const scripts = [], tags = [];
  let omitted = 0;
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    if (scripts.length >= MAX_PARTS) { omitted++; continue; }
    scripts.push(m[1].includes(NEXT_DATA) ? { attrs: m[1], next_data: nextDataOf(m[2]) } : { attrs: m[1] });
  }
  for (const m of html.matchAll(/<(script|link)\b([^>]*)>/gi)) {
    if (tags.length >= MAX_PARTS) { omitted++; continue; }
    tags.push({ tag: m[1].toLowerCase(), attrs: m[2] });
  }
  return {
    v: 1,
    html_sha256: crypto.createHash('sha256').update(html, 'utf8').digest('hex'),
    html_length: html.length,
    html_bytes: Buffer.byteLength(html, 'utf8'),
    complete: /^<html\b/i.test(html.trim()) && /<\/html>\s*$/i.test(html) && !html.includes(TRUNCATED_MARKER),
    truncated: html.length > MAX_HTML_CHARS && html.endsWith(TRUNCATED_MARKER),
    scripts,
    tags,
    omitted,
  };
}

function originOf(url) {
  try { return new URL(String(url)).origin; } catch { return 'invalid'; }
}

function networkSummary(raw) {
  const requests = raw && Array.isArray(raw.requests) ? raw.requests : [];
  const rows = new Map();
  for (const v of requests) {
    const origin = originOf(v && v.url);
    const row = rows.get(origin) || { origin, ok: 0, failed: 0, other: 0, last_ok_t: null };
    const status = v && v.status;
    if (v && !v.failed && !v.errorText && Number.isFinite(v.t) && Number.isInteger(status) && status >= 200 && status < 400) {
      row.ok++;
      if (row.last_ok_t == null || v.t > row.last_ok_t) row.last_ok_t = v.t;
    } else if (v && (v.failed || v.errorText || (Number.isInteger(status) && status >= 400))) row.failed++;
    else row.other++;
    rows.set(origin, row);
  }
  return {
    summary: true,
    count: requests.length,
    cursor: raw && raw.cursor,
    truncated: !!(raw && raw.truncated),
    omitted: raw && Number.isInteger(raw.omitted) ? raw.omitted : 0,
    origins: [...rows.values()].sort((a, b) => (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0)),
  };
}

module.exports = { MAX_HTML_CHARS, MAX_PARTS, NETWORK_SUMMARY_BYTES, TRUNCATED_MARKER, pageIdentity, networkSummary };
