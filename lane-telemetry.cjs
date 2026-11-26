'use strict';
// BA-1.9 FR-M5.3 — how long each action takes on each lane, kept on this Mac only.
// One JSON line per RPC in ~/.dragon-browser/telemetry/rpc-YYYY-MM-DD.jsonl: time, method, lane, durMs,
// ok. No page content, URLs or parameters are written. DRAGON_TELEMETRY=0 turns it off;
// DRAGON_TELEMETRY_DIR moves it. `telemetry.summary` gives p50/p90 per lane and method.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const DIR = () => process.env.DRAGON_TELEMETRY_DIR || path.join(os.homedir(), '.dragon-browser', 'telemetry');
// Off when asked, and inside a test run that did not point it at its own folder (a test bridge must
// not write into the real ~/.dragon-browser).
const off = () => process.env.DRAGON_TELEMETRY === '0' || (!!process.env.NODE_TEST_CONTEXT && !process.env.DRAGON_TELEMETRY_DIR);
const day = (t) => new Date(t).toISOString().slice(0, 10);
const SKIP = new Set(['telemetry.summary', 'help', 'status']);

let queue = []; let flushing = false;
function flush() {
  if (flushing || !queue.length) return; flushing = true;
  const batch = queue; queue = [];
  const byFile = new Map();
  for (const r of batch) { const f = path.join(DIR(), 'rpc-' + day(r.t) + '.jsonl'); byFile.set(f, (byFile.get(f) || '') + JSON.stringify(r) + '\n'); }
  let left = byFile.size;
  const done = () => { if (--left <= 0) { flushing = false; if (queue.length) setImmediate(flush); } };
  try { fs.mkdirSync(DIR(), { recursive: true, mode: 0o700 }); } catch {}
  for (const [f, text] of byFile) fs.appendFile(f, text, { mode: 0o600 }, done);
}

// The lane an answer came from: phone lanes say so in their result; an emulated phone tab reports its
// applied identity; everything else ran in desktop Chrome.
function laneOf(result) {
  if (!result || typeof result !== 'object') return 'chrome';
  if (typeof result.lane === 'string') return result.lane;
  if (result.applied && typeof result.applied.lane === 'string') return result.applied.lane;
  return 'chrome';
}

function record(method, result, durMs, at = Date.now()) {
  if (off() || !method || SKIP.has(method)) return;
  const ok = !(result && typeof result === 'object' && result.ok === false);
  queue.push({ t: at, method: String(method).slice(0, 60), lane: laneOf(result), durMs: Math.max(0, Math.round(Number(durMs) || 0)), ok });
  setImmediate(flush);
}

function pct(sorted, p) { if (!sorted.length) return null; return sorted[Math.min(sorted.length - 1, Math.ceil(p / 100 * sorted.length) - 1)]; }

function summary(opts = {}) {
  const days = Math.max(1, Math.min(31, Number(opts.days) || 1));
  const groups = new Map(); let lines = 0, bad = 0;
  for (let i = 0; i < days; i++) {
    const f = path.join(DIR(), 'rpc-' + day(Date.now() - i * 86400000) + '.jsonl');
    let text = ''; try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    for (const line of text.split('\n')) {
      if (!line) continue; let r; try { r = JSON.parse(line); } catch { bad++; continue; }
      if (opts.lane && r.lane !== opts.lane) continue;
      if (opts.method && r.method !== opts.method) continue;
      lines++; const k = r.lane + ' ' + r.method; const g = groups.get(k) || { lane: r.lane, method: r.method, ms: [], failed: 0 };
      g.ms.push(r.durMs); if (!r.ok) g.failed++; groups.set(k, g);
    }
  }
  const rows = [...groups.values()].map((g) => { const s = g.ms.sort((a, b) => a - b); return { lane: g.lane, method: g.method, count: s.length, failed: g.failed, p50: pct(s, 50), p90: pct(s, 90), max: s[s.length - 1] }; })
    .sort((a, b) => (a.lane + a.method < b.lane + b.method ? -1 : 1));
  return { ok: true, days, dir: DIR(), enabled: !off(), records: lines, unreadable: bad, rows };
}

module.exports = { record, summary, laneOf, _flushNow: () => new Promise((r) => { flush(); const w = () => (flushing || queue.length ? setTimeout(w, 10) : r()); w(); }) };
