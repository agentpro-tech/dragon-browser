'use strict';
// Dragon Browser 2.0 · handoff-relay.cjs
// 1-Tap Human-in-the-Loop Relay for genuine CAPTCHAs, 2FA/OTP, Passkeys, C3 payments, and Co-Browsing.
// HARD ETHICAL & SECURITY INVARIANT:
//   - Contains ZERO automated CAPTCHA solving or bypass logic.
//   - Every interactive event MUST arrive from a human session presenting a valid, unexpired,
//     single-use 256-bit token (timing-safe SHA-256 verification).
//   - Token is burned atomically on resolution; replay returns HANDOFF_CONSUMED (410).

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function sha256Buf(s) {
  return crypto.createHash('sha256').update(String(s || '')).digest();
}

function clamp01(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

function mapNormalizedPoint(nx, ny, bbox = { x: 0, y: 0, w: 1280, h: 800 }) {
  const bx = Number(bbox && bbox.x) || 0;
  const by = Number(bbox && bbox.y) || 0;
  const bw = Math.max(1, Number(bbox && bbox.w) || 1280);
  const bh = Math.max(1, Number(bbox && bbox.h) || 800);
  return {
    x: Math.round(bx + clamp01(nx) * bw),
    y: Math.round(by + clamp01(ny) * bh),
  };
}

function encodeServerTextFrame(obj) {
  const payload = Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj), 'utf8');
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81; header[1] = 126; header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81; header[1] = 127; header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  return Buffer.concat([header, payload]);
}

function createHandoffRelay({
  publicBaseUrl = 'http://127.0.0.1:9233',
  invokeRpc,
  onResolved = null,
  notifiers = null,
  ttlMs = 300_000,
  clock = () => Date.now(),
} = {}) {
  const baseUrl = String(publicBaseUrl).replace(/\/+$/, '');
  const records = new Map(); // handoffId -> record (insertion-ordered = FIFO Batch Queue)
  const activeSockets = new Set();

  function sweepExpired() {
    const now = clock();
    for (const rec of records.values()) {
      if (rec.status === 'active' && now >= rec.expiresAt) {
        rec.status = 'expired';
        closeSocketsFor(rec);
      }
    }
  }

  function closeSocketsFor(rec) {
    for (const sock of rec.sockets) {
      try { sock.end(); } catch {}
      activeSockets.delete(sock);
    }
    rec.sockets.clear();
    if (rec.frameTimer) { clearInterval(rec.frameTimer); rec.frameTimer = null; }
  }

  function verifyRecordToken(handoffId, token) {
    sweepExpired();
    const rec = records.get(handoffId);
    if (!rec) return { ok: false, status: 404, code: 'HANDOFF_NOT_FOUND' };
    if (rec.status === 'consumed' || rec.status === 'aborted') return { ok: false, status: 410, code: 'HANDOFF_CONSUMED' };
    if (rec.status === 'expired' || clock() >= rec.expiresAt) {
      rec.status = 'expired';
      return { ok: false, status: 410, code: 'HANDOFF_EXPIRED' };
    }
    if (typeof token !== 'string' || !token) return { ok: false, status: 401, code: 'HANDOFF_UNAUTHORIZED' };
    const cand = sha256Buf(token);
    if (cand.length !== rec.tokenHash.length || !crypto.timingSafeEqual(cand, rec.tokenHash)) {
      return { ok: false, status: 401, code: 'HANDOFF_UNAUTHORIZED' };
    }
    return { ok: true, rec };
  }

  async function create({ taskId = null, sessionId = 'default', tabId = 0, lane = 'B', kind = 'captcha', reason = 'Human verification required', bbox = null, checkpoint = null, ttlMs: customTtl } = {}) {
    sweepExpired();
    const handoffId = 'ho-' + crypto.randomBytes(8).toString('hex');
    const token = crypto.randomBytes(24).toString('base64url');
    const now = clock();
    const expiresAt = now + Math.max(5000, Number(customTtl || ttlMs));
    const rec = {
      handoffId,
      taskId,
      sessionId,
      tabId,
      lane,
      kind,
      reason: String(reason || '').slice(0, 240),
      bbox: bbox || { x: 0, y: 0, w: 1280, h: 800 },
      checkpoint,
      tokenHash: sha256Buf(token),
      createdAt: now,
      expiresAt,
      status: 'active',
      outcome: null,
      interactions: 0,
      sockets: new Set(),
      frameTimer: null,
    };
    records.set(handoffId, rec);

    const url = `${baseUrl}/handoff/${handoffId}?t=${encodeURIComponent(token)}`;
    const queue = listQueue();
    if (notifiers && typeof notifiers.notifyHandoff === 'function') {
      await notifiers.notifyHandoff({ handoffId, kind, reason: rec.reason, url, queueSize: queue.length }).catch(() => {});
    }
    return {
      ok: true,
      handoffId,
      token,
      url,
      expiresAt,
      queuePosition: queue.length,
    };
  }

  function listQueue() {
    sweepExpired();
    const out = [];
    for (const rec of records.values()) {
      if (rec.status !== 'active') continue;
      out.push({
        handoffId: rec.handoffId,
        taskId: rec.taskId,
        sessionId: rec.sessionId,
        tabId: rec.tabId,
        kind: rec.kind,
        reason: rec.reason,
        expiresAt: rec.expiresAt,
        interactions: rec.interactions,
      });
    }
    return out;
  }

  async function handleHumanEvent({ handoffId, token, event } = {}) {
    const auth = verifyRecordToken(handoffId, token);
    if (!auth.ok) return auth;
    const rec = auth.rec;
    if (!event || typeof event !== 'object') return { ok: false, code: 'INVALID_EVENT' };
    rec.interactions += 1;

    if (event.type === 'click') {
      const pt = mapNormalizedPoint(event.nx, event.ny, event.fullViewport ? { x: 0, y: 0, w: event.vw || 1280, h: event.vh || 800 } : rec.bbox);
      await invokeRpc('trustedClick', { tabId: rec.tabId, sessionId: rec.sessionId, lane: rec.lane, x: pt.x, y: pt.y });
      return { ok: true, dispatched: 'trustedClick', point: pt };
    }
    if (event.type === 'type' && typeof event.text === 'string') {
      await invokeRpc('trustedType', { tabId: rec.tabId, sessionId: rec.sessionId, lane: rec.lane, text: event.text });
      return { ok: true, dispatched: 'trustedType', length: event.text.length };
    }
    if (event.type === 'key' && typeof event.key === 'string') {
      await invokeRpc('pressKey', { tabId: rec.tabId, sessionId: rec.sessionId, lane: rec.lane, key: event.key });
      return { ok: true, dispatched: 'pressKey', key: event.key };
    }
    if (event.type === 'resolve') {
      return await resolve({ handoffId, token, outcome: event.outcome === 'aborted' ? 'aborted' : 'completed' });
    }
    return { ok: false, code: 'UNSUPPORTED_EVENT' };
  }

  async function resolve({ handoffId, token, outcome = 'completed' } = {}) {
    const auth = verifyRecordToken(handoffId, token);
    if (!auth.ok) return auth;
    const rec = auth.rec;
    // Burn token atomically BEFORE awaiting callbacks so replay is impossible.
    rec.status = outcome === 'aborted' ? 'aborted' : 'consumed';
    rec.outcome = outcome === 'aborted' ? 'aborted' : 'completed';
    rec.resolvedAt = clock();
    closeSocketsFor(rec);

    const receipt = {
      handoffId: rec.handoffId,
      taskId: rec.taskId,
      sessionId: rec.sessionId,
      kind: rec.kind,
      outcome: rec.outcome,
      resolvedBy: 'human_relay',
      interactions: rec.interactions,
      resolvedAt: new Date(rec.resolvedAt).toISOString(),
    };
    if (typeof onResolved === 'function') {
      await Promise.resolve(onResolved({ ...rec, receipt })).catch(() => {});
    }
    return { ok: true, handoffId: rec.handoffId, outcome: rec.outcome, receipt };
  }

  async function handleHttp(req, res) {
    const parsed = new URL(req.url || '/', baseUrl);
    const m = /^\/handoff\/([^/]+)$/.exec(parsed.pathname);
    if (!m || req.method !== 'GET') return false;
    const handoffId = m[1];
    const token = parsed.searchParams.get('t') || '';
    const auth = verifyRecordToken(handoffId, token);
    if (!auth.ok) {
      res.writeHead(auth.status || 401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, code: auth.code }));
      return true;
    }
    const htmlPath = path.join(__dirname, 'ui', 'handoff.html');
    const html = fs.existsSync(htmlPath)
      ? fs.readFileSync(htmlPath, 'utf8')
      : '<!doctype html><html><body><h1>Dragon 2.0 Handoff</h1><canvas id="vp"></canvas></body></html>';
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(html);
    return true;
  }

  function handleUpgrade(req, socket, head) {
    const parsed = new URL(req.url || '/', baseUrl);
    const m = /^\/handoff\/([^/]+)\/ws$/.exec(parsed.pathname);
    if (!m) { socket.destroy(); return; }
    const handoffId = m[1];
    const token = parsed.searchParams.get('t') || '';
    const auth = verifyRecordToken(handoffId, token);
    const key = req.headers['sec-websocket-key'];
    if (!auth.ok || !key) {
      socket.write(`HTTP/1.1 ${auth.status || 401} Unauthorized\r\nConnection: close\r\n\r\n`);
      socket.destroy();
      return;
    }
    const rec = auth.rec;
    const accept = crypto.createHash('sha1').update(key + WS_MAGIC).digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');

    rec.sockets.add(socket);
    activeSockets.add(socket);

    try {
      socket.write(encodeServerTextFrame({
        type: 'meta',
        handoffId: rec.handoffId,
        kind: rec.kind,
        reason: rec.reason,
        bbox: rec.bbox,
        expiresAt: rec.expiresAt,
        queueSize: listQueue().length,
      }));
    } catch {}

    // Stream fresh viewport snapshots at ~2 FPS while human is actively viewing
    const pushFrame = async () => {
      if (rec.status !== 'active' || !rec.sockets.size) return;
      try {
        const cap = await invokeRpc('captureTab', { tabId: rec.tabId, sessionId: rec.sessionId, lane: rec.lane, format: 'jpeg', quality: 65 });
        if (cap && cap.dataUrl) {
          const frame = encodeServerTextFrame({ type: 'frame', dataUrl: cap.dataUrl, ts: Date.now() });
          for (const s of rec.sockets) { try { s.write(frame); } catch {} }
        }
      } catch {}
    };
    pushFrame().catch(() => {});
    if (!rec.frameTimer) {
      rec.frameTimer = setInterval(() => { pushFrame().catch(() => {}); }, 500);
      if (rec.frameTimer.unref) rec.frameTimer.unref();
    }

    let buf = Buffer.alloc(0);
    const consume = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f; let off = 2;
        if (len === 126) { if (buf.length < 4) break; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) break; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        let maskKey = null;
        if (masked) { if (buf.length < off + 4) break; maskKey = buf.subarray(off, off + 4); off += 4; }
        if (buf.length < off + len) break;
        let payload = buf.subarray(off, off + len);
        if (maskKey) { const u = Buffer.alloc(payload.length); for (let i = 0; i < payload.length; i++) u[i] = payload[i] ^ maskKey[i % 4]; payload = u; }
        buf = buf.subarray(off + len);
        if (opcode === 0x8) { try { socket.end(); } catch {} return; }
        if (opcode === 0x1) {
          try {
            const msg = JSON.parse(payload.toString('utf8'));
            handleHumanEvent({ handoffId, token, event: msg }).then((ack) => {
              try { socket.write(encodeServerTextFrame({ type: 'ack', ...ack })); } catch {}
              pushFrame().catch(() => {});
            }).catch(() => {});
          } catch {}
        }
      }
    };
    socket.on('data', consume);
    socket.on('close', () => {
      rec.sockets.delete(socket);
      activeSockets.delete(socket);
      if (!rec.sockets.size && rec.frameTimer) { clearInterval(rec.frameTimer); rec.frameTimer = null; }
    });
    socket.on('error', () => {});
    if (head && head.length) consume(head);
  }

  function shutdown() {
    for (const rec of records.values()) closeSocketsFor(rec);
    for (const s of activeSockets) { try { s.destroy(); } catch {} }
    activeSockets.clear();
  }

  return {
    create,
    listQueue,
    handleHumanEvent,
    resolve,
    handleHttp,
    handleUpgrade,
    shutdown,
  };
}

module.exports = {
  createHandoffRelay,
  mapNormalizedPoint,
};
