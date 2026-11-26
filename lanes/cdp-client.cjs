'use strict';
// Minimal Chrome DevTools Protocol client over Node's built-in WebSocket (zero-dep, like Lane B).
class CdpClient {
  constructor(wsUrl, opts = {}) { this.wsUrl = wsUrl; this.i = 0; this.pend = new Map(); this.handlers = new Map(); this.timeoutMs = opts.timeoutMs || 15000; }
  connect() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.wsUrl);
      const timer = setTimeout(() => reject(new Error('CDP connect timeout ' + this.wsUrl)), 10000);
      this.ws.addEventListener('open', () => { clearTimeout(timer); resolve(this); });
      this.ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('CDP websocket error ' + this.wsUrl)); });
      this.ws.addEventListener('close', () => { for (const { reject: rej } of this.pend.values()) rej(Object.assign(new Error('CDP connection closed'), { code: 'DEVICE_INSPECTOR_LOST' })); this.pend.clear(); this.closed = true; });
      this.ws.addEventListener('message', (ev) => {
        let m; try { m = JSON.parse(ev.data); } catch { return; }
        if (m.id && this.pend.has(m.id)) { const { resolve: res, reject: rej } = this.pend.get(m.id); this.pend.delete(m.id); m.error ? rej(Object.assign(new Error(m.error.message || JSON.stringify(m.error)), { cdp: m.error })) : res(m.result); }
        else if (m.method && this.handlers.has(m.method)) for (const fn of this.handlers.get(m.method)) { try { fn(m.params); } catch {} }
      });
    });
  }
  on(method, fn) { if (!this.handlers.has(method)) this.handlers.set(method, []); this.handlers.get(method).push(fn); }
  send(method, params = {}, timeoutMs) {
    if (this.closed) return Promise.reject(Object.assign(new Error('CDP connection closed'), { code: 'DEVICE_INSPECTOR_LOST' }));
    const id = ++this.i;
    return new Promise((resolve, reject) => {
      this.pend.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
      setTimeout(() => { if (this.pend.has(id)) { this.pend.delete(id); reject(new Error('CDP timeout ' + method)); } }, timeoutMs || this.timeoutMs);
    });
  }
  close() { try { this.ws.close(); } catch {} }
}
module.exports = { CdpClient };
