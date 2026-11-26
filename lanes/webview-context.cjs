'use strict';
// BA-1.10 N4 — the web part of a hybrid app. A debuggable WebView inside the app (Android:
// WebView.setWebContentsDebuggingEnabled(true) opens the socket webview_devtools_remote_<pid>;
// iOS: WKWebView.isInspectable shows it to the Web Inspector) is driven over CDP like a page, so
// every web step of Dragon works in it. Touches still go through the screen (the driver's real
// taps, at the WebView's place on screen); typing goes through CDP Input.insertText.
const { CdpClient } = require('./cdp-client.cjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class WebViewContext {
  constructor({ id, cdp, native, bounds, k, lane, engine, target, onClose }) {
    Object.assign(this, { id, cdp, native, bounds, k, lane, engine, target, onClose });
  }
  static async open(s, target, bounds) {
    const cdp = await new CdpClient(target.webSocketDebuggerUrl).connect();
    try { await cdp.send('Page.enable', {}, 5000); } catch {}
    try { await cdp.send('Runtime.enable', {}, 5000); } catch {}
    const ctx = new WebViewContext({ id: target.contextId, cdp, native: s.native, bounds, k: 1, lane: s.lane, engine: s.lane === 'ios' ? 'webkit-ios-webview' : 'blink-android-webview', target, onClose: target.onClose });
    // CSS px → screen units: Android screens are in device px (devicePixelRatio), iOS in points (1).
    if (s.native.platform === 'android') { const dpr = Number(await ctx.evaluate('devicePixelRatio')) || 1; ctx.k = dpr; }
    return ctx;
  }
  async evaluate(expression) {
    const r = await this.cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw Object.assign(new Error('page script failed: ' + (r.exceptionDetails.exception && r.exceptionDetails.exception.description || r.exceptionDetails.text)), { code: 'EVAL_FAILED' });
    return r.result ? r.result.value : undefined;
  }
  async navigate(url) {
    await this.cdp.send('Page.navigate', { url: String(url) });
    for (let i = 0; i < 60; i++) { await sleep(250); try { if ((await this.evaluate('document.readyState')) === 'complete') break; } catch {} }
    return { url: await this.evaluate('location.href').catch(() => url) };
  }
  // A real touch on the screen, where the WebView shows that CSS point.
  // getBoundingClientRect is in layout-viewport px; what shows is the visual viewport, which moves
  // (and zooms) when the soft keyboard comes up on iOS: map through it.
  async toScreen(x, y) {
    const vv = await this.evaluate('window.visualViewport ? { l: visualViewport.offsetLeft, t: visualViewport.offsetTop, s: visualViewport.scale } : null').catch(() => null);
    const l = vv ? vv.l : 0, t = vv ? vv.t : 0, sc = vv && vv.s ? vv.s : 1;
    return { x: this.bounds.x + (x - l) * sc * this.k, y: this.bounds.y + (y - t) * sc * this.k };
  }
  async tap(x, y, holdMs = 60) {
    const p = await this.toScreen(x, y); const sx = p.x, sy = p.y;
    await this.native.tap(sx, sy, holdMs);
    return { input: 'screen', screen: { x: Math.round(sx), y: Math.round(sy) } };
  }
  // Safari's Web Inspector has no Input domain (iOS 27, measured 19/11): there, touches and typing go
  // through the device (HID touch, pasteboard + Cmd-V), as a person would.
  get viaDevice() { return this.native.platform === 'ios'; }
  async touch(type, points) {
    if (this.viaDevice && this.native.hidReady && this.native.hidReady()) {
      const p = (points && points[0]) || this.lastTouch || { x: 0, y: 0 };
      if (points && points[0]) this.lastTouch = points[0];
      this.native.hid(type === 'touchStart' ? 'begin' : type === 'touchMove' ? 'move' : 'end', this.bounds.x + p.x * this.k, this.bounds.y + p.y * this.k);
      return;
    }
    await this.cdp.send('Input.dispatchTouchEvent', { type, touchPoints: (points || []).map((p) => ({ x: Math.round(p.x), y: Math.round(p.y) })) });
  }
  async insertText(text) {
    if (this.viaDevice) return this.native.typeText(String(text));
    await this.cdp.send('Input.insertText', { text: String(text) });
  }
  // No Cmd-A in a WebView: on iOS it opens the edit menu, and the next tap only closes the menu
  // (19/11: the tap on "Lưu ghi chú" never reached the page). The page script's select() is enough.
  async selectAll() {}
  async key(key) {
    if (this.viaDevice) return this.native.key(key);
    const map = { Enter: { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' }, Tab: { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 }, Backspace: { key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 }, Escape: { key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 } };
    const k = map[key] || { key, text: key.length === 1 ? key : undefined };
    await this.cdp.send('Input.dispatchKeyEvent', { type: k.text ? 'keyDown' : 'rawKeyDown', ...k });
    await this.cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: k.key, code: k.code, windowsVirtualKeyCode: k.windowsVirtualKeyCode });
  }
  async screenshot(scope) {
    if (scope === 'device') return this.native.screenshot();
    const r = await this.cdp.send('Page.captureScreenshot', { format: 'png' }, 20000);
    return 'data:image/png;base64,' + r.data;
  }
  async rotate(to) { throw Object.assign(new Error('rotate from the native context'), { code: 'NATIVE_CONTEXT' }); }
  async close() { try { this.cdp.close(); } catch {} try { if (this.onClose) await this.onClose(); } catch {} }
}

module.exports = { WebViewContext };
