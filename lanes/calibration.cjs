'use strict';
// BA-1.9 FR-M4.4 — page CSS px <-> screen mapping for lanes whose input is a real screen touch (the iOS
// Simulator's HID stream, Android's `input tap`). A transparent layer over the page records where two
// screen taps land; the two pairs give a linear map per axis. The map is keyed on the viewport (size,
// visual-viewport offset, orientation), so a resize, a hidden URL bar or a rotation recalibrates it.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const VIEWPORT_KEY = '[innerWidth, innerHeight, window.visualViewport ? Math.round(visualViewport.offsetTop) : 0, screen.orientation ? screen.orientation.type : ""].join(",")';
const LAYER_ON = `(() => { const d = document.createElement('div'); d.id = '__dragon_cal'; d.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:transparent;touch-action:none';
  window.__dragonCal = []; d.addEventListener('touchstart', (e) => { const t = e.touches[0]; window.__dragonCal.push([t.clientX, t.clientY]); e.preventDefault(); }, { passive: false });
  document.documentElement.appendChild(d); return true; })()`;
const LAYER_OFF = '(() => { const r = window.__dragonCal || []; const d = document.getElementById("__dragon_cal"); if (d) d.remove(); return r; })()';

// lane: { evaluate(expr) }; screenPoints: two points in the lane's screen units; tapScreen(point) taps one.
async function calibrate(lane, screenPoints, tapScreen) {
  // A tap the device drops (a screen still settling) is asked again, on the same layer; so is a round
  // during which the page moved (a URL bar hiding), since its taps mix two layouts. The map is keyed
  // on the viewport as it was while the taps landed.
  let got = [], key = null, moved = false;
  await lane.evaluate(LAYER_ON);
  try {
    for (let round = 0; round < 3; round++) {
      await lane.evaluate('window.__dragonCal = []');
      const before = await lane.evaluate(VIEWPORT_KEY);
      for (const p of screenPoints) { await tapScreen(p); await sleep(250); }
      got = await lane.evaluate('window.__dragonCal || []');
      const after = await lane.evaluate(VIEWPORT_KEY);
      moved = before !== after; key = before;
      if (Array.isArray(got) && got.length >= 2 && !moved) break;
      await sleep(500);
    }
  } finally { await lane.evaluate(LAYER_OFF).catch(() => {}); }
  if (moved) throw Object.assign(new Error('the page kept moving while calibrating (viewport changed during the taps)'), { code: 'DEVICE_CALIBRATION_STALE' });
  if (!Array.isArray(got) || got.length < 2) throw Object.assign(new Error('calibration taps did not reach the page (' + (Array.isArray(got) ? got.length : 0) + ' of ' + screenPoints.length + ' landed)'), { code: 'DEVICE_CALIBRATION_STALE' });
  const [p0, p1] = screenPoints;
  const ax = (got[1][0] - got[0][0]) / (p1.x - p0.x), bx = got[0][0] - ax * p0.x;
  const ay = (got[1][1] - got[0][1]) / (p1.y - p0.y), by = got[0][1] - ay * p0.y;
  if (!isFinite(ax) || !isFinite(ay) || !ax || !ay) throw Object.assign(new Error('calibration taps gave no usable map: screen ' + JSON.stringify(screenPoints.map((q) => [Math.round(q.x), Math.round(q.y)])) + ' landed at ' + JSON.stringify(got)), { code: 'DEVICE_CALIBRATION_STALE' });
  return { ax, bx, ay, by, key, at: Date.now() };
}
const toScreen = (cal, p) => ({ x: (p.x - cal.bx) / cal.ax, y: (p.y - cal.by) / cal.ay });

module.exports = { VIEWPORT_KEY, calibrate, toScreen };
