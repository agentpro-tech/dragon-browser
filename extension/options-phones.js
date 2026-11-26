'use strict';
// 1.9 M2 — the "Phones" panel: what each phone lane needs, and installing what Dragon may install.
// Talks to the local bridge with the paired token; the bridge lets this page call device.* only.
const phones = document.getElementById('phones');
const phonesStatus = document.getElementById('phonesStatus');
const LANE_NAMES = { emu: 'Chrome phone (emulated)', android: 'Android (real Chrome in the Android Emulator)', ios: 'iPhone (real Safari in the iOS Simulator)' };
const STATE_TEXT = { ready: 'Ready', missing: 'Needs install', needs_user: 'Needs a step from you', unsupported: 'Not available on this computer' };

async function bridgeRpc(method, params = {}) {
  const cfg = await chrome.storage.local.get(['dragonRpcToken', 'dragonRpcPorts']).catch(() => ({}));
  const port = Array.isArray(cfg.dragonRpcPorts) && Number.isInteger(Number(cfg.dragonRpcPorts[0])) ? Number(cfg.dragonRpcPorts[0]) : 9233;
  const res = await fetch('http://127.0.0.1:' + port + '/rpc', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + (cfg.dragonRpcToken || '') }, body: JSON.stringify({ method, params }) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));
  return body.result;
}
const gb = (n) => (n / 1e9).toFixed(1) + ' GB';
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };

function render(doc) {
  phones.textContent = '';
  for (const [lane, info] of Object.entries(doc.lanes || {})) {
    const box = el('div'); box.style.cssText = 'border:1px solid #d5dbe5;border-radius:8px;padding:10px 14px;margin:10px 0';
    box.append(el('strong', LANE_NAMES[lane] || lane), el('div', STATE_TEXT[info.state] || info.state, 'muted'));
    const missing = (info.components || []).filter((c) => c.state !== 'ready');
    if (missing.length) {
      const ul = el('ul');
      for (const c of missing) {
        const li = el('li', c.name + (c.fix && c.fix.approxBytes ? ' (~' + gb(c.fix.approxBytes) + ')' : ''));
        if (c.fix && c.fix.kind === 'user' && c.fix.open) { const b = el('button', 'Open'); b.style.marginLeft = '8px'; b.onclick = () => chrome.tabs.create({ url: c.fix.open }); li.append(b); }
        if (c.fix && c.fix.kind === 'license' && c.fix.terms) { const a = el('a', 'terms'); a.href = c.fix.terms; a.target = '_blank'; li.append(' — ', a); }
        ul.append(li);
      }
      box.append(ul);
    }
    if ((lane === 'android' || lane === 'ios') && info.state === 'missing') {
      const needsLicense = missing.some((c) => c.fix && c.fix.kind === 'license');
      const b = el('button', 'Install' + (info.downloadBytes ? ' (~' + gb(info.downloadBytes) + ')' : ''));
      b.onclick = async () => {
        const ok = confirm('Install the ' + (LANE_NAMES[lane] || lane) + ' tools on this Mac?' + (needsLicense ? '\n\nThis accepts the Android SDK License Agreement (developer.android.com/studio/terms).' : ''));
        if (!ok) return;
        try { const r = await bridgeRpc('device.setup', { lane, consent: needsLicense ? { license: true } : true }); phonesStatus.textContent = r.ok ? 'Installing… this can take a while.' : (r.code + ': ' + (r.error || '')); poll(); }
        catch (e) { phonesStatus.textContent = 'Could not start: ' + e.message; }
      };
      box.append(b);
    }
    phones.append(box);
  }
  if (doc.setup && doc.setup.state === 'running') phonesStatus.textContent = 'Installing ' + doc.setup.lane + ': ' + (doc.setup.step || '') + (doc.setup.bytesTotal ? ' ' + Math.round(100 * doc.setup.bytesDone / doc.setup.bytesTotal) + '%' : '');
}
async function check() {
  try { render(await bridgeRpc('device.doctor')); }
  catch (e) { phonesStatus.textContent = 'The Dragon runtime is not answering: ' + e.message; }
}
let polling = null;
function poll() { clearInterval(polling); polling = setInterval(async () => { const doc = await bridgeRpc('device.doctor').catch(() => null); if (!doc) return; render(doc); if (!doc.setup || doc.setup.state !== 'running') clearInterval(polling); }, 3000); }
document.getElementById('phonesCheck').addEventListener('click', check);
