'use strict';
const tokenInput = document.getElementById('token');
const status = document.getElementById('status');
chrome.storage.local.get(['dragonRpcToken']).then((data) => { tokenInput.value = data.dragonRpcToken || ''; });
document.getElementById('save').addEventListener('click', async () => {
  const token = tokenInput.value.trim();
  if (!/^[0-9a-f]{64}$/i.test(token)) { status.textContent = 'Token must be the 64-character hex value printed by the bridge.'; return; }
  await chrome.storage.local.set({ dragonRpcToken: token });
  status.textContent = 'Saved. Reload the extension to reconnect with the new token.';
});

// D2: pair with the local bridge without copying a token. The bridge answers this extension's Origin only, after the
// person allows it in a dialog on the Mac; the token goes straight into extension storage and the bridge reconnects.
const connectStatus = document.getElementById('connectStatus');
document.getElementById('connect').addEventListener('click', async () => {
  connectStatus.textContent = 'Waiting for you to allow it in the dialog on your Mac…';
  try {
    const cfg = await chrome.storage.local.get(['dragonRpcPorts']).catch(() => ({}));
    const port = Array.isArray(cfg.dragonRpcPorts) && Number.isInteger(Number(cfg.dragonRpcPorts[0])) ? Number(cfg.dragonRpcPorts[0]) : 9233;
    const response = await fetch('http://127.0.0.1:' + port + '/pair', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    const body = await response.json().catch(() => ({}));
    if (!response.ok || !/^[0-9a-f]{64}$/i.test(String(body.token || ''))) { connectStatus.textContent = 'Not connected: ' + (body.code || response.status) + (body.suggestedAction ? ' (' + body.suggestedAction + ')' : ''); return; }
    await chrome.storage.local.set({ dragonRpcToken: body.token });
    tokenInput.value = body.token;
    connectStatus.textContent = 'Connected. The extension reconnects to the bridge now.';
  } catch {
    connectStatus.textContent = 'The Dragon runtime is not answering on this Mac. Install or start it, then try again.';
  }
});
