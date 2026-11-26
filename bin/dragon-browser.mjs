#!/usr/bin/env node
// Dragon Browser CLI — zero-dependency entrypoint for local bridge, MCP stdio server, and status checks.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const CWS_URL = 'https://chromewebstore.google.com/detail/dragon-browser/dmgoldioklileddehbjpbfacojckfkjo';
const HOME_URL = 'https://dragon.agentpro.tech';

function printHelp() {
  console.log(`Dragon Browser v${PKG.version} — local-first MCP browser control (zero npm deps)

Usage:
  dragon-browser [start] [--port 9233]   Start the local WS + HTTP bridge (127.0.0.1:9233)
  dragon-browser mcp                     Run the stdio MCP server (for Claude Code, Codex, Cursor)
  dragon-browser status [--port 9233]    Inspect live bridge & extension readiness
  dragon-browser service <cmd>           macOS LaunchAgent controller (install|status|rollback|disable)
  dragon-browser --version | --help      Print version or help

Quickstart:
  1. Install the Chrome extension: ${CWS_URL}
  2. Start the bridge:             dragon-browser start
  3. Open standalone console:      http://127.0.0.1:9233/console
  4. Docs & MCP snippets:          ${HOME_URL}
`);
}

function parsePort(argv) {
  const idx = argv.indexOf('--port');
  if (idx !== -1 && argv[idx + 1]) {
    const p = Number(argv[idx + 1]);
    if (Number.isInteger(p) && p > 0 && p <= 65535) return p;
    console.error(`[dragon-browser] invalid --port value: ${argv[idx + 1]}`);
    process.exit(2);
  }
  return Number(process.env.DRAGON_PORT || 9233);
}

function runChild(scriptRel, extraArgs = [], extraEnv = {}) {
  const target = path.join(ROOT, scriptRel);
  const child = spawn(process.execPath, [target, ...extraArgs], {
    stdio: 'inherit',
    env: { ...process.env, ...extraEnv },
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => {
      if (!child.killed) child.kill(sig);
    });
  }
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    process.exit(code ?? 0);
  });
}

async function runStatus(port) {
  const url = `http://127.0.0.1:${port}/status`;
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(3000) });
    const data = await res.json();
    console.log(JSON.stringify({
      ok: true,
      url,
      ready: Boolean(data.ready),
      bridgeVersion: data.bridgeVersion || data.version || null,
      extensionVersion: data.extension?.version || null,
      versionMatch: Boolean(data.versionMatch),
      connected: Boolean(data.extension?.connected || data.ready),
      consoleUrl: `http://127.0.0.1:${port}/console`,
    }, null, 2));
    process.exit(data.ready ? 0 : 1);
  } catch (err) {
    console.log(JSON.stringify({
      ok: false,
      url,
      ready: false,
      error: err?.message || String(err),
      hint: 'Start the local bridge with: dragon-browser start',
    }, null, 2));
    process.exit(1);
  }
}

const argv = process.argv.slice(2);
const cmd = argv[0] || 'start';

if (cmd === '-h' || cmd === '--help' || cmd === 'help') {
  printHelp();
  process.exit(0);
}
if (cmd === '-v' || cmd === '--version' || cmd === 'version') {
  console.log(PKG.version);
  process.exit(0);
}
if (cmd === 'mcp') {
  runChild('mcp-server.mjs', argv.slice(1));
} else if (cmd === 'status') {
  await runStatus(parsePort(argv.slice(1)));
} else if (cmd === 'service') {
  runChild('tools/macos-service.mjs', argv.slice(1));
} else if (cmd === 'start' || cmd.startsWith('--')) {
  const port = parsePort(argv);
  const tokenPath = path.join(process.env.DRAGON_AUTH_DIR || path.join(os.homedir(), '.dragon-browser', 'auth'), 'token');
  console.error(`[dragon-browser] v${PKG.version} starting local bridge on http://127.0.0.1:${port}`);
  console.error(`[dragon-browser] Console:   http://127.0.0.1:${port}/console`);
  console.error(`[dragon-browser] Auth file: ${tokenPath}`);
  console.error(`[dragon-browser] Extension: ${CWS_URL}`);
  runChild('server.js', [], { DRAGON_PORT: String(port) });
} else {
  console.error(`[dragon-browser] unknown command: ${cmd}\n`);
  printHelp();
  process.exit(2);
}
