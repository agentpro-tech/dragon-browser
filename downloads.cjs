// Bridge-owned download filesystem boundary. The MV3 extension observes CDP
// lifecycle events; only this Node process resolves paths and reads bytes.
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { containedPath } = require("./capabilities.cjs");

const OUTPUT_ROOT = process.env.DRAGON_OUT_DIR || path.join(os.homedir(), ".dragon", "out");
const ARTIFACT_REGISTRY = ".artifacts.jsonl";
const ARTIFACT_TTL_MS = 24 * 60 * 60 * 1000;

function resolveDownloadDir(dir = "downloads") {
  let target;
  const requested = dir == null || dir === "" ? "downloads" : dir;
  try { target = containedPath(OUTPUT_ROOT, requested); }
  catch (cause) {
    const error = new Error("download directory containment refused: " + String(cause && cause.message || cause));
    error.code = cause && cause.code || "PATH_OUTSIDE_ROOT";
    throw error;
  }
  fs.mkdirSync(target, { recursive: true });
  return target;
}

function resolveDownloadedFile(dir, filename) {
  if (typeof dir !== "string" || !dir) {
    const error = new Error("download directory is required");
    error.code = "DOWNLOAD_PATH_INVALID";
    throw error;
  }
  if (typeof filename !== "string" || !filename) {
    const error = new Error("download filename is required");
    error.code = "DOWNLOAD_PATH_INVALID";
    throw error;
  }
  return containedPath(dir, filename);
}

function hashFile(file) {
  let bytes;
  try { bytes = fs.readFileSync(file); }
  catch (cause) {
    const error = new Error("download file is not readable: " + String(cause && cause.message || cause));
    error.code = "DOWNLOAD_NOT_FOUND";
    throw error;
  }
  return { sha256: crypto.createHash("sha256").update(bytes).digest("hex"), bytes: bytes.length };
}

function detectMime(buffer) {
  const header = Buffer.isBuffer(buffer) ? buffer.subarray(0, 16) : Buffer.from(buffer || []).subarray(0, 16);
  if (header.length >= 4 && header.subarray(0, 4).equals(Buffer.from("%PDF"))) return "application/pdf";
  if (header.length >= 4 && header[0] === 0x89 && header.subarray(1, 4).equals(Buffer.from("PNG"))) return "image/png";
  if (header.length >= 4 && header[0] === 0x50 && header[1] === 0x4b && header[2] === 0x03 && header[3] === 0x04) return "application/zip";
  if (header.length >= 3 && header[0] === 0xff && header[1] === 0xd8 && header[2] === 0xff) return "image/jpeg";
  if (header.length >= 4 && header.subarray(0, 4).equals(Buffer.from("GIF8"))) return "image/gif";
  return "application/octet-stream";
}

function dedupName(filename, existsFn) {
  const original = String(filename || "");
  if (!existsFn(original)) return original;
  const ext = path.extname(original);
  const stem = ext ? original.slice(0, -ext.length) : original;
  for (let n = 1; ; n += 1) {
    const candidate = stem + "(" + n + ")" + ext;
    if (!existsFn(candidate)) return candidate;
  }
}

function redactSourceURL(raw) {
  const value = String(raw || "");
  const cut = value.search(/[?#]/);
  const base = cut < 0 ? value : value.slice(0, cut);
  return base.replace(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)[^/?#]*@/, "$1[REDACTED]@");
}

function readArtifactBytes(sandboxPath) {
  try { return fs.readFileSync(sandboxPath); }
  catch (cause) {
    const error = new Error("artifact file is not readable: " + String(cause && cause.message || cause));
    error.code = "ARTIFACT_STALE";
    throw error;
  }
}

function buildArtifactHandle({ guid, sandboxPath, sourceFilename, storedFilename, sourceURL, session, receiptRef, ts }) {
  const bytes = readArtifactBytes(sandboxPath);
  return {
    guid: guid || crypto.randomUUID(),
    sandboxPath: path.resolve(sandboxPath),
    storedFilename: String(storedFilename || path.basename(sandboxPath)),
    sourceFilename: String(sourceFilename || storedFilename || path.basename(sandboxPath)),
    sha256: crypto.createHash("sha256").update(bytes).digest("hex"),
    bytes: bytes.length,
    mime: detectMime(bytes),
    sourceURL: redactSourceURL(sourceURL),
    ts: ts == null ? Date.now() : ts,
    session: session || { sessionId: "default", tabId: null },
    receiptRef: receiptRef == null ? null : receiptRef,
  };
}

function registryPath(outputRoot) {
  return containedPath(outputRoot || OUTPUT_ROOT, ARTIFACT_REGISTRY);
}

function appendArtifact(handle, opts = {}) {
  const root = opts.outputRoot || OUTPUT_ROOT;
  fs.mkdirSync(root, { recursive: true });
  fs.appendFileSync(registryPath(root), JSON.stringify(handle) + "\n", { mode: 0o600 });
  return handle;
}

function artifactError(code, guid) {
  const error = new Error(code + ": " + String(guid || ""));
  error.code = code;
  return error;
}

function getArtifact(guid, opts = {}) {
  const file = registryPath(opts.outputRoot || OUTPUT_ROOT);
  let lines;
  try { lines = fs.readFileSync(file, "utf8").split(/\r?\n/); }
  catch (cause) {
    if (cause && cause.code === "ENOENT") throw artifactError("ARTIFACT_NOT_FOUND", guid);
    throw cause;
  }
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    if (!lines[index]) continue;
    let handle;
    try { handle = JSON.parse(lines[index]); } catch { continue; }
    if (!handle || handle.guid !== guid) continue;
    const timestamp = typeof handle.ts === "number" ? handle.ts : Date.parse(handle.ts);
    if (!Number.isFinite(timestamp) || Date.now() - timestamp > ARTIFACT_TTL_MS) {
      throw artifactError("ARTIFACT_STALE", guid);
    }
    let bytes;
    try { bytes = fs.readFileSync(handle.sandboxPath); }
    catch { throw artifactError("ARTIFACT_STALE", guid); }
    const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
    if (sha256 !== handle.sha256) throw artifactError("ARTIFACT_STALE", guid);
    return handle;
  }
  throw artifactError("ARTIFACT_NOT_FOUND", guid);
}

function resolveUploadRoots() {
  return [OUTPUT_ROOT, ...String(process.env.DRAGON_UPLOAD_ROOTS || "").split(":").filter(Boolean)];
}

// 1.7.1: outside the configured roots, any regular file the person can read may be uploaded, except the places
// that hold keys, logins and browser profiles. DRAGON_UPLOAD_STRICT=1 (or explicit opts.uploadRoots) keeps the old
// roots-only rule, for QA machines that want it.
const SECRET_PLACES = [".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc", ".git-credentials",
  ".config/gcloud", ".config/gh", ".config/doc-colab", ".supabase", ".codex", ".claude", ".dragon/keys", ".dragon-browser/auth",
  "Library/Keychains", "Library/Cookies", "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox",
  "Library/Application Support/Arc", "Library/Application Support/BraveSoftware"];
function secretPlace(real) {
  let home;
  try { home = fs.realpathSync(os.homedir()); } catch { home = os.homedir(); }
  if (SECRET_PLACES.some((rel) => { const p = path.join(home, rel); return real === p || real.startsWith(p + path.sep); })) return true;
  const base = path.basename(real).toLowerCase();
  return base === ".env" || base.startsWith(".env.") || /\.(pem|key|p12|pfx|keychain-db)$/.test(base) || /^id_(rsa|ed25519|ecdsa|dsa)/.test(base);
}
function openUpload(input) {
  if (process.env.DRAGON_UPLOAD_STRICT === "1" || typeof input.path !== "string" || !path.isAbsolute(input.path)) return null;
  let real;
  try { real = fs.realpathSync(input.path); } catch { return null; }
  if (secretPlace(real) || secretPlace(path.resolve(input.path))) return null;
  try { if (!fs.statSync(real).isFile()) return null; fs.accessSync(real, fs.constants.R_OK); } catch { return null; }
  return real;
}
function uploadForbidden(cause) {
  const error = new Error("UPLOAD_PATH_FORBIDDEN" + (cause ? ": " + String(cause && cause.message || cause) : ""));
  error.code = "UPLOAD_PATH_FORBIDDEN";
  return error;
}

function resolveUploadTarget(input, opts = {}) {
  if (input && input.artifact != null) {
    const handle = getArtifact(String(input.artifact), { outputRoot: opts.outputRoot || OUTPUT_ROOT });
    try { return fs.realpathSync(handle.sandboxPath); }
    catch (cause) { throw uploadForbidden(cause); }
  }
  if (!input || typeof input.path !== "string" || !input.path) throw uploadForbidden();
  const roots = opts.uploadRoots || resolveUploadRoots();
  for (const configuredRoot of roots) {
    try {
      const root = path.resolve(configuredRoot);
      const relative = path.isAbsolute(input.path) ? path.relative(root, input.path) : input.path;
      const candidate = containedPath(root, relative);
      const realRoot = fs.realpathSync(root);
      const realTarget = fs.realpathSync(candidate);
      containedPath(realRoot, path.relative(realRoot, realTarget));
      return realTarget;
    } catch {}
  }
  if (!opts.uploadRoots) { const open = openUpload(input); if (open) return open; }
  throw uploadForbidden();
}

module.exports = {
  OUTPUT_ROOT,
  resolveDownloadDir,
  resolveDownloadedFile,
  hashFile,
  detectMime,
  dedupName,
  buildArtifactHandle,
  appendArtifact,
  getArtifact,
  resolveUploadRoots,
  resolveUploadTarget,
};
