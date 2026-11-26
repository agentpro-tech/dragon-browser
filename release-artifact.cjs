'use strict';
// B4 release artifact — deterministic, zero-dependency `dragon-browser-rc/v1`
// bundle (`.dbrc`) with pack / Ed25519 sign / verify / safe-extract / tree hash.
//
// The bundle is canonical JSON: schema + version + a path-sorted `files` array,
// each entry carrying the relative POSIX path, byte length, `sha256:<hex>` digest,
// and base64 bytes. Equal source trees serialise to identical artifact bytes, so
// the detached Ed25519 signature signs the exact artifact file bytes and any single
// changed byte is rejected before extraction. Verify checks the signature and every
// file digest; extract additionally refuses traversal/absolute paths. Nothing here
// mints keys or claims `signed-store` — that is the caller's honest lane label.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SCHEMA = 'dragon-browser-rc/v1';

function fail(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

// Recursively list files under `dir` as POSIX-relative paths, sorted so packing is
// deterministic across platforms and runs.
function listFiles(dir) {
  const out = [];
  const walk = (abs, rel) => {
    const entries = fs.readdirSync(abs, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const childAbs = path.join(abs, entry.name);
      const childRel = rel ? rel + '/' + entry.name : entry.name;
      if (entry.isDirectory()) walk(childAbs, childRel);
      else if (entry.isFile()) out.push(childRel);
    }
  };
  walk(path.resolve(dir), '');
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

// Fixed key order + trailing newline: byte-for-byte deterministic and matches the
// hand-written `JSON.stringify(body) + '\n'` bodies used by acceptance.
function serialize(body) {
  return JSON.stringify(body) + '\n';
}

// `kind` and `build` (D1, the runtime package) are written only when given, so an extension artifact packed as before
// stays byte-identical.
function packArtifact({ extensionDir, artifactPath, version, kind, build } = {}) {
  if (!extensionDir || !fs.existsSync(extensionDir)) throw fail('ARTIFACT_SOURCE_MISSING', 'extensionDir does not exist: ' + extensionDir);
  if (!artifactPath) throw fail('ARTIFACT_TARGET_MISSING', 'artifactPath is required');
  const files = listFiles(extensionDir).map((rel) => {
    const bytes = fs.readFileSync(path.join(extensionDir, rel));
    return { path: rel, bytes: bytes.length, sha256: 'sha256:' + sha256Hex(bytes), data: bytes.toString('base64') };
  });
  const body = { schema: SCHEMA, version: version || null, ...(kind ? { kind } : {}), ...(build ? { build } : {}), files };
  const serialized = Buffer.from(serialize(body), 'utf8');
  fs.mkdirSync(path.dirname(path.resolve(artifactPath)), { recursive: true });
  fs.writeFileSync(artifactPath, serialized);
  return { artifactPath, packageHash: 'sha256:' + sha256Hex(serialized), fileCount: files.length };
}

function publicKeyFingerprint(publicKey) {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return 'sha256:' + sha256Hex(der);
}

function signArtifact({ artifactPath, privateKeyPath, signaturePath } = {}) {
  if (!artifactPath || !fs.existsSync(artifactPath)) throw fail('ARTIFACT_MISSING', 'artifactPath does not exist: ' + artifactPath);
  if (!privateKeyPath || !fs.existsSync(privateKeyPath)) throw fail('ARTIFACT_PRIVATE_KEY_MISSING', 'privateKeyPath does not exist: ' + privateKeyPath);
  const bytes = fs.readFileSync(artifactPath);
  const privateKey = crypto.createPrivateKey(fs.readFileSync(privateKeyPath, 'utf8'));
  const publicKey = crypto.createPublicKey(privateKey);
  const value = crypto.sign(null, bytes, privateKey).toString('base64');
  const signature = {
    algorithm: 'Ed25519',
    publicKeyFingerprint: publicKeyFingerprint(publicKey),
    value,
  };
  if (signaturePath) {
    fs.mkdirSync(path.dirname(path.resolve(signaturePath)), { recursive: true });
    fs.writeFileSync(signaturePath, JSON.stringify(signature, null, 2) + '\n');
  }
  return { signaturePath, packageHash: 'sha256:' + sha256Hex(bytes), ...signature };
}

function parseBody(bytes, artifactPath) {
  let body;
  try {
    body = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw fail('ARTIFACT_MALFORMED', 'artifact is not valid JSON: ' + artifactPath);
  }
  if (!body || body.schema !== SCHEMA || !Array.isArray(body.files)) {
    throw fail('ARTIFACT_MALFORMED', 'artifact is not a ' + SCHEMA + ' bundle: ' + artifactPath);
  }
  return body;
}

// Verify checks integrity of the container: the detached signature over the exact
// artifact bytes, then every file's declared digest and byte length against its
// base64 payload. It does NOT enforce path safety (that is extraction's job) so that
// a validly signed traversal entry still fails *at extraction*, never silently here.
function verifyArtifact({ artifactPath, signaturePath, publicKeyPath } = {}) {
  if (!artifactPath || !fs.existsSync(artifactPath)) throw fail('ARTIFACT_MISSING', 'artifactPath does not exist: ' + artifactPath);
  if (!signaturePath || !fs.existsSync(signaturePath)) throw fail('ARTIFACT_SIGNATURE_MISSING', 'signaturePath does not exist: ' + signaturePath);
  if (!publicKeyPath || !fs.existsSync(publicKeyPath)) throw fail('ARTIFACT_PUBLIC_KEY_MISSING', 'publicKeyPath does not exist: ' + publicKeyPath);
  const bytes = fs.readFileSync(artifactPath);
  let signature;
  try {
    signature = JSON.parse(fs.readFileSync(signaturePath, 'utf8'));
  } catch (error) {
    throw fail('ARTIFACT_SIGNATURE_MALFORMED', 'signature is not valid JSON: ' + signaturePath);
  }
  if (!signature || signature.algorithm !== 'Ed25519' || typeof signature.value !== 'string') {
    throw fail('ARTIFACT_SIGNATURE_MALFORMED', 'signature record is not an Ed25519 detached signature');
  }
  const publicKey = crypto.createPublicKey(fs.readFileSync(publicKeyPath, 'utf8'));
  let ok = false;
  try {
    ok = crypto.verify(null, bytes, publicKey, Buffer.from(signature.value, 'base64'));
  } catch (error) {
    ok = false;
  }
  if (!ok) throw fail('ARTIFACT_SIGNATURE_INVALID', 'artifact signature does not verify against the provided public key');
  // Fail closed if the signature metadata's advertised key fingerprint does not equal
  // the actual committed public key's fingerprint. A crypto-valid signature over the
  // bytes is not enough: the record must also self-attest the SAME key we trust, so a
  // swapped/omitted `publicKeyFingerprint` cannot silently pass as attested.
  const actualFingerprint = publicKeyFingerprint(publicKey);
  if (signature.publicKeyFingerprint == null) {
    throw fail('ARTIFACT_FINGERPRINT_MISSING', 'signature record omits publicKeyFingerprint');
  }
  if (String(signature.publicKeyFingerprint) !== actualFingerprint) {
    throw fail('ARTIFACT_FINGERPRINT_MISMATCH', 'signature metadata fingerprint ' + signature.publicKeyFingerprint + ' does not match the committed public key ' + actualFingerprint);
  }
  const body = parseBody(bytes, artifactPath);
  for (const file of body.files) {
    const raw = Buffer.from(String(file.data || ''), 'base64');
    if (raw.length !== Number(file.bytes) || 'sha256:' + sha256Hex(raw) !== file.sha256) {
      throw fail('ARTIFACT_HASH_MISMATCH', 'declared digest/length does not match payload for ' + file.path);
    }
  }
  return {
    ok: true,
    packageHash: 'sha256:' + sha256Hex(bytes),
    publicKeyFingerprint: publicKeyFingerprint(publicKey),
    signaturePublicKeyFingerprint: signature.publicKeyFingerprint || null,
    fileCount: body.files.length,
    version: body.version || null,
    kind: body.kind || null,
    build: body.build || null,
  };
}

// Reject absolute paths and any `..` segment before writing a single byte.
function safeTarget(outRoot, rel) {
  if (typeof rel !== 'string' || rel.length === 0) throw fail('ARTIFACT_PATH_FORBIDDEN', 'empty artifact path');
  if (path.isAbsolute(rel) || /^[a-zA-Z]:/.test(rel)) throw fail('ARTIFACT_PATH_FORBIDDEN', 'absolute artifact path: ' + rel);
  const normalized = path.normalize(rel);
  if (normalized === '..' || normalized.startsWith('..' + path.sep) || normalized.split(/[\\/]/).includes('..')) {
    throw fail('ARTIFACT_PATH_FORBIDDEN', 'traversal artifact path: ' + rel);
  }
  const root = path.resolve(outRoot);
  const target = path.resolve(root, normalized);
  if (target !== root && !target.startsWith(root + path.sep)) throw fail('ARTIFACT_PATH_FORBIDDEN', 'escaping artifact path: ' + rel);
  return target;
}

function extractArtifact({ artifactPath, outputDir } = {}) {
  if (!artifactPath || !fs.existsSync(artifactPath)) throw fail('ARTIFACT_MISSING', 'artifactPath does not exist: ' + artifactPath);
  if (!outputDir) throw fail('ARTIFACT_TARGET_MISSING', 'outputDir is required');
  const body = parseBody(fs.readFileSync(artifactPath), artifactPath);
  // Validate every path first — one forbidden entry aborts the whole extraction so
  // no partial, attacker-chosen tree is ever left on disk.
  const planned = body.files.map((file) => ({ target: safeTarget(outputDir, file.path), file }));
  fs.mkdirSync(path.resolve(outputDir), { recursive: true });
  for (const { target, file } of planned) {
    const raw = Buffer.from(String(file.data || ''), 'base64');
    if (raw.length !== Number(file.bytes) || 'sha256:' + sha256Hex(raw) !== file.sha256) {
      throw fail('ARTIFACT_HASH_MISMATCH', 'declared digest/length does not match payload for ' + file.path);
    }
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, raw);
  }
  return { outputDir, fileCount: planned.length };
}

// Light, comparable representation of an on-disk extension tree: path + length +
// digest, path-sorted. Used to prove the loaded extension is byte-identical to the
// verified artifact.
function hashExtensionTree(dir) {
  return listFiles(dir).map((rel) => {
    const bytes = fs.readFileSync(path.join(dir, rel));
    return { path: rel, bytes: bytes.length, sha256: 'sha256:' + sha256Hex(bytes) };
  });
}

module.exports = { packArtifact, signArtifact, verifyArtifact, extractArtifact, hashExtensionTree, SCHEMA };
