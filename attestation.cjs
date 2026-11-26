"use strict";

const fs = require("node:fs");

// C5: from v1.6.0 on, a release record must carry the measured evidence block of every
// merged Epic C phase. A missing block fails closed with the key named, so a record can
// neither omit nor fabricate an Epic C result. Older versions keep their prior schema.
const EPIC_C_VERSION = "1.6.0";
const EPIC_C_BENCHMARK_KEYS = ["replayTrust", "privacy", "dangerousGate", "matchConsolidate"];

function versionAtLeast(version, floor) {
  const parse = (value) => {
    const match = String(value || "").match(/^(\d+)\.(\d+)\.(\d+)$/);
    return match ? match.slice(1).map(Number) : null;
  };
  const current = parse(version);
  const minimum = parse(floor);
  if (!current || !minimum) return false;
  for (let i = 0; i < 3; i++) {
    if (current[i] !== minimum[i]) return current[i] > minimum[i];
  }
  return true;
}

class AttestationEvidenceError extends Error {
  constructor(message) {
    super(message);
    this.name = "AttestationEvidenceError";
    this.code = "ATTESTATION_EVIDENCE_MISSING";
  }
}

function buildAttestation({
  manifestPath,
  versions = {},
  benchmark = {},
  gitSha,
  ts,
  packageHash = null,
  extensionId = null,
  lane = "dev-unpacked",
  model = null,
  signature = null,
} = {}) {
  if (typeof manifestPath !== "string" || !manifestPath) {
    throw new TypeError("manifestPath is required");
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const version = versions.manifest || manifest.version || null;
  const bench = benchmark && typeof benchmark === "object" ? benchmark : {};
  if (versionAtLeast(version, EPIC_C_VERSION)) {
    const missing = EPIC_C_BENCHMARK_KEYS.filter((key) => bench[key] == null);
    if (missing.length) {
      throw new AttestationEvidenceError(
        "attestation " + version + " is missing Epic C benchmark evidence: " + missing.join(", "),
      );
    }
  }
  return {
    version,
    packageHash,
    extensionId,
    lane,
    // Additive B4 field: the detached Ed25519 signature record for the signed-local-rc
    // lane (algorithm/publicKeyFingerprint/value). Null for the legacy dev-unpacked lane.
    signature: signature && typeof signature === "object" ? { ...signature } : null,
    permissions: Array.isArray(manifest.permissions) ? manifest.permissions.slice() : [],
    hostPermissions: Array.isArray(manifest.host_permissions) ? manifest.host_permissions.slice() : [],
    bridgeVersion: versions.bridge || versions.manifest || manifest.version || null,
    mcpServerVersion: versions.mcpServer || null,
    model,
    profileIsolation: true,
    benchmark: { ...bench },
    gitSha,
    ts,
  };
}

module.exports = { buildAttestation, AttestationEvidenceError, EPIC_C_BENCHMARK_KEYS, versionAtLeast };
