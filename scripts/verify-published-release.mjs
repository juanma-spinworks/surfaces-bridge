import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  npmRegistryVerificationArgs,
  verifyNpmProvenance,
} from "./provenance-verifier.mjs";
import {
  registryPropagationViewArgs,
  REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS,
  REGISTRY_PROPAGATION_MAX_ELAPSED_MS,
  REGISTRY_PROPAGATION_MAX_WAIT_MS,
  REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS,
  readRegistryMetadataWithPropagation,
} from "./registry-propagation.mjs";

const [manifestPath, receiptPath] = process.argv.slice(2);
assert.ok(manifestPath && receiptPath, "manifest and receipt paths are required");

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const packageSpec = `${manifest.package.name}@${manifest.package.version}`;
const npmArgs = npmRegistryVerificationArgs(packageSpec);
const propagationViewArgs = registryPropagationViewArgs(npmArgs.view);
const viewDirectory = mkdtempSync(join(tmpdir(), "surfaces-bridge-view-"));
let propagation;

try {
  propagation = await readRegistryMetadataWithPropagation({
    read() {
      return JSON.parse(
        execFileSync("npm", propagationViewArgs, {
          cwd: viewDirectory,
          encoding: "utf8",
          killSignal: "SIGKILL",
          maxBuffer: 64 * 1_024,
          stdio: ["ignore", "pipe", "pipe"],
          timeout: REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS,
        }),
      );
    },
  });
} finally {
  rmSync(viewDirectory, { recursive: true, force: true });
}

const registryDist = propagation.metadata;

assert.equal(
  registryDist.integrity,
  manifest.package.integrity,
  "registry integrity differs from the approved candidate",
);
assert.equal(
  registryDist.shasum,
  manifest.package.shasum,
  "registry shasum differs from the approved candidate",
);

const consumerDirectory = mkdtempSync(join(tmpdir(), "surfaces-bridge-audit-"));
let cryptographicAudit;
try {
  writeFileSync(
    join(consumerDirectory, "package.json"),
    `${JSON.stringify({ name: "surfaces-release-audit", private: true })}\n`,
  );
  execFileSync(
    "npm",
    npmArgs.install,
    {
      cwd: consumerDirectory,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  const installedManifest = JSON.parse(
    readFileSync(
      join(
        consumerDirectory,
        "node_modules",
        ...manifest.package.name.split("/"),
        "package.json",
      ),
      "utf8",
    ),
  );
  assert.equal(installedManifest.name, manifest.package.name);
  assert.equal(installedManifest.version, manifest.package.version);
  cryptographicAudit = JSON.parse(
    execFileSync("npm", npmArgs.audit, {
      cwd: consumerDirectory,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }),
  );
} finally {
  rmSync(consumerDirectory, { recursive: true, force: true });
}

const provenance = verifyNpmProvenance({
  manifest,
  registryDist,
  cryptographicAudit,
});

const receipt = {
  ...manifest,
  registry: {
    integrity: registryDist.integrity,
    shasum: registryDist.shasum,
    propagation: {
      attempts: propagation.attempts,
      elapsedMs: propagation.elapsedMs,
      fetchTimeoutMs: REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS,
      maximumElapsedMs: REGISTRY_PROPAGATION_MAX_ELAPSED_MS,
      maximumWaitMs: REGISTRY_PROPAGATION_MAX_WAIT_MS,
      processTimeoutMs: REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS,
      waitedMs: propagation.waitedMs,
    },
    signaturesAndProvenanceVerified: true,
    verificationCommand:
      "npm audit signatures --json --include-attestations",
    cryptographicAudit,
    provenance,
  },
};
writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`);
process.stdout.write(`${packageSpec} registry trust and source identity verified\n`);
