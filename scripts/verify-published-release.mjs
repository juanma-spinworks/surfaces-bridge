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

const [manifestPath, receiptPath] = process.argv.slice(2);
assert.ok(manifestPath && receiptPath, "manifest and receipt paths are required");

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const packageSpec = `${manifest.package.name}@${manifest.package.version}`;
const npmArgs = npmRegistryVerificationArgs(packageSpec);
const viewDirectory = mkdtempSync(join(tmpdir(), "surfaces-bridge-view-"));
let registryDist;
let lastError;

try {
  for (let attempt = 1; attempt <= 10; attempt += 1) {
    try {
      registryDist = JSON.parse(
        execFileSync("npm", npmArgs.view, {
          cwd: viewDirectory,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
        }),
      );
      break;
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 3_000));
    }
  }
} finally {
  rmSync(viewDirectory, { recursive: true, force: true });
}

if (!registryDist) {
  throw lastError ?? new Error("published package did not reach the registry");
}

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
    signaturesAndProvenanceVerified: true,
    verificationCommand:
      "npm audit signatures --json --include-attestations",
    cryptographicAudit,
    provenance,
  },
};
writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`);
process.stdout.write(`${packageSpec} registry trust and source identity verified\n`);
