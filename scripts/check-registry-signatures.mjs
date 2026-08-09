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
  attestationUrlFor,
  npmRegistryVerificationArgs,
  verifiedAuditEntryFor,
} from "./provenance-verifier.mjs";

const NPM_VERSION = "11.15.0";
const FIXTURE = Object.freeze({
  name: "@npmcli/redact",
  version: "4.0.0",
  integrity:
    "sha512-gOBg5YHMfZy+TfHArfVogwgfBeQnKbbGo3pSUyK/gSI0AVu+pEiDVcKlQb0D8Mg1LNRZILZ6XG8I5dJ4KuAd9Q==",
  shasum: "c91121e02b7559a997614a2c1057cd7fc67608c4",
});
const packageSpec = `${FIXTURE.name}@${FIXTURE.version}`;
const npmArgs = npmRegistryVerificationArgs(packageSpec);
const run = (args, cwd) =>
  execFileSync("npm", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });

assert.equal(run(["--version"]).trim(), NPM_VERSION);

const consumerDirectory = mkdtempSync(
  join(tmpdir(), "surfaces-registry-signatures-"),
);
try {
  writeFileSync(
    join(consumerDirectory, "package.json"),
    `${JSON.stringify({ name: "surfaces-registry-signatures", private: true })}\n`,
  );
  const registryDist = JSON.parse(run(npmArgs.view, consumerDirectory));
  assert.equal(registryDist.integrity, FIXTURE.integrity);
  assert.equal(registryDist.shasum, FIXTURE.shasum);
  assert.ok(
    Array.isArray(registryDist.signatures) && registryDist.signatures.length > 0,
    "registry fixture has no npm signature",
  );
  assert.equal(
    registryDist.attestations?.provenance?.predicateType,
    "https://slsa.dev/provenance/v1",
    "registry fixture has no SLSA provenance",
  );

  run(npmArgs.install, consumerDirectory);
  const installedManifest = JSON.parse(
    readFileSync(
      join(
        consumerDirectory,
        "node_modules",
        ...FIXTURE.name.split("/"),
        "package.json",
      ),
      "utf8",
    ),
  );
  assert.equal(installedManifest.name, FIXTURE.name);
  assert.equal(installedManifest.version, FIXTURE.version);
  const cryptographicAudit = JSON.parse(
    run(npmArgs.audit, consumerDirectory),
  );
  const verifiedEntry = verifiedAuditEntryFor({
    cryptographicAudit,
    packageName: FIXTURE.name,
    version: FIXTURE.version,
  });
  assert.equal(
    verifiedEntry.attestations.url,
    attestationUrlFor(registryDist, packageSpec),
  );
  assert.equal(
    verifiedEntry.attestationBundles.filter(
      ({ predicateType }) =>
        predicateType === "https://slsa.dev/provenance/v1",
    ).length,
    1,
  );
} finally {
  rmSync(consumerDirectory, { recursive: true, force: true });
}

process.stdout.write(
  `${packageSpec} passed npm ${NPM_VERSION} registry signature and provenance audit\n`,
);
