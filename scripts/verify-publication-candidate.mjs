import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { verifyPublicationCandidate } from "./provenance-verifier.mjs";

const [manifestPath] = process.argv.slice(2);
assert.ok(manifestPath, "publication manifest path is required");

const required = (name) => {
  const value = process.env[name]?.trim();
  assert.ok(value, `${name} is required`);
  return value;
};

const publicationManifest = JSON.parse(readFileSync(manifestPath, "utf8"));
verifyPublicationCandidate({
  publicationManifest,
  expected: {
    version: required("RELEASE_VERSION"),
    integrity: required("EXPECTED_INTEGRITY"),
    shasum: required("EXPECTED_SHASUM"),
    commit: required("GITHUB_SHA"),
    runId: required("PUBLICATION_RUN_ID"),
    runAttempt: required("PUBLICATION_RUN_ATTEMPT"),
  },
});

process.stdout.write(
  `${publicationManifest.package.name}@${publicationManifest.package.version} publication candidate verified\n`,
);
