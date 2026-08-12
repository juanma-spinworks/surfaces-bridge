import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const workflow = readFileSync(
  new URL("../.github/workflows/release.yml", import.meta.url),
  "utf8",
);
const ciWorkflow = readFileSync(
  new URL("../.github/workflows/ci.yml", import.meta.url),
  "utf8",
);
const preflight = readFileSync(
  new URL("./release-preflight.mjs", import.meta.url),
  "utf8",
);
const documentation = readFileSync(
  new URL("../docs/npm-bootstrap.md", import.meta.url),
  "utf8",
);
const publishedVerifier = readFileSync(
  new URL("./verify-published-release.mjs", import.meta.url),
  "utf8",
);
const provenanceVerifier = readFileSync(
  new URL("./provenance-verifier.mjs", import.meta.url),
  "utf8",
);
const publicationCandidateVerifier = readFileSync(
  new URL("./verify-publication-candidate.mjs", import.meta.url),
  "utf8",
);
const registrySignatureCheck = readFileSync(
  new URL("./check-registry-signatures.mjs", import.meta.url),
  "utf8",
);
const registryPropagation = readFileSync(
  new URL("./registry-propagation.mjs", import.meta.url),
  "utf8",
);
const tagRulesetCheck = readFileSync(
  new URL("./check-tag-ruleset.mjs", import.meta.url),
  "utf8",
);
const tagRulesetPolicy = readFileSync(
  new URL("./tag-ruleset-policy.mjs", import.meta.url),
  "utf8",
);

for (const expected of [
  "workflow_dispatch:",
  "group: surfaces-bridge-npm-release",
  "environment:",
  "name: npm-production",
  "id-token: write",
  "node-version: 22.14.0",
  "npm install --global npm@11.15.0 --registry=https://registry.npmjs.org",
  "npm pack --dry-run --json",
  "npm publish --access public --provenance",
  "npm stage publish --access public",
  "verify-published",
  "Verify approved trusted publication",
  "NODE_AUTH_TOKEN: ${{ secrets.NPM_BOOTSTRAP_TOKEN }}",
  "verify-published-release.mjs",
  "npm run test:registry-signatures",
  "verify-publication-candidate.mjs",
  "actions/download-artifact@018cc2cf5baa6db3ef3c5f8a56943fffe632ef53",
  "publication-evidence/release-manifest.json",
  "publication_run_id",
  "publication_run_attempt",
  "tag_ruleset_attestation",
  "release-source-manifest.json",
]) {
  assert.match(workflow, new RegExp(expected.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "u"));
}

assert.doesNotMatch(workflow, /^\s+push:/mu, "release must not run on push");
assert.doesNotMatch(
  workflow,
  /^\s+pull_request:/mu,
  "release must not run on pull requests",
);
assert.doesNotMatch(
  workflow,
  /uses:\s+actions\/[^@\s]+@v\d+/u,
  "release actions must be pinned to immutable commits",
);
assert.equal(
  workflow.match(/NPM_BOOTSTRAP_TOKEN/gu)?.length,
  1,
  "the bootstrap token may be referenced only by the first-publish step",
);
assert.equal(
  workflow.match(/TAG_RULESET_ATTESTATION: \$\{\{ inputs\.tag_ruleset_attestation \}\}/gu)
    ?.length,
  3,
  "prepare, bootstrap, and trusted-stage preflights must bind the admin readback attestation",
);
assert.equal(
  workflow.match(
    /npm install --global npm@11\.15\.0 --registry=https:\/\/registry\.npmjs\.org/gu,
  )?.length,
  4,
  "every npm CLI acquisition must be pinned to the official registry",
);
assert.match(
  workflow,
  /keychain-macos:\s*name: Prove macOS credential custody[\s\S]*runs-on: macos-14/u,
);
assert.doesNotMatch(
  publishedVerifier,
  /npm", \["init"/u,
  "published verification must not invoke a configurable npm initializer",
);
assert.match(
  publishedVerifier,
  /writeFileSync\([\s\S]*surfaces-release-audit[\s\S]*private: true[\s\S]*npmArgs\.install/u,
  "published verification must create a minimal private consumer directly",
);
assert.equal(
  workflow.match(/npm run test:registry-signatures/gu)?.length,
  3,
  "every Linux candidate and publication gate must exercise npm 11.15 against the real registry",
);
assert.match(
  registrySignatureCheck,
  /NPM_VERSION = "11\.15\.0"[\s\S]*@npmcli\/redact[\s\S]*npmArgs\.install[\s\S]*npmArgs\.audit/u,
  "the release boundary must physically install and audit a pinned signed provenance fixture",
);
assert.doesNotMatch(
  provenanceVerifier,
  /--package-lock-only/u,
  "signature verification must not use a lockfile-only install",
);
assert.match(
  provenanceVerifier,
  /"--ignore-scripts",\s*"--save-exact",\s*"--no-audit"/u,
  "the audited target must be physically installed without lifecycle scripts",
);
assert.match(
  publishedVerifier,
  /npmArgs\.audit[\s\S]*verifyNpmProvenance/u,
  "registry trust must use npm cryptographic verification before structural provenance verification",
);
for (const command of ["view", "install", "audit"]) {
  assert.match(
    publishedVerifier,
    new RegExp(`npmArgs\\.${command}`, "u"),
    `published verifier must use the pinned ${command} command boundary`,
  );
}
assert.match(
  publishedVerifier,
  /registryPropagationViewArgs\(npmArgs\.view\)[\s\S]*execFileSync\("npm", propagationViewArgs, \{[\s\S]*killSignal: "SIGKILL"[\s\S]*maxBuffer: 64 \* 1_024[\s\S]*timeout: REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS/u,
  "npm view must run outside the source checkout as well as pinning npmjs.org",
);
assert.match(
  publishedVerifier,
  /readRegistryMetadataWithPropagation[\s\S]*npmArgs\.view[\s\S]*propagation\.metadata/u,
  "published verification must use the bounded registry-propagation reader",
);
assert.match(
  registryPropagation,
  /REGISTRY_PROPAGATION_RETRY_DELAYS_MS = Object\.freeze\(\[\s*3_000,\s*6_000,\s*12_000,\s*24_000,\s*30_000,\s*30_000,\s*\]\)/u,
  "registry propagation must use the reviewed finite 105-second schedule",
);
assert.match(
  registryPropagation,
  /REGISTRY_PROPAGATION_MAX_WAIT_MS = 105_000[\s\S]*reduce\(\(total, delay\) => total \+ delay, 0\) >[\s\S]*REGISTRY_PROPAGATION_MAX_WAIT_MS/u,
  "registry propagation overrides must preserve the aggregate 105-second bound",
);
for (const boundary of [
  "REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS = 8_000",
  "REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS = 10_000",
  "REGISTRY_PROPAGATION_MAX_ELAPSED_MS = 180_000",
  '"--fetch-retries=0"',
  '`--fetch-timeout=${REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS}`',
]) {
  assert.ok(
    registryPropagation.includes(boundary),
    `registry propagation must preserve ${boundary}`,
  );
}
assert.match(
  registryPropagation,
  /NPM_ERROR_CODE_LINE_PATTERN = \/\^npm error code[\s\S]*npmJsonErrorCode\(stdout\)[\s\S]*codes\.length > 0 && codes\.every\(\(code\) => code === "E404"\)[\s\S]*if \(!isRegistryPropagationNotFound\(error\)\) throw error/u,
  "only authoritative npm E404 codes may retry",
);
assert.match(
  publishedVerifier,
  /npmArgs\.install[\s\S]*"node_modules"[\s\S]*installedManifest\.name, manifest\.package\.name[\s\S]*installedManifest\.version, manifest\.package\.version[\s\S]*npmArgs\.audit/u,
  "published verification must audit the physically installed exact target",
);
assert.doesNotMatch(
  publishedVerifier,
  /verified (?:registry signatures?|attestations?)/u,
  "release verification must not trust aggregate npm audit prose",
);
for (const identity of [
  "https://github.com/juanma-spinworks/surfaces-bridge",
  ".github/workflows/release.yml",
  "https://slsa.dev/provenance/v1",
  "gitCommit: manifest.source.commit",
  "npm audit signatures --json --include-attestations",
  "verifiedEntry.attestationBundles",
  "--registry=${REGISTRY_ORIGIN}",
]) {
  assert.ok(
    provenanceVerifier.includes(identity),
    `provenance verifier must bind ${identity}`,
  );
}
assert.doesNotMatch(
  publishedVerifier,
  /fetchAttestation|attestationDocument/u,
  "structural provenance must come from npm's exact cryptographically verified audit bundle",
);
assert.match(workflow, /run: npm run test:keychain-macos/u);
assert.match(
  workflow,
  /run: npm run test:keychain-macos\s+env:\s+SURFACES_REAL_KEYCHAIN_TEST: "1"/u,
  "the real Keychain integration must require explicit release-workflow opt-in",
);
assert.match(
  ciWorkflow,
  /run: npm run test:keychain-macos\s+env:\s+SURFACES_REAL_KEYCHAIN_TEST: "1"/u,
  "the real Keychain integration must require explicit CI-workflow opt-in",
);
assert.match(
  workflow,
  /prepare:\s*name: Test and fingerprint candidate\s*needs: keychain-macos/u,
  "release preparation must depend on the exact-source macOS custody gate",
);
assert.match(preflight, /refs\/heads\/main/u);
assert.match(preflight, /refs\/tags\/v\$\{version\}\^\{commit\}/u);
assert.match(preflight, /origin\/main/u);
assert.match(
  preflight,
  /\["bootstrap", "trusted-stage", "verify-published"\]/u,
  "preflight must recognize the executable post-approval verification mode",
);
assert.match(
  preflight,
  /mode === "bootstrap"[\s\S]*version,[\s\S]*"0\.2\.0"[\s\S]*one-use bootstrap path is closed/u,
  "the token-bearing bootstrap path must remain permanently limited to 0.2.0",
);
assert.match(
  workflow,
  /verify-trusted:[\s\S]*inputs\.mode == 'verify-published'[\s\S]*verify-published-release\.mjs[\s\S]*release-receipt\.json/u,
  "trusted staging must have an executable post-approval registry verification path",
);
for (const job of ["publish-bootstrap", "verify-trusted"]) {
  assert.match(
    workflow,
    new RegExp(`${job}:[\\s\\S]*?runs-on: ubuntu-latest[\\s\\S]*?timeout-minutes: 15`, "u"),
    `${job} must have a defense-in-depth job timeout`,
  );
}
const stageTrusted = workflow.match(
  /\n  stage-trusted:[\s\S]*?(?=\n  verify-trusted:)/u,
)?.[0];
const verifyTrusted = workflow.match(/\n  verify-trusted:[\s\S]*$/u)?.[0];
assert.ok(stageTrusted, "stage-trusted job is missing");
assert.ok(verifyTrusted, "verify-trusted job is missing");
assert.doesNotMatch(
  stageTrusted,
  /actions: read/u,
  "trusted staging does not need cross-run artifact-read authority",
);
assert.match(
  verifyTrusted,
  /permissions:\s*actions: read\s*contents: read/u,
  "publication verification needs read-only access to the exact prior-run artifact",
);
assert.match(
  verifyTrusted,
  /run-id: \$\{\{ inputs\.publication_run_id \}\}[\s\S]*verify-publication-candidate\.mjs[\s\S]*publication-evidence\/release-manifest\.json/u,
  "verification must download and validate the exact trusted-stage manifest",
);
for (const runInput of ["PUBLICATION_RUN_ID", "PUBLICATION_RUN_ATTEMPT"]) {
  assert.ok(
    preflight.includes(runInput),
    `release preflight must require ${runInput} only for verification`,
  );
  assert.ok(
    publicationCandidateVerifier.includes(runInput),
    `publication candidate verifier must consume ${runInput}`,
  );
}
assert.ok(
  preflight.includes("TAG_RULESET_ATTESTATION"),
  "release preflight must require the exact privileged tag-ruleset attestation",
);
for (const identity of [
  "TAG_RULESET_ID = 20600302",
  "Immutable release tags",
  "refs/tags/v*",
  "bypass_actors",
  "current_user_can_bypass",
  "deletion",
  "update",
]) {
  assert.ok(
    tagRulesetPolicy.includes(identity),
    `tag ruleset policy must bind ${identity}`,
  );
}
assert.match(
  tagRulesetCheck,
  /api", "--hostname", "github\.com", "user"[\s\S]*juanma-spinworks[\s\S]*rulesets\/\$\{TAG_RULESET_ID\}[\s\S]*verifyImmutableReleaseTagRuleset/u,
  "ruleset readback must require the exact authenticated SpinWorks admin and ruleset",
);
assert.ok(
  documentation.includes(
    "ruleset 20600302 read back by juanma-spinworks: active refs/tags/v* no-bypass update+deletion",
  ),
  "release documentation must give the exact preflight attestation phrase",
);

for (const phrase of [
  "Bypass 2FA",
  "npm-production",
  "NPM_BOOTSTRAP_TOKEN",
  "npm CLI 11.15.0",
  "keychain-macos",
  "Packages and scopes",
  "Read and write",
  "trusted-stage",
  "stage-only",
  "Require two-factor authentication and disallow tokens",
  "0.2.0",
  "0.2.1",
  "0.2.2",
  "0.2.3",
  "0.2.4",
  "0.2.5",
  "0.2.6",
  "failed, unpublished",
  "c741eac50f41799664825dc14344ecd6ed46edf8",
  "31381175287",
  "105-second",
  "verify-published",
  "publication_run_id",
  "publication_run_attempt",
  "tag_ruleset_attestation",
  "check-tag-ruleset.mjs",
  "bypass actors",
  "granular access token",
  "SLSA",
  "exact public release commit",
]) {
  assert.ok(
    documentation.includes(phrase),
    `npm bootstrap documentation must include ${phrase}`,
  );
}

process.stdout.write("npm release workflow boundary passed\n");
