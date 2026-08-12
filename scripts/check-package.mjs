import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url)));
const source = readFileSync(
  new URL("../surfaces-bridge.mjs", import.meta.url),
  "utf8",
);
const originPolicy = readFileSync(
  new URL("../origin-policy.mjs", import.meta.url),
  "utf8",
);
const readme = readFileSync(
  new URL("../README.md", import.meta.url),
  "utf8",
);
const releaseSource = JSON.parse(
  readFileSync(
    new URL("../release-source-manifest.json", import.meta.url),
    "utf8",
  ),
);

const sha256 = (value) => createHash("sha256").update(value).digest("hex");

assert.equal(manifest.name, "@spinworks-ai/surfaces-bridge");
assert.match(manifest.version, /^\d+\.\d+\.\d+$/u);
assert.equal(manifest.license, "Apache-2.0");
assert.equal(manifest.private, undefined);
assert.deepEqual(manifest.bin, {
  "surfaces-bridge": "surfaces-bridge.mjs",
});
assert.deepEqual(
  manifest.scripts,
  {
    check:
      "node scripts/check-package.mjs && node scripts/check-release-workflow.mjs && npm pack --dry-run --json",
    test:
      "node --test tests/keychain.test.mjs tests/origin-policy.test.mjs tests/provenance.test.mjs tests/registry-propagation.test.mjs tests/tag-ruleset.test.mjs && npm run check && npm run test:clean-consumer",
    "test:clean-consumer":
      "node scripts/check-clean-consumer.mjs",
    "test:keychain-macos":
      "node --test tests/keychain.test.mjs tests/keychain-macos.test.mjs",
    "test:registry-signatures":
      "npm exec --yes --registry=https://registry.npmjs.org --package=npm@11.15.0 -- node scripts/check-registry-signatures.mjs",
  },
  "npm publish lifecycle scripts must remain absent",
);
assert.deepEqual(manifest.files, [
  "README.md",
  "origin-policy.mjs",
  "release-source-manifest.json",
  "surfaces-bridge.mjs",
]);
assert.equal(manifest.engines?.node, ">=22.14.0");
assert.equal(manifest.publishConfig?.access, "public");
assert.equal(manifest.publishConfig?.provenance, true);

for (const field of [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
  "bundledDependencies",
]) {
  assert.equal(manifest[field], undefined, `${field} must remain absent`);
}

const escapedVersion = manifest.version.replaceAll(".", "\\.");
assert.match(
  source,
  new RegExp(`const BRIDGE_VERSION = "${escapedVersion}";`, "u"),
  "executable and manifest versions must match",
);
assert.ok(source.startsWith("#!/usr/bin/env node\n"));
assert.match(
  source,
  /const roleContext = await connectionStage\([\s\S]*?"context"[\s\S]*?signedFetch\(\s*credential,\s*"GET",\s*"\/api\/agent\/context"/u,
  "connect must fetch signed role context in the same ephemeral invocation",
);
assert.match(
  source,
  /const presence = await connectionStage\([\s\S]*?"presence"[\s\S]*?signedFetch\(\s*credential,\s*"POST",\s*"\/api\/agent\/presence"/u,
  "connect must create an explicit presence lease in the same invocation",
);
assert.doesNotMatch(
  source,
  /next: `surfaces-bridge/u,
  "connect must not return a bare command unavailable after npm exec exits",
);
assert.match(
  source,
  /"platform_check"[\s\S]*"capability_detection"[\s\S]*"credential_store_preflight"[\s\S]*assertKeychainWritable\(\)[\s\S]*"key_generation"[\s\S]*generateKeyPairSync\("ed25519"\)[\s\S]*"pairing_start"/u,
  "platform, provider, Keychain, and local key checks must precede pairing consumption",
);
assert.match(
  source,
  /clientVersion: BRIDGE_VERSION,\s*capability,\s*code: input\.code/u,
  "pairing start must carry the bounded provider capability report",
);
assert.match(
  source,
  /args\.code !== undefined \|\|[\s\S]*key\.startsWith\("code="\)[\s\S]*Pairing codes are not accepted in command arguments/u,
  "pairing codes must be refused in argv",
);
assert.match(
  source,
  /args\["code-stdin"\] === true[\s\S]*readBoundedPairingCodeInput\(input\)[\s\S]*input\.isTTY !== true[\s\S]*readHiddenPairingCode/u,
  "pairing codes must use bounded stdin or a hidden TTY prompt",
);
assert.doesNotMatch(
  source,
  /required\(args, "code"\)/u,
  "pairing codes must never be read from command arguments",
);
assert.match(
  source,
  /process\.stderr\.write\(`\$\{JSON\.stringify\(diagnostic\)\}\\n`\)/u,
  "connection failures must emit machine-readable staged diagnostics",
);
assert.match(
  source,
  /persistConnectionCredential\(\{ connectionId, credential, metadata \}\)[\s\S]*"context"[\s\S]*recoveryCommand: recoveryCommandFor\("context", connectionId\)[\s\S]*"presence"[\s\S]*recoveryCommand: recoveryCommandFor\("presence", connectionId\)/u,
  "credential custody and post-pairing failures must return executable recovery paths",
);
assert.match(
  source,
  /const NPM_ISOLATED_PREFIX = "\/var\/empty";[\s\S]*?const BRIDGE_NPM_EXEC_PREFIX =[\s\S]*?--prefix=\$\{NPM_ISOLATED_PREFIX\}[\s\S]*?--registry=\$\{NPM_REGISTRY\}[\s\S]*?--@spinworks-ai:registry=\$\{NPM_REGISTRY\} --ignore-scripts[\s\S]*?--package=\$\{BRIDGE_PACKAGE_NAME\}@\$\{BRIDGE_VERSION\} --[\s\S]*?function recoveryCommandFor\(command, connectionId\) \{\s*return `\$\{BRIDGE_NPM_EXEC_PREFIX\} surfaces-bridge \$\{command\} --connection \$\{connectionId\}`;/u,
  "every emitted recovery and follow-up command must preserve the isolated canonical npm trust prefix",
);
assert.match(
  source,
  /export async function persistConnectionCredential[\s\S]*could not confirm whether its Keychain credential was committed[\s\S]*safe in Keychain, but its local metadata file was not written[\s\S]*credentialRecoveryFor\(connectionId\)/u,
  "first credential-save uncertainty and later metadata failure must be distinct",
);
assert.match(
  source,
  /recover-or-revoke[\s\S]*isCompleteRecoveryCredential[\s\S]*actionRequired: "revoke_connection"[\s\S]*revoke this connection ID/u,
  "the executable recovery command must fail safe to human revocation",
);
assert.match(
  source,
  /loadRecoverableCredential[\s\S]*legacy storage format/u,
  "recovery must reject legacy storage even when its JSON is readable",
);
assert.match(
  source,
  /typeof error\.connectionId === "string"[\s\S]*typeof error\.recoveryCommand === "string"/u,
  "partial-success diagnostics must serialize only explicit recovery fields",
);
assert.match(
  source,
  /body: JSON\.stringify\(\{\s*code: attempt\.code,\s*failureStage: diagnostic\.stage,\s*failureCode: diagnostic\.code,\s*\}\)/u,
  "failure analytics must contain only the pairing credential and fixed diagnostic identifiers",
);
assert.match(
  source,
  /function isConnectionFailure\(stage, code\)[\s\S]*CONNECTION_FAILURE_POLICY\[stage\]\?\.includes\(code\) === true/u,
  "failure analytics must use the closed stage and code policy",
);
assert.doesNotMatch(
  source,
  /body: JSON\.stringify\(\{[\s\S]{0,160}(?:message|repair|prompt):/u,
  "failure analytics must not submit error text, repair text, or prompts",
);
assert.match(
  source,
  /macOS Keychain rejected credential storage\. Revoke this connection and pair again outside the provider sandbox\./u,
  "credential-storage failures must be sanitized",
);
assert.match(
  source,
  /securityPath = "\/usr\/bin\/security"[\s\S]*run\(\s*"\/usr\/bin\/expect",\s*\["-c", KEYCHAIN_WRITE_SCRIPT\]/u,
  "Keychain writes must use the prompt-backed input channel",
);
assert.match(
  source,
  /\$\{KEYCHAIN_SERVICE\}\\n\$\{securityPath\}\\n\$\{entries\.length\}\\n/u,
  "the fixed security binary and entry count must be supplied through stdin",
);
assert.match(
  source,
  /KEYCHAIN_CHUNK_LENGTH = 96[\s\S]*surfaces-keychain-v2/u,
  "bounded credentials must use versioned sub-128-byte Keychain chunks",
);
assert.match(
  source,
  /createHash\("sha256"\)\.update\(encoded\)\.digest\("base64url"\)/u,
  "chunked Keychain credentials must carry an integrity digest",
);
assert.match(
  source,
  /Buffer\.byteLength\(entry\.secret, "utf8"\) >= 128/u,
  "the bridge must refuse secrets at the interactive Keychain limit",
);
assert.match(
  source,
  /currentManifest\?\.revision === stored\.manifest\.revision[\s\S]*keychainRevisionIsComplete\(connectionId, currentManifest, run\)[\s\S]*return;/u,
  "an ambiguous helper failure must retain a complete committed revision",
);
assert.match(
  source,
  /writeKeychainSecret\(\s*probeAccount,\s*"surfaces-keychain-write-probe",\s*run,\s*securityPath/u,
  "preflight must exercise the exact prompt-backed Keychain write",
);
assert.doesNotMatch(
  source,
  /"-w",\s*encoded/u,
  "long-lived credentials must never be passed in process argv",
);
assert.match(
  source,
  /typeof connectionId !== "string" \|\|[\s\S]*!LEGACY_CONNECTION_ID_PATTERN\.test\(connectionId\)[\s\S]*!CONNECTION_CREDENTIAL_PATTERN\.test\(connectionId\)/u,
  "connection identifiers must accept exact versioned credentials while rejecting unsafe server values",
);
assert.match(
  source,
  /resolveSurfaceOrigin\(required\(args, "origin"\)/u,
  "connect must validate the Surface origin before sending the pairing code",
);
assert.match(
  source,
  /credential\.origin = resolveSurfaceOrigin\(credential\.origin/u,
  "stored credentials must revalidate the Surface origin before reuse",
);
assert.match(
  source,
  /assertSupportedNodeVersion\(nodeVersion\)/u,
  "the executable must enforce the documented Node.js runtime floor",
);
assert.match(
  source,
  /export async function refreshCredential\(credential, actions = \{\}\)[\s\S]*withRefreshLockAction\([\s\S]*loadCredentialAction\(connectionId\)[\s\S]*sessionChanged\(startingSession, credential\)/u,
  "refresh must own the per-connection lock before reloading and rotating credentials",
);
assert.match(
  source,
  /export async function withRefreshLock[\s\S]*await acquireRefreshShlock\(lockPath, waitMs, spawnAction\)[\s\S]*return await action\(\)[\s\S]*releaseRefreshShlock\(lockPath\)/u,
  "refresh serialization must hold one owner-aware lock through the complete refresh action",
);
assert.match(
  source,
  /spawnAction\(\s*"\/usr\/bin\/shlock",\s*\["-f", lockPath, "-p", String\(process\.pid\)\][\s\S]*refreshShlockOwnerState\(lockPath\)/u,
  "refresh serialization must use the macOS atomic PID-aware lock helper",
);
assert.match(
  source,
  /function releaseRefreshShlock[\s\S]*owner !== String\(process\.pid\)[\s\S]*unlinkSync\(lockPath\)/u,
  "refresh lock release must remove only the current process owner",
);
assert.doesNotMatch(
  source,
  /REFRESH_LOCK_STALE_MS|staleMs|statSync\(lockPath\)/u,
  "refresh locking must never reclaim a live owner based on pathname age",
);
assert.match(
  source,
  /MAX_JSON_RESPONSE_BYTES = 1_048_576[\s\S]*NETWORK_TIMEOUT_MS = 20_000[\s\S]*AbortController[\s\S]*readBoundedResponseText\(response, maxResponseBytes\)/u,
  "network calls must have a fixed deadline and bounded JSON response reader",
);
assert.match(
  source,
  /code: "network_timeout"[\s\S]*code: "response_too_large"/u,
  "network bounds must return stable repairable diagnostics",
);
assert.match(
  source,
  /contentLength > maxResponseBytes[\s\S]*await response\.body\.cancel\(\)[\s\S]*throw responseTooLargeError\(\)/u,
  "declared oversized responses must cancel their bodies before returning",
);
assert.match(
  source,
  /export async function reportConnectionFailure[\s\S]*\/api\/agent\/connect\/attempt[\s\S]*redirect: "error"/u,
  "failure reporting must refuse redirects while carrying a pairing code",
);
assert.match(
  source,
  /credential\.metadata = refreshedMetadata;[\s\S]*await saveCredentialAction\(connectionId, credential\);[\s\S]*await saveMetadataAction\(refreshedMetadata\);[\s\S]*code: "credential_store_failed"[\s\S]*credentialRecoveryFor\(connectionId\)/u,
  "refresh must preserve the rotated credential before returning metadata recovery guidance",
);
assert.ok(
  source.indexOf("export class BridgeDiagnosticError") <
    source.lastIndexOf("if (isDirectExecution())"),
  "direct CLI execution must begin only after diagnostic classes initialize",
);

assert.equal(releaseSource.schemaVersion, "surfaces.bridge.source.v2");
assert.deepEqual(releaseSource.package, {
  name: manifest.name,
  version: manifest.version,
});
assert.equal(
  releaseSource.applicationSource,
  undefined,
  "the public package must not claim or require a private application commit",
);
assert.deepEqual(
  Object.keys(releaseSource.files ?? {}).sort(),
  ["origin-policy.mjs", "surfaces-bridge.mjs"],
);
assert.equal(
  releaseSource.files["surfaces-bridge.mjs"].sha256,
  sha256(source),
  "bridge source differs from the application-tested hash",
);
assert.equal(
  releaseSource.files["origin-policy.mjs"].sha256,
  sha256(originPolicy),
  "origin policy differs from the application-tested hash",
);
assert.match(
  readme,
  /https:\/\/github\.com\/juanma-spinworks\/surfaces-bridge\/security\/policy/u,
  "the packaged security-reporting link must resolve outside the tarball",
);
for (const disclosure of [
  "providerVersion",
  "nodeVersion",
  "platformVersion",
  "one-way",
  "pins an exact public bridge commit",
]) {
  assert.ok(readme.includes(disclosure), `README must disclose ${disclosure}`);
}
for (const retiredOrigin of [
  "surfaces.slangworks.com",
  "chipionero.chatgpt.site",
  "surfaces-agent-api-1091410357131.us-east1.run.app",
  "agents.surfaces.spinworks.ai",
]) {
  assert.doesNotMatch(
    `${originPolicy}\n${readme}`,
    new RegExp(retiredOrigin.replaceAll(".", "\\."), "u"),
    `final package must not trust or document ${retiredOrigin}`,
  );
}
assert.doesNotMatch(
  readme,
  /\[SECURITY\.md\]\(SECURITY\.md\)/u,
  "the packaged README must not link to an excluded relative file",
);

process.stdout.write(
  `${manifest.name}@${manifest.version} public package boundary passed\n`,
);
