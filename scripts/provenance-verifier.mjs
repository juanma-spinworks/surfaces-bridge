import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";

const REGISTRY_ORIGIN = "https://registry.npmjs.org";
const PROVENANCE_PREDICATE = "https://slsa.dev/provenance/v1";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const GITHUB_WORKFLOW_BUILD_TYPE =
  "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1";
const GITHUB_HOSTED_BUILDER =
  "https://github.com/actions/runner/github-hosted";
const EXPECTED_REPOSITORY =
  "https://github.com/juanma-spinworks/surfaces-bridge";
const EXPECTED_WORKFLOW_PATH = ".github/workflows/release.yml";
const EXPECTED_REF = "refs/heads/main";

export function npmRegistryVerificationArgs(packageSpec) {
  assert.match(
    packageSpec,
    /^@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u,
    "invalid release package specification",
  );
  const registry = `--registry=${REGISTRY_ORIGIN}`;
  return {
    view: ["view", packageSpec, "dist", "--json", registry],
    install: [
      "install",
      "--ignore-scripts",
      "--save-exact",
      "--no-audit",
      registry,
      packageSpec,
    ],
    audit: [
      "audit",
      "signatures",
      "--json",
      "--include-attestations",
      registry,
    ],
  };
}

export function attestationUrlFor(registryDist, packageSpec) {
  assert.equal(
    registryDist.attestations?.provenance?.predicateType,
    PROVENANCE_PREDICATE,
    "registry metadata does not advertise SLSA provenance v1",
  );
  assert.ok(
    Array.isArray(registryDist.signatures) && registryDist.signatures.length > 0,
    "registry metadata has no package signature",
  );
  const url = new URL(registryDist.attestations.url);
  assert.equal(url.origin, REGISTRY_ORIGIN, "untrusted attestation registry");
  assert.equal(url.username, "", "attestation URL must not contain credentials");
  assert.equal(url.password, "", "attestation URL must not contain credentials");
  assert.equal(url.search, "", "attestation URL must not contain a query");
  assert.equal(url.hash, "", "attestation URL must not contain a fragment");
  const prefix = "/-/npm/v1/attestations/";
  assert.ok(url.pathname.startsWith(prefix), "invalid npm attestation path");
  assert.equal(
    decodeURIComponent(url.pathname.slice(prefix.length)),
    packageSpec,
    "attestation URL identifies a different package",
  );
  return url.href;
}

export function verifyNpmProvenance({
  manifest,
  registryDist,
  cryptographicAudit,
}) {
  const packageSpec = `${manifest.package.name}@${manifest.package.version}`;
  const attestationUrl = attestationUrlFor(registryDist, packageSpec);
  const verifiedEntry = verifiedAuditEntryFor({
    cryptographicAudit,
    packageName: manifest.package.name,
    version: manifest.package.version,
  });
  assert.deepEqual(verifiedEntry.attestations, {
    url: attestationUrl,
    provenance: { predicateType: PROVENANCE_PREDICATE },
  });

  assert.equal(manifest.source.repository, EXPECTED_REPOSITORY);
  assert.equal(manifest.source.ref, EXPECTED_REF);
  assert.match(manifest.source.commit, /^[0-9a-f]{40}$/u);
  assert.equal(manifest.workflow.filename, "release.yml");
  assert.match(String(manifest.workflow.runId), /^\d+$/u);
  assert.match(String(manifest.workflow.runAttempt), /^\d+$/u);
  assert.equal(
    manifest.workflow.url,
    `${EXPECTED_REPOSITORY}/actions/runs/${manifest.workflow.runId}`,
  );

  assert.ok(Array.isArray(verifiedEntry.attestationBundles));
  const provenanceEntries = verifiedEntry.attestationBundles.filter(
    ({ predicateType }) => predicateType === PROVENANCE_PREDICATE,
  );
  assert.equal(
    provenanceEntries.length,
    1,
    "npm must cryptographically verify exactly one SLSA provenance v1 attestation",
  );
  const [{ bundle, predicateType }] = provenanceEntries;
  assert.equal(predicateType, PROVENANCE_PREDICATE);
  assert.match(
    bundle.mediaType,
    /^application\/vnd\.dev\.sigstore\.bundle(?:\.v0\.3\+json|\+json;version=0\.2)$/u,
  );
  assert.equal(
    bundle.dsseEnvelope?.payloadType,
    "application/vnd.in-toto+json",
  );
  assert.ok(
    Array.isArray(bundle.dsseEnvelope?.signatures) &&
      bundle.dsseEnvelope.signatures.length > 0,
    "provenance DSSE envelope has no signature",
  );
  const certificate = readSigningCertificate(
    bundle.verificationMaterial?.certificate?.rawBytes,
  );
  assert.equal(
    certificate.subjectAltName,
    `URI:${EXPECTED_REPOSITORY}/${EXPECTED_WORKFLOW_PATH}@${EXPECTED_REF}`,
    "signing certificate subject alternative name is not the release workflow identity",
  );
  const statement = decodeStatement(bundle.dsseEnvelope.payload);
  assert.equal(statement._type, STATEMENT_TYPE);
  assert.equal(statement.predicateType, PROVENANCE_PREDICATE);
  assert.equal(statement.subject?.length, 1);
  assert.equal(statement.subject[0].name, packagePurl(manifest.package));
  assert.deepEqual(Object.keys(statement.subject[0].digest), ["sha512"]);
  assert.equal(
    statement.subject[0].digest.sha512,
    sha512Hex(manifest.package.integrity),
    "provenance subject digest differs from the approved tarball",
  );

  const build = statement.predicate?.buildDefinition;
  assert.equal(build?.buildType, GITHUB_WORKFLOW_BUILD_TYPE);
  const workflow = build.externalParameters?.workflow;
  assert.deepEqual(workflow, {
    ref: EXPECTED_REF,
    repository: EXPECTED_REPOSITORY,
    path: EXPECTED_WORKFLOW_PATH,
  });
  assert.equal(
    build.internalParameters?.github?.event_name,
    "workflow_dispatch",
  );
  assert.equal(build.resolvedDependencies?.length, 1);
  assert.deepEqual(build.resolvedDependencies[0], {
    uri: `git+${EXPECTED_REPOSITORY}@${EXPECTED_REF}`,
    digest: { gitCommit: manifest.source.commit },
  });

  assert.equal(
    statement.predicate.runDetails?.builder?.id,
    GITHUB_HOSTED_BUILDER,
  );
  const expectedInvocation =
    `${manifest.workflow.url}/attempts/${manifest.workflow.runAttempt}`;
  assert.equal(
    statement.predicate.runDetails?.metadata?.invocationId,
    expectedInvocation,
  );

  return {
    predicateType: PROVENANCE_PREDICATE,
    subject: statement.subject[0],
    repository: EXPECTED_REPOSITORY,
    ref: EXPECTED_REF,
    workflowPath: EXPECTED_WORKFLOW_PATH,
    commit: manifest.source.commit,
    invocationId: expectedInvocation,
    attestationUrl,
    certificateIdentity: certificate.subjectAltName,
    cryptographicVerification:
      "npm audit signatures --json --include-attestations",
  };
}

export function verifiedAuditEntryFor({
  cryptographicAudit,
  packageName,
  version,
}) {
  assert.deepEqual(
    cryptographicAudit?.invalid,
    [],
    "npm cryptographic signature and attestation audit found invalid evidence",
  );
  assert.deepEqual(
    cryptographicAudit?.missing,
    [],
    "npm cryptographic signature and attestation audit found missing evidence",
  );
  assert.equal(
    cryptographicAudit?.verified?.length,
    1,
    "npm audit must return exactly one physically installed verified package",
  );
  const [verifiedEntry] = cryptographicAudit.verified;
  assert.equal(verifiedEntry.name, packageName);
  assert.equal(verifiedEntry.version, version);
  assert.equal(
    verifiedEntry.location,
    `node_modules/${packageName}`,
    "npm audit verified an unexpected installation location",
  );
  assert.equal(
    verifiedEntry.registry,
    `${REGISTRY_ORIGIN}/`,
    "npm audit verified an unexpected registry",
  );
  return verifiedEntry;
}

export function verifyPublicationCandidate({
  publicationManifest,
  expected,
}) {
  assert.equal(publicationManifest.package.name, "@spinworks-ai/surfaces-bridge");
  assert.equal(publicationManifest.package.version, expected.version);
  assert.equal(publicationManifest.package.integrity, expected.integrity);
  assert.equal(publicationManifest.package.shasum, expected.shasum);
  assert.deepEqual(publicationManifest.source, {
    repository: EXPECTED_REPOSITORY,
    commit: expected.commit,
    ref: EXPECTED_REF,
  });
  assert.deepEqual(publicationManifest.workflow, {
    filename: "release.yml",
    mode: "trusted-stage",
    runId: expected.runId,
    runAttempt: expected.runAttempt,
    url: `${EXPECTED_REPOSITORY}/actions/runs/${expected.runId}`,
  });
  return publicationManifest;
}

function readSigningCertificate(rawBytes) {
  assert.match(
    rawBytes,
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u,
    "provenance bundle has no valid signing certificate",
  );
  const der = Buffer.from(rawBytes, "base64");
  assert.equal(
    der.toString("base64"),
    rawBytes,
    "signing certificate is not canonical base64",
  );
  return new X509Certificate(der);
}

function decodeStatement(payload) {
  assert.match(payload, /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u);
  const decoded = Buffer.from(payload, "base64");
  assert.equal(
    decoded.toString("base64"),
    payload,
    "provenance payload is not canonical base64",
  );
  const statement = JSON.parse(decoded.toString("utf8"));
  assert.ok(statement && typeof statement === "object");
  return statement;
}

function packagePurl({ name, version }) {
  const encodedName = name.split("/").map(encodeURIComponent).join("/");
  return `pkg:npm/${encodedName}@${version}`;
}

function sha512Hex(integrity) {
  const match = String(integrity).match(
    /^sha512-(?<digest>[A-Za-z0-9+/]+={0,2})$/u,
  );
  assert.ok(match?.groups?.digest, "approved integrity is not sha512");
  const digest = Buffer.from(match.groups.digest, "base64");
  assert.equal(digest.length, 64, "approved sha512 digest has the wrong length");
  assert.equal(
    digest.toString("base64"),
    match.groups.digest,
    "approved integrity is not canonical base64",
  );
  return digest.toString("hex");
}
