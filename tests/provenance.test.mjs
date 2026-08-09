import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  attestationUrlFor,
  npmRegistryVerificationArgs,
  verifyNpmProvenance,
  verifyPublicationCandidate,
} from "../scripts/provenance-verifier.mjs";

const commit = "a".repeat(40);
const tarball = Buffer.from("approved npm tarball fixture");
const integrity = `sha512-${createHash("sha512").update(tarball).digest("base64")}`;
const digest = createHash("sha512").update(tarball).digest("hex");
const repository = "https://github.com/juanma-spinworks/surfaces-bridge";
const ref = "refs/heads/main";
const runId = "123456";
const runAttempt = "2";
const packageSpec = "@spinworks-ai/surfaces-bridge@0.2.0";
const releaseCertificate =
  "MIIDnTCCAoWgAwIBAgIUEaR8XNWutK/Ws/IpMkwQScjYEB8wDQYJKoZIhvcNAQELBQAwJjEkMCIGA1UEAwwbU3VyZmFjZXMgcHJvdmVuYW5jZSBmaXh0dXJlMB4XDTI2MDgwOTAzMDM0NVoXDTM2MDgwNjAzMDM0NVowJjEkMCIGA1UEAwwbU3VyZmFjZXMgcHJvdmVuYW5jZSBmaXh0dXJlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtVMwZoXUYFQngnl5OXPVD9KgAOAod/YK4Su97ndXUFkJ1T5TL/XS6qKjqVAxPUJflWKXSivC9i56Xz8WgIS9e+LoaKGhQFexey/arGGmpmdsitK8ZWO/WWjxadnZ28lrfYRHQm27OT/69cn5h99o1NgOxodmKTStq70/i7cN6y+YWOFPB6SUWR1yfjIJWVvHk10eTMWugfXDiHikbidaA15zs5vzuC+EgD8b/cCXvXov1Rv6W0BQgXR3YsXt9suChlaYBo/pHyBkUxgUz5C+t75Rmmor2+kSBNsGrtGFFURbubpyaaFMeF9HRe4B5BLDF3eNLQvMaNixrO6Zzr6K2wIDAQABo4HCMIG/MB0GA1UdDgQWBBTHSye6YtSnCRmQ66znIsOWFZHbEzAfBgNVHSMEGDAWgBTHSye6YtSnCRmQ66znIsOWFZHbEzAPBgNVHRMBAf8EBTADAQH/MGwGA1UdEQRlMGOGYWh0dHBzOi8vZ2l0aHViLmNvbS9qdWFubWEtc3BpbndvcmtzL3N1cmZhY2VzLWJyaWRnZS8uZ2l0aHViL3dvcmtmbG93cy9yZWxlYXNlLnltbEByZWZzL2hlYWRzL21haW4wDQYJKoZIhvcNAQELBQADggEBACYzlq4++Z25rtSRZgD7u6RjN4F+Q/J/1Kg5m0JF2/s3GF6UH72Y3L2K4/nUin6WuKTZPg/G9e2P/e060CJOn03ClVM+jfeAZ80w7wp6qSWoR1xklgxfTjcoFLQd+UC2T+GtkKs9/4swhhFPWgylYN1L8DHEXI1kvIwEWKEcYl/wTE2M9I70PEpx0kqHBJM76ps4Zx+jojIMnB6LQbaH/58JYqW/BZuwum8LB/aRJ1k/HPUtNCcpZBuDdamgQ5cLeglUJ1LuZJyIpr18L5mzq4JzIrYJgxsEhSwTVTWbqd9o1qrub7pYy03UGFaQbWX/QO+bKeCBQ8H5bJtmIWTQhvU=";
const attackerCertificate =
  "MIIDkDCCAnigAwIBAgIUe1F6RTlNEztxtBi8+bYPQyP1kWcwDQYJKoZIhvcNAQELBQAwJjEkMCIGA1UEAwwbQXR0YWNrZXIgcHJvdmVuYW5jZSBmaXh0dXJlMB4XDTI2MDgwOTAzMDM1OVoXDTM2MDgwNjAzMDM1OVowJjEkMCIGA1UEAwwbQXR0YWNrZXIgcHJvdmVuYW5jZSBmaXh0dXJlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzrguc16qHbpYFzXFgdc60hqw1kDJAKjN5iVh00/aA606Z/K1KwuJjVXFTWr3xKZeJ8AMMBOgTcn/3j47E6LBmHm+jtPMna+GRXIteO6namUwPQwLkb+nhiDSXv2uqzPd6/dVMwiSH8uNOAXmoUwlPQj2vSU8QkqbLW/WwHdw2AiBHpW+cg5ToYiOshf8nMK+trUo8yYNwWk6xcheWjM+H7CC7I4EHKkyEMTmvuoy80fzFVxKIyIET24BAJInjMcDXuRxcm7eSEf92QlcP29HuzV+yj18uf9pIGb9dGw0s8Htrd9yiEOeBBJ0iej/+B/zoYnnGq6GS8rY62kNwmy/zQIDAQABo4G1MIGyMB0GA1UdDgQWBBTBQKFM996oLZIdj4kNLfLTflu2cTAfBgNVHSMEGDAWgBTBQKFM996oLZIdj4kNLfLTflu2cTAPBgNVHRMBAf8EBTADAQH/MF8GA1UdEQRYMFaGVGh0dHBzOi8vZ2l0aHViLmNvbS9hdHRhY2tlci9yZXBvc2l0b3J5Ly5naXRodWIvd29ya2Zsb3dzL3JlbGVhc2UueW1sQHJlZnMvaGVhZHMvbWFpbjANBgkqhkiG9w0BAQsFAAOCAQEANu/dJx2KahWhY9dFt8ziGZlZ4wQ8IewL98exOuNw40lixG+lpOj2kqn/28t40c29qEWuG0U33f1MULPpgSL76LPDGy+awa0+CEAfuZqtd6NJqSUJBrEAS9/QNoM3eFwX00Wwt6EMaOP5TbF0qNosA5botXs2bgP4OXc8A08WpQfWdPPIi7fM678lkqYugTJb+OVrJH/18108Bn/Gb5deBV+fGJ9JH0spcHpHKvGG5DV+VxXw00dTMLFhn8fYvb8BZp2KlAIKnjK6+tm5l67DRA0vZSO5hZRvLgxOqwjS848iE6i9YkSmiKBH9/w8unj/KvNnxWxUpmrydd0BC2AYSw==";

test("every npm registry verification command pins the official registry", () => {
  assert.deepEqual(npmRegistryVerificationArgs(packageSpec), {
    view: [
      "view",
      packageSpec,
      "dist",
      "--json",
      "--registry=https://registry.npmjs.org",
    ],
    install: [
      "install",
      "--ignore-scripts",
      "--save-exact",
      "--no-audit",
      "--registry=https://registry.npmjs.org",
      packageSpec,
    ],
    audit: [
      "audit",
      "signatures",
      "--json",
      "--include-attestations",
      "--registry=https://registry.npmjs.org",
    ],
  });
  assert.throws(
    () => npmRegistryVerificationArgs("@spinworks-ai/surfaces-bridge@next"),
    /invalid release package specification/u,
  );
});

function fixture() {
  const manifest = {
    package: {
      name: "@spinworks-ai/surfaces-bridge",
      version: "0.2.0",
      integrity,
      shasum: "b".repeat(40),
    },
    source: { repository, commit, ref },
    workflow: {
      filename: "release.yml",
      runId,
      runAttempt,
      url: `${repository}/actions/runs/${runId}`,
    },
  };
  const registryDist = {
    integrity,
    shasum: manifest.package.shasum,
    signatures: [{ keyid: "key", sig: "signature" }],
    attestations: {
      url:
        "https://registry.npmjs.org/-/npm/v1/attestations/" +
        "%40spinworks-ai%2fsurfaces-bridge@0.2.0",
      provenance: { predicateType: "https://slsa.dev/provenance/v1" },
    },
  };
  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      {
        name: "pkg:npm/%40spinworks-ai/surfaces-bridge@0.2.0",
        digest: { sha512: digest },
      },
    ],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        buildType:
          "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
        externalParameters: {
          workflow: {
            ref,
            repository,
            path: ".github/workflows/release.yml",
          },
        },
        internalParameters: { github: { event_name: "workflow_dispatch" } },
        resolvedDependencies: [
          {
            uri: `git+${repository}@${ref}`,
            digest: { gitCommit: commit },
          },
        ],
      },
      runDetails: {
        builder: { id: "https://github.com/actions/runner/github-hosted" },
        metadata: {
          invocationId: `${repository}/actions/runs/${runId}/attempts/${runAttempt}`,
        },
      },
    },
  };
  const provenanceBundle = {
    predicateType: "https://slsa.dev/provenance/v1",
    bundle: {
      mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
      verificationMaterial: {
        certificate: { rawBytes: releaseCertificate },
      },
      dsseEnvelope: {
        payload: Buffer.from(JSON.stringify(statement)).toString("base64"),
        payloadType: "application/vnd.in-toto+json",
        signatures: [{ sig: "cryptographically-verified-by-npm" }],
      },
    },
  };
  return {
    manifest,
    registryDist,
    cryptographicAudit: {
      invalid: [],
      missing: [],
      verified: [
        {
          name: manifest.package.name,
          version: manifest.package.version,
          location: `node_modules/${manifest.package.name}`,
          registry: "https://registry.npmjs.org/",
          attestations: structuredClone(registryDist.attestations),
          attestationBundles: [provenanceBundle],
        },
      ],
    },
  };
}

test("verified npm provenance binds package, repo, workflow, run, and commit", () => {
  const input = fixture();
  assert.equal(
    attestationUrlFor(input.registryDist, packageSpec),
    input.registryDist.attestations.url,
  );
  assert.deepEqual(verifyNpmProvenance(input), {
    predicateType: "https://slsa.dev/provenance/v1",
    subject: {
      name: "pkg:npm/%40spinworks-ai/surfaces-bridge@0.2.0",
      digest: { sha512: digest },
    },
    repository,
    ref,
    workflowPath: ".github/workflows/release.yml",
    commit,
    invocationId: `${repository}/actions/runs/${runId}/attempts/${runAttempt}`,
    attestationUrl: input.registryDist.attestations.url,
    certificateIdentity:
      "URI:https://github.com/juanma-spinworks/surfaces-bridge/.github/workflows/release.yml@refs/heads/main",
    cryptographicVerification:
      "npm audit signatures --json --include-attestations",
  });
});

for (const [name, mutate, pattern] of [
  [
    "cryptographic audit failure",
    (input) => input.cryptographicAudit.invalid.push({ code: "EATTESTATIONVERIFY" }),
    /cryptographic signature and attestation audit found invalid/u,
  ],
  [
    "wrong signing workflow identity",
    (input) => {
      input.cryptographicAudit.verified[0].attestationBundles[0].bundle.verificationMaterial.certificate.rawBytes =
        attackerCertificate;
    },
    /subject alternative name/u,
  ],
  [
    "wrong repository",
    (input) => {
      input.cryptographicAudit.verified[0].attestationBundles[0].bundle = bundleWith(
        input,
        (statement) => {
          statement.predicate.buildDefinition.externalParameters.workflow.repository =
            "https://github.com/attacker/repository";
        },
      );
    },
    /deep-equal/u,
  ],
  [
    "wrong workflow path",
    (input) => {
      input.cryptographicAudit.verified[0].attestationBundles[0].bundle = bundleWith(
        input,
        (statement) => {
          statement.predicate.buildDefinition.externalParameters.workflow.path =
            ".github/workflows/attacker.yml";
        },
      );
    },
    /deep-equal/u,
  ],
  [
    "wrong release commit",
    (input) => {
      input.cryptographicAudit.verified[0].attestationBundles[0].bundle = bundleWith(
        input,
        (statement) => {
          statement.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit =
            "c".repeat(40);
        },
      );
    },
    /deep-equal/u,
  ],
  [
    "wrong workflow invocation",
    (input) => {
      input.cryptographicAudit.verified[0].attestationBundles[0].bundle = bundleWith(
        input,
        (statement) => {
          statement.predicate.runDetails.metadata.invocationId =
            `${repository}/actions/runs/999/attempts/1`;
        },
      );
    },
    /strictly equal/u,
  ],
  [
    "wrong tarball digest",
    (input) => {
      input.cryptographicAudit.verified[0].attestationBundles[0].bundle = bundleWith(
        input,
        (statement) => {
          statement.subject[0].digest.sha512 = "0".repeat(128);
        },
      );
    },
    /approved tarball/u,
  ],
]) {
  test(`provenance verification fails closed on ${name}`, () => {
    const input = fixture();
    mutate(input);
    assert.throws(() => verifyNpmProvenance(input), pattern);
  });
}

test("attestation endpoint is pinned to the exact npm package", () => {
  const input = fixture();
  input.registryDist.attestations.url =
    "https://attacker.test/-/npm/v1/attestations/" +
    "%40spinworks-ai%2fsurfaces-bridge@0.2.0";
  assert.throws(
    () => attestationUrlFor(input.registryDist, packageSpec),
    /untrusted attestation registry/u,
  );
});

for (const [name, mutate, pattern] of [
  [
    "missing verified package",
    (input) => input.cryptographicAudit.verified.splice(0),
    /exactly one physically installed verified package/u,
  ],
  [
    "extra verified package",
    (input) =>
      input.cryptographicAudit.verified.push(
        structuredClone(input.cryptographicAudit.verified[0]),
      ),
    /exactly one physically installed verified package/u,
  ],
  [
    "wrong installed package",
    (input) => (input.cryptographicAudit.verified[0].name = "@attacker/pkg"),
    /strictly equal/u,
  ],
  [
    "wrong installed version",
    (input) => (input.cryptographicAudit.verified[0].version = "9.9.9"),
    /strictly equal/u,
  ],
  [
    "wrong installed registry",
    (input) =>
      (input.cryptographicAudit.verified[0].registry =
        "https://attacker.test/"),
    /unexpected registry/u,
  ],
  [
    "wrong verified attestation URL",
    (input) =>
      (input.cryptographicAudit.verified[0].attestations.url =
        "https://registry.npmjs.org/-/npm/v1/attestations/%40attacker%2fpkg@1.0.0"),
    /deep-equal/u,
  ],
  [
    "missing verified SLSA bundle",
    (input) =>
      (input.cryptographicAudit.verified[0].attestationBundles = []),
    /cryptographically verify exactly one SLSA/u,
  ],
]) {
  test(`audit-to-provenance binding fails closed on ${name}`, () => {
    const input = fixture();
    mutate(input);
    assert.throws(() => verifyNpmProvenance(input), pattern);
  });
}

test("an external unverified bundle cannot substitute for npm audit evidence", () => {
  const input = fixture();
  input.cryptographicAudit.verified[0].attestationBundles = [];
  input.attestationDocument = {
    attestations: [
      {
        predicateType: "https://slsa.dev/provenance/v1",
        bundle: bundleWith(fixture()),
      },
    ],
  };
  assert.throws(
    () => verifyNpmProvenance(input),
    /cryptographically verify exactly one SLSA/u,
  );
});

test("trusted-stage evidence binds the exact publishing run to the candidate", () => {
  const { manifest } = fixture();
  manifest.workflow.mode = "trusted-stage";
  assert.equal(
    verifyPublicationCandidate({
      publicationManifest: manifest,
      expected: {
        version: "0.2.0",
        integrity,
        shasum: "b".repeat(40),
        commit,
        runId,
        runAttempt,
      },
    }),
    manifest,
  );
});

for (const [name, mutate] of [
  ["publication run ID", (manifest) => (manifest.workflow.runId = "999999")],
  [
    "publication run attempt",
    (manifest) => (manifest.workflow.runAttempt = "3"),
  ],
  ["release commit", (manifest) => (manifest.source.commit = "c".repeat(40))],
  [
    "package integrity",
    (manifest) =>
      (manifest.package.integrity =
        `sha512-${Buffer.alloc(64).toString("base64")}`),
  ],
]) {
  test(`trusted-stage evidence fails closed on wrong ${name}`, () => {
    const { manifest } = fixture();
    manifest.workflow.mode = "trusted-stage";
    mutate(manifest);
    assert.throws(
      () =>
        verifyPublicationCandidate({
          publicationManifest: manifest,
          expected: {
            version: "0.2.0",
            integrity,
            shasum: "b".repeat(40),
            commit,
            runId,
            runAttempt,
          },
        }),
    );
  });
}

function bundleWith(input, mutate) {
  const bundle = structuredClone(
    input.cryptographicAudit.verified[0].attestationBundles[0].bundle,
  );
  const statement = JSON.parse(
    Buffer.from(bundle.dsseEnvelope.payload, "base64").toString("utf8"),
  );
  mutate?.(statement);
  bundle.dsseEnvelope.payload = Buffer.from(JSON.stringify(statement)).toString(
    "base64",
  );
  return bundle;
}
