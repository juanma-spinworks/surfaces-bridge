import assert from "node:assert/strict";
import { test } from "node:test";

import {
  isRegistryPropagationNotFound,
  readRegistryMetadataWithPropagation,
  registryPropagationViewArgs,
  REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS,
  REGISTRY_PROPAGATION_MAX_ELAPSED_MS,
  REGISTRY_PROPAGATION_MAX_WAIT_MS,
  REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS,
  REGISTRY_PROPAGATION_RETRY_DELAYS_MS,
} from "../scripts/registry-propagation.mjs";
import { npmRegistryVerificationArgs } from "../scripts/provenance-verifier.mjs";

function npmError(code) {
  return Object.assign(new Error(`npm failed with ${code}`), {
    stderr: `npm error code ${code}\nnpm error registry request failed`,
  });
}

test("uses one registry read when published metadata is already available", async () => {
  let reads = 0;
  let clock = 0;
  const result = await readRegistryMetadataWithPropagation({
    async read() {
      reads += 1;
      clock += 125;
      return { integrity: "sha512-exact" };
    },
    now: () => clock,
    async sleep() {
      assert.fail("an available package must not wait");
    },
  });
  assert.deepEqual(result, {
    attempts: 1,
    elapsedMs: 125,
    metadata: { integrity: "sha512-exact" },
    waitedMs: 0,
  });
  assert.equal(reads, 1);
});

test("retries only transient npm E404 propagation and records bounded waits", async () => {
  let reads = 0;
  let clock = 0;
  const waits = [];
  const result = await readRegistryMetadataWithPropagation({
    async read() {
      reads += 1;
      clock += 250;
      if (reads < 3) throw npmError("E404");
      return { shasum: "exact" };
    },
    now: () => clock,
    async sleep(delay) {
      waits.push(delay);
      clock += delay;
    },
  });
  assert.deepEqual(waits, [3_000, 6_000]);
  assert.deepEqual(result, {
    attempts: 3,
    elapsedMs: 9_750,
    metadata: { shasum: "exact" },
    waitedMs: 9_000,
  });
});

test("recognizes bounded npm E404 process output and explicit error codes", () => {
  assert.equal(isRegistryPropagationNotFound(npmError("E404")), true);
  assert.equal(isRegistryPropagationNotFound({ code: "E404" }), true);
  assert.equal(
    isRegistryPropagationNotFound({
      stdout: JSON.stringify({
        error: {
          code: "E404",
          detail: "No matching version exists.",
          summary: "No match found for version 0.2.1",
        },
      }),
    }),
    true,
  );
  assert.equal(isRegistryPropagationNotFound(npmError("E401")), false);
  assert.equal(isRegistryPropagationNotFound(new SyntaxError("404")), false);
  assert.equal(
    isRegistryPropagationNotFound({
      code: "ETIMEDOUT",
      stderr: "npm error code E404",
    }),
    false,
  );
  assert.equal(
    isRegistryPropagationNotFound({
      signal: "SIGKILL",
      stderr: "npm error code E404",
    }),
    false,
  );
  assert.equal(
    isRegistryPropagationNotFound({
      stderr:
        "npm error code E500\nnpm error detail previous E404 response",
    }),
    false,
  );
  assert.equal(
    isRegistryPropagationNotFound({
      code: "ECONNRESET",
      stderr: "socket reset while reading a previous E404 response",
    }),
    false,
  );
  assert.equal(
    isRegistryPropagationNotFound({
      stdout: JSON.stringify({
        error: {
          code: "E401",
          detail: "A previous E404 response was cached.",
        },
      }),
    }),
    false,
  );
  assert.equal(
    isRegistryPropagationNotFound({
      stdout: JSON.stringify({ error: { code: "E404" } }),
      stderr: "npm error code E500",
    }),
    false,
  );
});

test("pins npm fetch and process boundaries inside the total elapsed budget", () => {
  const packageSpec = "@spinworks-ai/surfaces-bridge@0.2.1";
  assert.deepEqual(
    registryPropagationViewArgs(
      npmRegistryVerificationArgs(packageSpec).view,
    ),
    [
      "view",
      packageSpec,
      "dist",
      "--json",
      "--registry=https://registry.npmjs.org",
      "--fetch-retries=0",
      `--fetch-timeout=${REGISTRY_PROPAGATION_FETCH_TIMEOUT_MS}`,
    ],
  );
  const maximumConfiguredActivity =
    REGISTRY_PROPAGATION_MAX_WAIT_MS +
    (REGISTRY_PROPAGATION_RETRY_DELAYS_MS.length + 1) *
      REGISTRY_PROPAGATION_PROCESS_TIMEOUT_MS;
  assert.equal(maximumConfiguredActivity, 175_000);
  assert.ok(maximumConfiguredActivity < REGISTRY_PROPAGATION_MAX_ELAPSED_MS);
  assert.equal(REGISTRY_PROPAGATION_MAX_ELAPSED_MS, 180_000);
});

test("fails immediately on auth, transport, and malformed-metadata errors", async () => {
  for (const error of [npmError("E401"), new Error("socket reset"), new SyntaxError("bad JSON")]) {
    let reads = 0;
    let waits = 0;
    await assert.rejects(
      readRegistryMetadataWithPropagation({
        async read() {
          reads += 1;
          throw error;
        },
        async sleep() {
          waits += 1;
        },
      }),
      (observed) => observed === error,
    );
    assert.equal(reads, 1);
    assert.equal(waits, 0);
  }
});

test("stops after the finite E404 propagation window", async () => {
  let reads = 0;
  const waits = [];
  await assert.rejects(
    readRegistryMetadataWithPropagation({
      async read() {
        reads += 1;
        throw npmError("E404");
      },
      async sleep(delay) {
        waits.push(delay);
      },
    }),
    /remained unavailable after 7 registry reads/u,
  );
  assert.equal(reads, 7);
  assert.deepEqual(waits, REGISTRY_PROPAGATION_RETRY_DELAYS_MS);
  assert.equal(
    waits.reduce((total, delay) => total + delay, 0),
    REGISTRY_PROPAGATION_MAX_WAIT_MS,
  );
});

test("refuses successful metadata after the reviewed elapsed-time bound", async () => {
  let clock = 0;
  await assert.rejects(
    readRegistryMetadataWithPropagation({
      async read() {
        clock = REGISTRY_PROPAGATION_MAX_ELAPSED_MS + 1;
        return { integrity: "too-late" };
      },
      now: () => clock,
    }),
    /exceeded the reviewed elapsed-time bound/u,
  );
});

test("refuses schedules that exceed the reviewed retry boundary", async () => {
  await assert.rejects(
    readRegistryMetadataWithPropagation({
      read: async () => ({}),
      retryDelaysMs: [...REGISTRY_PROPAGATION_RETRY_DELAYS_MS, 1],
    }),
    /retry schedule is invalid/u,
  );
  await assert.rejects(
    readRegistryMetadataWithPropagation({
      read: async () => ({}),
      retryDelaysMs: [30_000, 30_000, 30_000, 30_000, 30_000, 30_000],
    }),
    /retry schedule is invalid/u,
  );
});
