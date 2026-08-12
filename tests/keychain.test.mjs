import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { platform, tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Readable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import {
  BridgeDiagnosticError,
  KEYCHAIN_WRITE_SCRIPT,
  assertKeychainWritable,
  assertSupportedNodeVersion,
  detectProviderCapability,
  diagnosticFromError,
  encodeCredentialForKeychain,
  isConnectionFailure,
  jsonFetch,
  loadCredential,
  loadRecoverableCredential,
  persistConnectionCredential,
  readPairingCode,
  recoverCredentialOrRequireRevocation,
  refreshCredential,
  reportConnectionFailure,
  saveCredential,
  withRefreshLock,
} from "../surfaces-bridge.mjs";

const credential = {
  accessToken: "access-token-sentinel",
  connectionId: "conn_test-1",
  privateKeyPem: "private-key-sentinel",
  refreshToken: "refresh-token-sentinel",
  origin: "https://surfaces.spinworks.ai",
};
const pairingCode =
  "srf_pair_v1.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const organizationBoundConnectionId =
  "srf_conn_v1.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB";

function createTestMutex() {
  let tail = Promise.resolve();
  return async (_connectionId, action) => {
    const previous = tail;
    let release;
    tail = new Promise((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await action();
    } finally {
      release();
    }
  };
}

async function waitForCondition(predicate, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("Timed out waiting for the test condition.");
}

function spawnTestChild(source, environment) {
  const child = spawn(process.execPath, ["--input-type=module", "-e", source], {
    env: { ...process.env, ...environment },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const completion = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (code === 0 && signal === null) {
        resolve();
        return;
      }
      reject(new Error(`test child failed (${code}/${signal}): ${stderr}`));
    });
  });
  return { child, completion };
}

test("Keychain write keeps long-lived credentials out of argv and env", () => {
  let invocation;
  saveCredential(credential.connectionId, credential, (file, args, options) => {
    if (file === "/usr/bin/security") {
      throw new Error("No existing item.");
    }
    invocation = { args, file, options };
  });

  assert.equal(invocation.file, "/usr/bin/expect");
  assert.equal(invocation.args.length, 2);
  assert.equal(invocation.args[0], "-c");
  assert.match(invocation.args[1], /gets stdin entry_count/u);
  assert.match(invocation.args[1], /gets stdin secret/u);
  assert.match(
    invocation.args[1],
    /\$security_path add-generic-password -U/u,
  );

  const processBoundary = JSON.stringify({
    args: invocation.args,
    env: invocation.options.env,
  });
  for (const sentinel of [
    credential.accessToken,
    credential.privateKeyPem,
    credential.refreshToken,
  ]) {
    assert.doesNotMatch(processBoundary, new RegExp(sentinel, "u"));
  }
  assert.deepEqual(invocation.options.stdio, ["pipe", "ignore", "ignore"]);
  assert.deepEqual(invocation.options.env, {
    HOME: process.env.HOME,
    PATH: "/usr/bin:/bin",
  });

  const [service, securityPath, countText, ...entryLines] =
    invocation.options.input.split("\n");
  assert.equal(service, "ai.spinworks.surfaces.bridge");
  assert.equal(securityPath, "/usr/bin/security");
  const count = Number(countText);
  assert.ok(count > 2);
  assert.equal(entryLines.pop(), "");
  assert.equal(entryLines.length, count * 2);
  const entries = Array.from({ length: count }, (_, index) => ({
    account: entryLines[index * 2],
    secret: entryLines[index * 2 + 1],
  }));
  assert.equal(entries.at(-1).account, credential.connectionId);
  assert.match(
    entries.at(-1).secret,
    /^surfaces-keychain-v2:[0-9a-f]{32}:\d{1,2}:[A-Za-z0-9_-]{43}$/u,
  );
  assert.ok(entries.every((entry) => Buffer.byteLength(entry.secret) < 128));
  const encoded = entries
    .slice(0, -1)
    .map((entry) => entry.secret)
    .join("");
  assert.deepEqual(
    JSON.parse(Buffer.from(encoded, "base64").toString("utf8")),
    credential,
  );
});

test("Keychain preflight uses the exact prompt-backed path before cleanup", () => {
  const invocations = [];
  assertKeychainWritable((file, args, options) => {
    invocations.push({ args, file, options });
  });

  assert.equal(invocations.length, 2);
  assert.equal(invocations[0].file, "/usr/bin/expect");
  assert.deepEqual(invocations[0].args, ["-c", KEYCHAIN_WRITE_SCRIPT]);
  assert.deepEqual(invocations[0].options.stdio, [
    "pipe",
    "ignore",
    "ignore",
  ]);

  const [service, securityPath, count, account, secret, trailing] =
    invocations[0].options.input.split("\n");
  assert.equal(count, "1");
  assert.match(account, /^probe_[0-9a-f-]{36}$/u);
  assert.equal(service, "ai.spinworks.surfaces.bridge");
  assert.equal(securityPath, "/usr/bin/security");
  assert.equal(secret, "surfaces-keychain-write-probe");
  assert.equal(trailing, "");

  assert.equal(invocations[1].file, "/usr/bin/security");
  assert.deepEqual(invocations[1].args, [
    "delete-generic-password",
    "-a",
    account,
    "-s",
    "ai.spinworks.surfaces.bridge",
  ]);
  assert.deepEqual(invocations[1].options, { stdio: "ignore" });
});

test("chunked Keychain credentials round-trip with digest validation", () => {
  const stored = encodeCredentialForKeychain(
    credential.connectionId,
    credential,
  );
  const entries = new Map(
    stored.entries.map((entry) => [entry.account, entry.secret]),
  );
  const read = (file, args) => {
    assert.equal(file, "/usr/bin/security");
    assert.equal(args[0], "find-generic-password");
    const account = args[args.indexOf("-a") + 1];
    if (!entries.has(account)) throw new Error("missing item");
    return `${entries.get(account)}\n`;
  };

  assert.deepEqual(
    loadCredential(credential.connectionId, read, () => undefined),
    credential,
  );

  entries.set(stored.chunkAccounts[0], "tampered");
  assert.throws(
    () => loadCredential(credential.connectionId, read, () => undefined),
    /incomplete or damaged/u,
  );
});

test("direct CLI failures initialize the diagnostic class before execution", () => {
  const result = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL("../surfaces-bridge.mjs", import.meta.url)),
      "context",
      "--connection",
      "conn_missing-for-diagnostic-test",
    ],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 1);
  assert.doesNotMatch(result.stderr, /ReferenceError|before initialization/u);
  assert.match(result.stderr, /"ok":false/u);
});

test("organization-bound pairing credentials use stdin or a hidden prompt, never argv", async () => {
  const code = pairingCode;
  assert.equal(
    await readPairingCode(
      { "code-stdin": true },
      { input: Readable.from([`${code}\n`]) },
    ),
    code,
  );
  const ttyInput = new PassThrough();
  ttyInput.isTTY = true;
  ttyInput.setRawMode = () => ttyInput;
  let displayed = "";
  const hiddenRead = readPairingCode(
    {},
    {
      input: ttyInput,
      output: {
        write(value) {
          displayed += String(value);
          return true;
        },
      },
    },
  );
  setImmediate(() => ttyInput.end(`${code}\r`));
  assert.equal(await hiddenRead, code);
  assert.equal(displayed, "Surfaces pairing code: \n");
  assert.doesNotMatch(displayed, new RegExp(code, "u"));
  await assert.rejects(
    readPairingCode({ code }),
    /not accepted in command arguments/u,
  );
  await assert.rejects(
    readPairingCode(
      { "code-stdin": true },
      { input: Readable.from(["SURF-TEST-TEST\n"]) },
    ),
    /format is invalid/u,
  );
  await assert.rejects(
    readPairingCode(
      { "code-stdin": true },
      { input: Readable.from([`${pairingCode}extra\n`]) },
    ),
    /format is invalid/u,
  );

  const result = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL("../surfaces-bridge.mjs", import.meta.url)),
      "connect",
      "--origin",
      "https://surfaces.spinworks.ai",
      "--provider",
      "codex",
      "--code",
      code,
    ],
    { encoding: "utf8" },
  );
  assert.equal(result.status, 1);
  assert.doesNotMatch(`${result.stdout}\n${result.stderr}`, new RegExp(code, "u"));
  assert.match(result.stderr, /not accepted in command arguments/u);

  const equalsForm = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL("../surfaces-bridge.mjs", import.meta.url)),
      "connect",
      "--origin",
      "https://surfaces.spinworks.ai",
      "--provider",
      "codex",
      `--code=${code}`,
    ],
    { encoding: "utf8" },
  );
  assert.equal(equalsForm.status, 1);
  assert.doesNotMatch(
    `${equalsForm.stdout}\n${equalsForm.stderr}`,
    new RegExp(code, "u"),
  );
  assert.match(equalsForm.stderr, /not accepted in command arguments/u);

  const positional = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL("../surfaces-bridge.mjs", import.meta.url)),
      "connect",
      code,
    ],
    { encoding: "utf8" },
  );
  assert.equal(positional.status, 1);
  assert.doesNotMatch(
    `${positional.stdout}\n${positional.stderr}`,
    new RegExp(code, "u"),
  );
  assert.match(positional.stderr, /Unexpected positional argument/u);
});

test("pairing code stdin is bounded to one exact line", async () => {
  const liveInput = new PassThrough();
  const liveRead = readPairingCode(
    { "code-stdin": true },
    { input: liveInput },
  );
  liveInput.write(`${pairingCode}\n`);
  assert.equal(
    await Promise.race([
      liveRead,
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("stdin read waited for EOF")), 250),
      ),
    ]),
    pairingCode,
  );
  liveInput.destroy();

  await assert.rejects(
    readPairingCode(
      { "code-stdin": true },
      { input: Readable.from([`${pairingCode}\nSECOND\n`]) },
    ),
    /exactly one line/u,
  );
  await assert.rejects(
    readPairingCode(
      { "code-stdin": true },
      { input: Readable.from(["x".repeat(97)]) },
    ),
    /input is invalid/u,
  );
});

test("credential rotation removes the previous revision after commit", () => {
  const keychain = createKeychainHarness();
  saveCredential(credential.connectionId, credential, keychain.run);
  const previousChunks = [...keychain.entries.keys()].filter(
    (account) => account !== credential.connectionId,
  );
  const rotated = { ...credential, refreshToken: "rotated-refresh-token" };

  saveCredential(credential.connectionId, rotated, keychain.run);

  assert.deepEqual(
    loadCredential(
      credential.connectionId,
      keychain.run,
      () => undefined,
    ),
    rotated,
  );
  assert.ok(previousChunks.every((account) => !keychain.entries.has(account)));
});

test("a partial write preserves the previous readable revision", () => {
  const keychain = createKeychainHarness();
  saveCredential(credential.connectionId, credential, keychain.run);
  const previousEntries = new Map(keychain.entries);
  keychain.failNextWrite("partial");

  assert.throws(
    () =>
      saveCredential(
        credential.connectionId,
        { ...credential, refreshToken: "uncommitted-refresh-token" },
        keychain.run,
      ),
    /revoke this connection and pair again/iu,
  );
  assert.deepEqual(keychain.entries, previousEntries);
  assert.deepEqual(
    loadCredential(
      credential.connectionId,
      keychain.run,
      () => undefined,
    ),
    credential,
  );
});

test("an ambiguous helper failure accepts a complete committed revision", () => {
  const keychain = createKeychainHarness();
  saveCredential(credential.connectionId, credential, keychain.run);
  const previousChunks = [...keychain.entries.keys()].filter(
    (account) => account !== credential.connectionId,
  );
  const rotated = { ...credential, refreshToken: "committed-refresh-token" };
  keychain.failNextWrite("after_commit");

  saveCredential(credential.connectionId, rotated, keychain.run);

  assert.deepEqual(
    loadCredential(
      credential.connectionId,
      keychain.run,
      () => undefined,
    ),
    rotated,
  );
  assert.ok(previousChunks.every((account) => !keychain.entries.has(account)));
});

test("legacy single-entry credentials remain readable", () => {
  const keychain = createKeychainHarness();
  keychain.entries.set(
    credential.connectionId,
    Buffer.from(JSON.stringify(credential)).toString("base64"),
  );

  assert.deepEqual(
    loadCredential(
      credential.connectionId,
      keychain.run,
      () => undefined,
    ),
    credential,
  );
});

test("invalid connection identifiers are rejected before Keychain invocation", () => {
  for (const invalid of [
    undefined,
    null,
    123,
    true,
    false,
    "",
    "../escape",
    "srf_conn_v1.AAAAAAAAAAAAAAAAAAAAAA",
    "srf_conn_v1.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBB",
    "srf_conn_v1.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBB",
    "srf_conn_v1.AAAAAAAAAAAAAAAAAAAAAA.../escape",
  ]) {
    let invoked = false;
    assert.throws(
      () =>
        saveCredential(invalid, credential, () => {
          invoked = true;
        }),
      /invalid connection identifier/u,
    );
    assert.equal(invoked, false);
  }
});

test("organization-bound connection credentials are safe Keychain identifiers", () => {
  const bounded = {
    ...credential,
    connectionId: organizationBoundConnectionId,
  };
  const stored = encodeCredentialForKeychain(
    organizationBoundConnectionId,
    bounded,
  );

  assert.equal(stored.entries.at(-1).account, organizationBoundConnectionId);
  assert.ok(
    stored.chunkAccounts.every((account) =>
      account.startsWith(`${organizationBoundConnectionId}.v2.`),
    ),
  );
});

test("Keychain helper failures return credential-free guidance", () => {
  assert.throws(
    () =>
      saveCredential(credential.connectionId, credential, () => {
        throw new Error(
          `${credential.accessToken}:${credential.refreshToken}:` +
            credential.privateKeyPem,
        );
      }),
    (error) => {
      assert.equal(
        error.message,
        "macOS Keychain rejected credential storage. Revoke this connection and pair again outside the provider sandbox.",
      );
      for (const sentinel of [
        credential.accessToken,
        credential.privateKeyPem,
        credential.refreshToken,
      ]) {
        assert.doesNotMatch(error.message, new RegExp(sentinel, "u"));
      }
      return true;
    },
  );
});

function createKeychainHarness() {
  const entries = new Map();
  let nextWriteFailure = null;
  return {
    entries,
    failNextWrite(mode) {
      nextWriteFailure = mode;
    },
    run(file, args, options) {
      if (file === "/usr/bin/expect") {
        const [, , countText, ...entryLines] = options.input.split("\n");
        const count = Number(countText);
        for (let index = 0; index < count; index += 1) {
          const account = entryLines[index * 2];
          const secret = entryLines[index * 2 + 1];
          entries.set(account, secret);
          if (nextWriteFailure === "partial" && index === 0) {
            nextWriteFailure = null;
            throw new Error("simulated partial write");
          }
        }
        if (nextWriteFailure === "after_commit") {
          nextWriteFailure = null;
          throw new Error("simulated ambiguous committed write");
        }
        return "";
      }
      assert.equal(file, "/usr/bin/security");
      const account = args[args.indexOf("-a") + 1];
      if (args[0] === "find-generic-password") {
        if (!entries.has(account)) throw new Error("missing item");
        return `${entries.get(account)}\n`;
      }
      assert.equal(args[0], "delete-generic-password");
      entries.delete(account);
      return "";
    },
  };
}

test("provider capability detection reports only bounded runtime versions", () => {
  const invocations = [];
  const capability = detectProviderCapability(
    "codex",
    (file, args, options) => {
      invocations.push({ file, args, options });
      return file === "codex" ? "codex-cli 0.144.1\n" : "26.6\n";
    },
    {
      platform: "darwin",
      home: "/Users/example",
      path: "/opt/homebrew/bin:/usr/bin:/bin",
      nodeVersion: "22.16.0",
    },
  );

  assert.deepEqual(capability, {
    provider: "codex",
    providerVersion: "0.144.1",
    nodeVersion: "22.16.0",
    platform: "macos",
    platformVersion: "26.6",
  });
  assert.deepEqual(
    invocations.map(({ file, args }) => ({ file, args })),
    [
      { file: "codex", args: ["--version"] },
      { file: "/usr/bin/sw_vers", args: ["-productVersion"] },
    ],
  );
  assert.doesNotMatch(JSON.stringify(invocations), /credential|pairing|prompt/u);
});

test("provider capability detection refuses unsupported providers and versions", () => {
  assert.throws(
    () =>
      detectProviderCapability("other", () => "", {
        platform: "darwin",
      }),
    /codex or claude/u,
  );
  assert.throws(
    () =>
      detectProviderCapability(
        "claude",
        (file) => (file === "claude" ? "unknown" : "26.6"),
        { platform: "darwin", nodeVersion: "22.16.0" },
      ),
    /recognizable version/u,
  );
});

test("runtime enforcement rejects Node versions below 22.14.0", () => {
  assert.doesNotThrow(() => assertSupportedNodeVersion("22.14.0"));
  assert.doesNotThrow(() => assertSupportedNodeVersion("23.0.0"));
  assert.throws(
    () => assertSupportedNodeVersion("22.13.9"),
    /22\.14\.0 or newer/u,
  );
  assert.throws(
    () => assertSupportedNodeVersion("22.14.0-rc.1"),
    /stable Node\.js release/u,
  );
  let invoked = false;
  assert.throws(
    () =>
      detectProviderCapability(
        "codex",
        () => {
          invoked = true;
          return "unused";
        },
        { platform: "darwin", nodeVersion: "22.13.9" },
      ),
    /22\.14\.0 or newer/u,
  );
  assert.equal(invoked, false);
});

test("concurrent refreshes serialize and reuse the session rotated by the winner", async () => {
  const initial = {
    accessToken: "access-before",
    connectionId: "conn_concurrent-refresh",
    origin: "https://surfaces.spinworks.ai",
    privateKeyPem: "private-key-sentinel",
    refreshToken: "refresh-before",
    refreshTokenExpiresAt: Date.now() + 3_600_000,
    tokenExpiresAt: Date.now() - 1,
  };
  let stored = structuredClone(initial);
  let refreshCalls = 0;
  const actions = {
    loadCredential() {
      return structuredClone(stored);
    },
    saveCredential(_connectionId, value) {
      stored = structuredClone(value);
    },
    readMetadata() {
      return {
        connectionId: initial.connectionId,
        origin: initial.origin,
      };
    },
    saveMetadata() {},
    async performSignedFetch(
      _credential,
      _method,
      _path,
      payload,
      authorizationToken,
      requestId,
    ) {
      refreshCalls += 1;
      assert.equal(authorizationToken, "refresh-before");
      assert.equal(payload.refreshRequestId, requestId);
      await new Promise((resolve) => setTimeout(resolve, 40));
      return {
        session: {
          accessToken: "access-after",
          refreshToken: "refresh-after",
          refreshTokenExpiresAt: Date.now() + 7_200_000,
          tokenExpiresAt: Date.now() + 300_000,
          recovered: false,
        },
      };
    },
    withRefreshLock: createTestMutex(),
  };
  const first = structuredClone(initial);
  const second = structuredClone(initial);

  const sessions = await Promise.all([
    refreshCredential(first, actions),
    refreshCredential(second, actions),
  ]);
  assert.equal(refreshCalls, 1);
  assert.equal(first.accessToken, "access-after");
  assert.equal(second.accessToken, "access-after");
  assert.equal(first.refreshToken, "refresh-after");
  assert.equal(second.refreshToken, "refresh-after");
  assert.equal(
    sessions.filter((session) => session.deduplicatedLocalRefresh).length,
    1,
  );
  assert.equal(stored.pendingRefreshRequestId, undefined);
});

test("a pending refresh request replays its exact id after an interrupted attempt", async () => {
  const pendingRequestId = "refresh:pending-request-replay";
  const initial = {
    accessToken: "access-before",
    connectionId: "conn_pending-refresh",
    origin: "https://surfaces.spinworks.ai",
    privateKeyPem: "private-key-sentinel",
    refreshToken: "refresh-before",
    refreshTokenExpiresAt: Date.now() + 3_600_000,
    tokenExpiresAt: Date.now() - 1,
    pendingRefreshRequestId: pendingRequestId,
  };
  let stored = structuredClone(initial);
  let requestCount = 0;
  const session = await refreshCredential(structuredClone(initial), {
    loadCredential() {
      return structuredClone(stored);
    },
    saveCredential(_connectionId, value) {
      stored = structuredClone(value);
    },
    readMetadata() {
      return {
        connectionId: initial.connectionId,
        origin: initial.origin,
      };
    },
    saveMetadata() {},
    async performSignedFetch(
      _credential,
      method,
      path,
      payload,
      authorizationToken,
      requestId,
    ) {
      requestCount += 1;
      assert.equal(method, "POST");
      assert.equal(path, "/api/agent/refresh");
      assert.equal(authorizationToken, "refresh-before");
      assert.equal(payload.refreshRequestId, pendingRequestId);
      assert.equal(requestId, pendingRequestId);
      return {
        session: {
          accessToken: "access-after",
          refreshToken: "refresh-after",
          refreshTokenExpiresAt: Date.now() + 7_200_000,
          tokenExpiresAt: Date.now() + 300_000,
          recovered: true,
        },
      };
    },
    withRefreshLock: createTestMutex(),
  });

  assert.equal(requestCount, 1);
  assert.equal(session.accessToken, "access-after");
  assert.equal(stored.pendingRefreshRequestId, undefined);
  assert.equal(stored.refreshToken, "refresh-after");
});

test("refresh lock times out with a stable repairable diagnostic", {
  skip: platform() !== "darwin",
}, async () => {
  const lockDirectory = mkdtempSync(join(tmpdir(), "surfaces-refresh-lock-"));
  let release;
  const held = withRefreshLock(
    "conn_lock-timeout",
    () => new Promise((resolve) => {
      release = resolve;
    }),
    { directory: lockDirectory, waitMs: 2_000 },
  );
  try {
    await new Promise((resolve) => setTimeout(resolve, 10));
    await assert.rejects(
      withRefreshLock(
        "conn_lock-timeout",
        async () => undefined,
        { directory: lockDirectory, waitMs: 1_000 },
      ),
      (error) => {
        const diagnostic = diagnosticFromError(error);
        assert.equal(diagnostic.code, "refresh_lock_timeout");
        assert.equal(diagnostic.stage, "credential_refresh");
        assert.match(diagnostic.repair, /retry/u);
        return true;
      },
    );
  } finally {
    release();
    await held;
    rmSync(lockDirectory, { recursive: true, force: true });
  }
});

test("two operating-system processes perform exactly one credential rotation", {
  skip: platform() !== "darwin",
}, async () => {
  const directory = mkdtempSync(join(tmpdir(), "surfaces-refresh-process-"));
  const credentialPath = join(directory, "credential.json");
  const metadataPath = join(directory, "metadata.json");
  const readyPath = join(directory, "ready.log");
  const gatePath = join(directory, "gate");
  const requestPath = join(directory, "requests.log");
  const lockDirectory = join(directory, "locks");
  const bridgeUrl = pathToFileURL(
    fileURLToPath(new URL("../surfaces-bridge.mjs", import.meta.url)),
  ).href;
  const initial = {
    accessToken: "access-before",
    connectionId: "conn_cross-process",
    origin: "https://surfaces.spinworks.ai",
    privateKeyPem: "private-key-sentinel",
    refreshToken: "refresh-before",
    refreshTokenExpiresAt: Date.now() + 3_600_000,
    tokenExpiresAt: Date.now() - 1,
    metadata: {
      connectionId: "conn_cross-process",
      origin: "https://surfaces.spinworks.ai",
    },
  };
  writeFileSync(credentialPath, `${JSON.stringify(initial)}\n`, { mode: 0o600 });
  writeFileSync(metadataPath, `${JSON.stringify(initial.metadata)}\n`, {
    mode: 0o600,
  });
  const childSource = String.raw`
const { appendFileSync, existsSync, readFileSync, renameSync, writeFileSync } = await import("node:fs");
const { setTimeout: pause } = await import("node:timers/promises");
const { refreshCredential } = await import(process.env.BRIDGE_TEST_URL);
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const writeJson = (path, value) => {
  const temporary = path + "." + process.env.BRIDGE_TEST_LABEL + ".tmp";
  writeFileSync(temporary, JSON.stringify(value) + "\n", { mode: 0o600 });
  renameSync(temporary, path);
};
const startingCredential = readJson(process.env.BRIDGE_TEST_CREDENTIAL);
appendFileSync(process.env.BRIDGE_TEST_READY, process.env.BRIDGE_TEST_LABEL + "\n");
while (!existsSync(process.env.BRIDGE_TEST_GATE)) await pause(10);
const session = await refreshCredential(startingCredential, {
  loadCredential: () => readJson(process.env.BRIDGE_TEST_CREDENTIAL),
  saveCredential: (_connectionId, value) => writeJson(process.env.BRIDGE_TEST_CREDENTIAL, value),
  readMetadata: () => readJson(process.env.BRIDGE_TEST_METADATA),
  saveMetadata: (value) => writeJson(process.env.BRIDGE_TEST_METADATA, value),
  performSignedFetch: async (_credential, _method, _path, payload, authorizationToken, requestId) => {
    if (authorizationToken !== "refresh-before" || payload.refreshRequestId !== requestId) {
      throw new Error("refresh request did not preserve the rotating credential or request id");
    }
    appendFileSync(process.env.BRIDGE_TEST_REQUESTS, JSON.stringify({ requestId }) + "\n");
    await pause(75);
    return { session: {
      accessToken: "access-after",
      refreshToken: "refresh-after",
      refreshTokenExpiresAt: Date.now() + 7_200_000,
      tokenExpiresAt: Date.now() + 300_000,
      recovered: false,
    } };
  },
  lockOptions: { directory: process.env.BRIDGE_TEST_LOCK_DIRECTORY, waitMs: 5000 },
});
writeJson(process.env.BRIDGE_TEST_RESULT, { credential: startingCredential, session });
`;

  try {
    const children = ["first", "second"].map((label) =>
      spawnTestChild(childSource, {
        BRIDGE_TEST_CREDENTIAL: credentialPath,
        BRIDGE_TEST_GATE: gatePath,
        BRIDGE_TEST_LABEL: label,
        BRIDGE_TEST_LOCK_DIRECTORY: lockDirectory,
        BRIDGE_TEST_METADATA: metadataPath,
        BRIDGE_TEST_READY: readyPath,
        BRIDGE_TEST_REQUESTS: requestPath,
        BRIDGE_TEST_RESULT: join(directory, `result-${label}.json`),
        BRIDGE_TEST_URL: bridgeUrl,
      }),
    );
    await waitForCondition(
      () =>
        existsSync(readyPath) &&
        readFileSync(readyPath, "utf8").trim().split("\n").length === 2,
    );
    writeFileSync(gatePath, "go\n", { mode: 0o600 });
    await Promise.all(children.map(({ completion }) => completion));

    const requestLines = readFileSync(requestPath, "utf8").trim().split("\n");
    assert.equal(requestLines.length, 1);
    const results = ["first", "second"].map((label) =>
      JSON.parse(readFileSync(join(directory, `result-${label}.json`), "utf8")),
    );
    for (const result of results) {
      assert.equal(result.credential.accessToken, "access-after");
      assert.equal(result.credential.refreshToken, "refresh-after");
      assert.equal(result.session.accessToken, "access-after");
      assert.equal(result.session.refreshToken, "refresh-after");
    }
    assert.equal(
      results.filter(({ session }) => session.deduplicatedLocalRefresh).length,
      1,
    );
    const stored = JSON.parse(readFileSync(credentialPath, "utf8"));
    assert.equal(stored.pendingRefreshRequestId, undefined);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("a killed refresh owner releases the operating-system lock", {
  skip: platform() !== "darwin",
}, async () => {
  const directory = mkdtempSync(join(tmpdir(), "surfaces-refresh-kill-"));
  const readyPath = join(directory, "holder-ready");
  const acquiredPath = join(directory, "contender-acquired");
  const bridgeUrl = pathToFileURL(
    fileURLToPath(new URL("../surfaces-bridge.mjs", import.meta.url)),
  ).href;
  const holderSource = String.raw`
const { writeFileSync } = await import("node:fs");
const { withRefreshLock } = await import(process.env.BRIDGE_TEST_URL);
await withRefreshLock("conn_killed-owner", async () => {
  writeFileSync(process.env.BRIDGE_TEST_READY, "ready\n", { mode: 0o600 });
  await new Promise(() => setInterval(() => {}, 1000));
}, { directory: process.env.BRIDGE_TEST_LOCK_DIRECTORY, waitMs: 5000 });
`;
  const contenderSource = String.raw`
const { writeFileSync } = await import("node:fs");
const { withRefreshLock } = await import(process.env.BRIDGE_TEST_URL);
await withRefreshLock("conn_killed-owner", async () => {
  writeFileSync(process.env.BRIDGE_TEST_ACQUIRED, "acquired\n", { mode: 0o600 });
}, { directory: process.env.BRIDGE_TEST_LOCK_DIRECTORY, waitMs: 5000 });
`;
  let holder;
  try {
    holder = spawn(process.execPath, ["--input-type=module", "-e", holderSource], {
      env: {
        ...process.env,
        BRIDGE_TEST_LOCK_DIRECTORY: directory,
        BRIDGE_TEST_READY: readyPath,
        BRIDGE_TEST_URL: bridgeUrl,
      },
      stdio: "ignore",
    });
    await waitForCondition(() => existsSync(readyPath));
    const contender = spawnTestChild(contenderSource, {
      BRIDGE_TEST_ACQUIRED: acquiredPath,
      BRIDGE_TEST_LOCK_DIRECTORY: directory,
      BRIDGE_TEST_URL: bridgeUrl,
    });
    await new Promise((resolve) => setTimeout(resolve, 100));
    holder.kill("SIGKILL");
    await contender.completion;
    assert.equal(readFileSync(acquiredPath, "utf8"), "acquired\n");
  } finally {
    if (holder && holder.exitCode === null) holder.kill("SIGKILL");
    rmSync(directory, { recursive: true, force: true });
  }
});

test("network requests fail with bounded timeout and response-size diagnostics", async () => {
  await assert.rejects(
    jsonFetch(
      "https://surfaces.spinworks.ai/api/test",
      { method: "GET" },
      {
        timeoutMs: 10,
        fetch(_url, options) {
          return new Promise((_resolve, reject) => {
            options.signal.addEventListener(
              "abort",
              () => reject(options.signal.reason),
              { once: true },
            );
          });
        },
      },
    ),
    (error) => {
      const diagnostic = diagnosticFromError(error);
      assert.equal(diagnostic.code, "network_timeout");
      assert.equal(diagnostic.stage, "network");
      return true;
    },
  );

  await assert.rejects(
    jsonFetch(
      "https://surfaces.spinworks.ai/api/test",
      { method: "GET" },
      {
        maxResponseBytes: 32,
        fetch: async () =>
          new Response(JSON.stringify({ value: "x".repeat(128) }), {
            headers: { "content-type": "application/json" },
          }),
      },
    ),
    (error) => {
      const diagnostic = diagnosticFromError(error);
      assert.equal(diagnostic.code, "response_too_large");
      assert.equal(diagnostic.stage, "network");
      return true;
    },
  );
});

test("an oversized declared response cancels a non-terminating HTTP body", async () => {
  let responseClosed = false;
  const server = createServer((_request, response) => {
    response.writeHead(200, {
      "content-length": "2000000",
      "content-type": "application/json",
    });
    response.write("{");
    const dribble = setInterval(() => response.write(" "), 25);
    response.once("close", () => {
      clearInterval(dribble);
      responseClosed = true;
    });
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();

  try {
    const startedAt = Date.now();
    await assert.rejects(
      jsonFetch(
        `http://127.0.0.1:${address.port}/oversized`,
        { method: "GET" },
        { maxResponseBytes: 32, timeoutMs: 200 },
      ),
      (error) => {
        const diagnostic = diagnosticFromError(error);
        assert.equal(diagnostic.code, "response_too_large");
        assert.equal(diagnostic.stage, "network");
        return true;
      },
    );
    assert.ok(Date.now() - startedAt < 200);
    await waitForCondition(() => responseClosed, 1_000);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("connection failures expose a stable repairable stage", () => {
  assert.deepEqual(
    diagnosticFromError(
      new BridgeDiagnosticError({
        code: "provider_capability_unavailable",
        stage: "capability_detection",
        message: "The CLI was not found.",
        repair: "Install the selected provider CLI and retry.",
      }),
    ),
    {
      ok: false,
      code: "provider_capability_unavailable",
      stage: "capability_detection",
      message: "The CLI was not found.",
      repair: "Install the selected provider CLI and retry.",
    },
  );
});

test("connection failure reporting refuses redirects while carrying a pairing code", async () => {
  let observed;
  await reportConnectionFailure(
    {
      origin: "https://surfaces.spinworks.ai",
      code: pairingCode,
    },
    {
      ok: false,
      code: "provider_capability_unavailable",
      stage: "capability_detection",
      message: "The CLI was not found.",
      repair: "Install the selected provider CLI and retry.",
    },
    async (url, options) => {
      observed = { options, url };
      return { ok: true };
    },
  );

  assert.equal(
    observed.url,
    "https://surfaces.spinworks.ai/api/agent/connect/attempt",
  );
  assert.equal(observed.options.method, "POST");
  assert.equal(observed.options.redirect, "error");
  assert.ok(observed.options.signal instanceof AbortSignal);
  assert.deepEqual(JSON.parse(observed.options.body), {
    code: pairingCode,
    failureStage: "capability_detection",
    failureCode: "provider_capability_unavailable",
  });
});

test("partial success diagnostics return the stored connection recovery command", () => {
  const connectionId = "conn_partial-success";
  const recoveryCommand =
    "npm exec --yes --prefix=/var/empty --registry=https://registry.npmjs.org --@spinworks-ai:registry=https://registry.npmjs.org --ignore-scripts --package=@spinworks-ai/surfaces-bridge@0.2.6 -- surfaces-bridge context --connection conn_partial-success";
  assert.deepEqual(
    diagnosticFromError(
      new BridgeDiagnosticError({
        code: "initial_context_failed",
        stage: "context",
        message: "The initial context request timed out.",
        repair: "Resume the stored connection.",
        connectionId,
        recoveryCommand,
      }),
    ),
    {
      ok: false,
      code: "initial_context_failed",
      stage: "context",
      message: "The initial context request timed out.",
      repair: "Resume the stored connection.",
      connectionId,
      recoveryCommand,
    },
  );
});

test("first credential save failure identifies a safe recovery or revocation command", async () => {
  const connectionId = "conn_credential-uncertain";
  const sentinels = [
    "access-token-sentinel",
    "private-key-sentinel",
    "SURF-CODE-TEST",
  ];
  let metadataCalled = false;
  await assert.rejects(
    persistConnectionCredential(
      {
        connectionId,
        credential: { connectionId },
        metadata: { connectionId },
      },
      {
        saveCredential() {
          throw new Error(sentinels.join(":"));
        },
        saveMetadata() {
          metadataCalled = true;
        },
      },
    ),
    (error) => {
      const diagnostic = diagnosticFromError(error);
      assert.equal(diagnostic.connectionId, connectionId);
      assert.match(
        diagnostic.recoveryCommand,
        /^npm exec --yes --prefix=\/var\/empty --registry=https:\/\/registry\.npmjs\.org --@spinworks-ai:registry=https:\/\/registry\.npmjs\.org --ignore-scripts --package=@spinworks-ai\/surfaces-bridge@0\.2\.6 -- surfaces-bridge recover-or-revoke --connection conn_credential-uncertain$/u,
      );
      assert.match(diagnostic.message, /could not confirm whether/u);
      for (const sentinel of sentinels) {
        assert.doesNotMatch(
          JSON.stringify(diagnostic),
          new RegExp(sentinel, "u"),
        );
      }
      return true;
    },
  );
  assert.equal(metadataCalled, false);
});

test("metadata write failure is distinct and rebuilds from the complete credential", async () => {
  const connectionId = "conn_metadata-recovery";
  let credentialSaved = false;
  await assert.rejects(
    persistConnectionCredential(
      {
        connectionId,
        credential: { connectionId },
        metadata: { connectionId },
      },
      {
        saveCredential() {
          credentialSaved = true;
        },
        saveMetadata() {
          throw new Error("private-key-sentinel");
        },
      },
    ),
    (error) => {
      const diagnostic = diagnosticFromError(error);
      assert.equal(diagnostic.connectionId, connectionId);
      assert.match(diagnostic.message, /safe in Keychain/u);
      assert.match(
        diagnostic.recoveryCommand,
        /^npm exec --yes --prefix=\/var\/empty --registry=https:\/\/registry\.npmjs\.org --@spinworks-ai:registry=https:\/\/registry\.npmjs\.org --ignore-scripts --package=@spinworks-ai\/surfaces-bridge@0\.2\.6 -- surfaces-bridge recover-or-revoke --connection conn_metadata-recovery$/u,
      );
      assert.doesNotMatch(JSON.stringify(diagnostic), /private-key-sentinel/u);
      return true;
    },
  );
  assert.equal(credentialSaved, true);

  let rebuilt;
  const recovery = recoverCredentialOrRequireRevocation(connectionId, {
    loadCredential() {
      return {
        accessToken: "recovery-access-token",
        connectionId,
        origin: "https://surfaces.spinworks.ai",
        privateKeyPem: "recovery-private-key",
        refreshToken: "recovery-refresh-token",
        tokenExpiresAt: 10,
        refreshTokenExpiresAt: 20,
        metadata: {
          connectionId,
          origin: "https://surfaces.spinworks.ai",
        },
      };
    },
    saveMetadata(value) {
      rebuilt = value;
    },
  });
  assert.equal(recovery.recovered, true);
  assert.equal(rebuilt.connectionId, connectionId);
  assert.equal(rebuilt.tokenExpiresAt, 10);
});

test("refresh metadata failure preserves the rotated Keychain session for recovery", async () => {
  const connectionId = "conn_refresh-metadata-recovery";
  const initial = {
    accessToken: "access-before",
    connectionId,
    origin: "https://surfaces.spinworks.ai",
    privateKeyPem: "private-key-sentinel",
    refreshToken: "refresh-before",
    refreshTokenExpiresAt: Date.now() + 3_600_000,
    tokenExpiresAt: Date.now() - 1,
  };
  let stored = structuredClone(initial);
  await assert.rejects(
    refreshCredential(structuredClone(initial), {
      loadCredential() {
        return structuredClone(stored);
      },
      saveCredential(_connectionId, value) {
        stored = structuredClone(value);
      },
      readMetadata() {
        return { connectionId, origin: initial.origin };
      },
      saveMetadata() {
        throw new Error("metadata-private-sentinel");
      },
      async performSignedFetch() {
        return {
          session: {
            accessToken: "access-after",
            refreshToken: "refresh-after",
            refreshTokenExpiresAt: Date.now() + 7_200_000,
            tokenExpiresAt: Date.now() + 300_000,
            recovered: false,
          },
        };
      },
      withRefreshLock: createTestMutex(),
    }),
    (error) => {
      const diagnostic = diagnosticFromError(error);
      assert.equal(diagnostic.code, "credential_store_failed");
      assert.equal(diagnostic.stage, "credential_store");
      assert.equal(diagnostic.connectionId, connectionId);
      assert.match(diagnostic.message, /safe in Keychain/u);
      assert.match(
        diagnostic.recoveryCommand,
        /^npm exec --yes --prefix=\/var\/empty --registry=https:\/\/registry\.npmjs\.org --@spinworks-ai:registry=https:\/\/registry\.npmjs\.org --ignore-scripts --package=@spinworks-ai\/surfaces-bridge@0\.2\.6 -- surfaces-bridge recover-or-revoke --connection conn_refresh-metadata-recovery$/u,
      );
      assert.doesNotMatch(
        JSON.stringify(diagnostic),
        /metadata-private-sentinel|private-key-sentinel/u,
      );
      return true;
    },
  );

  assert.equal(stored.accessToken, "access-after");
  assert.equal(stored.refreshToken, "refresh-after");
  assert.equal(stored.pendingRefreshRequestId, undefined);
  assert.equal(stored.metadata.connectionId, connectionId);
  assert.equal(stored.metadata.origin, initial.origin);
  assert.ok(stored.metadata.refreshedAt);
});

test("uncertain credential recovery fails safe to human revocation", () => {
  const result = recoverCredentialOrRequireRevocation(
    "conn_must-revoke",
    {
      loadCredential() {
        throw new Error(
          "access-token-sentinel:private-key-sentinel:SURF-CODE-TEST",
        );
      },
    },
  );
  assert.deepEqual(result, {
    recovered: false,
    connectionId: "conn_must-revoke",
    actionRequired: "revoke_connection",
    instruction:
      "Ask a workspace owner to open https://surfaces.spinworks.ai, revoke this connection ID, and only then create a fresh pairing.",
  });
  assert.doesNotMatch(
    JSON.stringify(result),
    /access-token-sentinel|private-key-sentinel|SURF-CODE-TEST/u,
  );
});

test("recovery rejects incomplete and legacy credentials before metadata rebuild", () => {
  const connectionId = "conn_legacy-must-revoke";
  const keychain = createKeychainHarness();
  keychain.entries.set(
    connectionId,
    Buffer.from(
      JSON.stringify({
        ...credential,
        connectionId,
        metadata: {
          connectionId,
          origin: credential.origin,
        },
        tokenExpiresAt: 10,
        refreshTokenExpiresAt: 20,
      }),
    ).toString("base64"),
  );
  assert.throws(
    () =>
      loadRecoverableCredential(connectionId, keychain.run, () => undefined),
    /legacy storage format/u,
  );
  assert.deepEqual(
    recoverCredentialOrRequireRevocation(connectionId, {
      run: keychain.run,
      platformCheck() {},
    }),
    {
      recovered: false,
      connectionId,
      actionRequired: "revoke_connection",
      instruction:
        "Ask a workspace owner to open https://surfaces.spinworks.ai, revoke this connection ID, and only then create a fresh pairing.",
    },
  );

  let metadataCalled = false;
  const incomplete = recoverCredentialOrRequireRevocation(
    "conn_incomplete-must-revoke",
    {
      loadCredential() {
        return {
          connectionId: "conn_incomplete-must-revoke",
          origin: credential.origin,
          metadata: {
            connectionId: "conn_incomplete-must-revoke",
            origin: credential.origin,
          },
        };
      },
      saveMetadata() {
        metadataCalled = true;
      },
    },
  );
  assert.equal(incomplete.actionRequired, "revoke_connection");
  assert.equal(metadataCalled, false);
});

test("connection analytics allows only fixed stage and code pairs", () => {
  assert.equal(
    isConnectionFailure(
      "capability_detection",
      "provider_capability_unavailable",
    ),
    true,
  );
  assert.equal(
    isConnectionFailure("pairing_start", "provider_capability_unavailable"),
    false,
  );
  assert.equal(
    isConnectionFailure("presence", "secret_token_abcdef"),
    false,
  );
});
