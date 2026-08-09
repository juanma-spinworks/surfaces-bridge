import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { PassThrough, Readable } from "node:stream";
import { fileURLToPath } from "node:url";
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
  loadCredential,
  loadRecoverableCredential,
  persistConnectionCredential,
  readPairingCode,
  recoverCredentialOrRequireRevocation,
  saveCredential,
} from "../surfaces-bridge.mjs";

const credential = {
  accessToken: "access-token-sentinel",
  connectionId: "conn_test-1",
  privateKeyPem: "private-key-sentinel",
  refreshToken: "refresh-token-sentinel",
  origin: "https://surfaces.spinworks.ai",
};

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

test("pairing codes use stdin or a hidden prompt, never argv", async () => {
  const code = "SURF-TEST-TEST";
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
  liveInput.write("SURF-TEST-TEST\n");
  assert.equal(
    await Promise.race([
      liveRead,
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error("stdin read waited for EOF")), 250),
      ),
    ]),
    "SURF-TEST-TEST",
  );
  liveInput.destroy();

  await assert.rejects(
    readPairingCode(
      { "code-stdin": true },
      { input: Readable.from(["SURF-TEST-TEST\nSECOND\n"]) },
    ),
    /exactly one line/u,
  );
  await assert.rejects(
    readPairingCode(
      { "code-stdin": true },
      { input: Readable.from(["x".repeat(65)]) },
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

test("partial success diagnostics return the stored connection recovery command", () => {
  const connectionId = "conn_partial-success";
  const recoveryCommand =
    "npm exec --yes --package=@spinworks-ai/surfaces-bridge@0.2.0 -- surfaces-bridge context --connection conn_partial-success";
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
        /recover-or-revoke --connection conn_credential-uncertain$/u,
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
        /recover-or-revoke --connection conn_metadata-recovery$/u,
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
