#!/usr/bin/env node

import {
  createHash,
  generateKeyPairSync,
  randomUUID,
  sign,
} from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { pathToFileURL } from "node:url";

import { resolveSurfaceOrigin } from "./origin-policy.mjs";

const PROTOCOL_VERSION = "surfaces.coms.v1";
const BRIDGE_KIND = "surfaces-bridge";
const BRIDGE_PACKAGE_NAME = "@spinworks-ai/surfaces-bridge";
const BRIDGE_VERSION = "0.2.6";
const NPM_REGISTRY = "https://registry.npmjs.org";
const NPM_ISOLATED_PREFIX = "/var/empty";
const BRIDGE_NPM_EXEC_PREFIX =
  `npm exec --yes --prefix=${NPM_ISOLATED_PREFIX} ` +
  `--registry=${NPM_REGISTRY} ` +
  `--@spinworks-ai:registry=${NPM_REGISTRY} --ignore-scripts ` +
  `--package=${BRIDGE_PACKAGE_NAME}@${BRIDGE_VERSION} --`;
const KEYCHAIN_SERVICE = "ai.spinworks.surfaces.bridge";
const KEYCHAIN_CHUNK_LENGTH = 96;
const KEYCHAIN_MANIFEST_PATTERN =
  /^surfaces-keychain-v2:([0-9a-f]{32}):(\d{1,2}):([A-Za-z0-9_-]{43})$/u;
const MAX_KEYCHAIN_CHUNKS = 64;
const LEGACY_CONNECTION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u;
const CONNECTION_CREDENTIAL_PATTERN =
  /^srf_conn_v1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}$/u;
const PAIRING_CODE_PATTERN =
  /^srf_pair_v1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{32}$/u;
const MAX_PAIRING_CODE_INPUT_BYTES = 96;
const MAX_JSON_RESPONSE_BYTES = 1_048_576;
const NETWORK_TIMEOUT_MS = 20_000;
const REFRESH_LOCK_WAIT_MS = 45_000;
const REFRESH_LOCK_POLL_MS = 100;
const VERSION_PATTERN = /\b\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\b/u;
const OS_VERSION_PATTERN = /\b\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?\b/u;
const MINIMUM_NODE_VERSION = Object.freeze([22, 14, 0]);
const PROVIDERS = new Set(["codex", "claude"]);
const CONNECTION_FAILURE_POLICY = Object.freeze({
  platform_check: Object.freeze(["unsupported_local_platform"]),
  capability_detection: Object.freeze(["provider_capability_unavailable"]),
  credential_store_preflight: Object.freeze(["keychain_preflight_failed"]),
  key_generation: Object.freeze(["device_key_generation_failed"]),
  pairing_start: Object.freeze([
    "pairing_start_failed",
    "pairing_challenge_invalid",
    "capability_report_invalid",
    "provider_role_mismatch",
  ]),
  proof_completion: Object.freeze([
    "proof_completion_failed",
    "bounded_session_missing",
  ]),
  credential_store: Object.freeze(["credential_store_failed"]),
  context: Object.freeze(["initial_context_failed"]),
  presence: Object.freeze(["initial_presence_failed"]),
});
const CONNECTION_STAGES = new Set([
  "input_validation",
  ...Object.keys(CONNECTION_FAILURE_POLICY),
]);
export const KEYCHAIN_WRITE_SCRIPT = String.raw`
set timeout 30
log_user 0

if {[gets stdin service] < 0} { exit 64 }
if {[gets stdin security_path] < 0} { exit 64 }
if {[gets stdin entry_count] < 0} { exit 64 }
if {![string is integer -strict $entry_count] || $entry_count < 1 || $entry_count > 65} {
  exit 64
}

proc store_secret {security_path service account secret} {
  spawn -noecho $security_path add-generic-password -U -a $account -s $service -w
  set prompt_count 0
  expect {
    -re {(?i)password[^:]*:[[:space:]]*$} {
      incr prompt_count
      if {$prompt_count > 2} {
        catch {exec /bin/kill -TERM [exp_pid]}
        catch {close}
        catch {wait}
        return 65
      }
      send -- "$secret\r"
      exp_continue
    }
    eof {
      set result [wait]
      if {$prompt_count < 1 || $prompt_count > 2} { return 66 }
      return [lindex $result 3]
    }
    timeout {
      catch {exec /bin/kill -TERM [exp_pid]}
      catch {close}
      catch {wait}
      return 67
    }
  }
}

for {set entry_index 0} {$entry_index < $entry_count} {incr entry_index} {
  if {[gets stdin account] < 0} { exit 64 }
  if {[gets stdin secret] < 0} { exit 64 }
  set result [store_secret $security_path $service $account $secret]
  if {$result != 0} { exit $result }
}
exit 0
`;
const METADATA_DIRECTORY = join(
  homedir(),
  ".config",
  "surfaces",
  "connections",
);
const REFRESH_LOCK_DIRECTORY = join(
  homedir(),
  ".config",
  "surfaces",
  "locks",
);

async function runCli(values) {
  const [command, ...argumentList] = values;
  let argumentsByName = {};
  const connectionAttempt = {};
  try {
    argumentsByName = parseArguments(argumentList);
    if (command === "connect") {
      await connect(argumentsByName, connectionAttempt);
    } else if (command === "diagnose") {
      await diagnose(argumentsByName);
    } else if (command === "context") {
      await context(argumentsByName);
    } else if (command === "event") {
      await event(argumentsByName);
    } else if (command === "presence") {
      await presence(argumentsByName);
    } else if (command === "refresh") {
      await refresh(argumentsByName);
    } else if (command === "recover-or-revoke") {
      recoverOrRevoke(argumentsByName);
    } else if (command === "status") {
      status(argumentsByName);
    } else {
      printUsage();
      process.exitCode = command ? 1 : 0;
    }
  } catch (error) {
    const diagnostic = diagnosticFromError(error);
    if (command === "connect") {
      await reportConnectionFailure(connectionAttempt, diagnostic).catch(
        () => undefined,
      );
    }
    process.stderr.write(`${JSON.stringify(diagnostic)}\n`);
    process.exitCode = 1;
  }
}

async function connect(args, connectionAttempt = {}) {
  const input = await connectionStage(
    "input_validation",
    "connection_input_invalid",
    "Use the exact generated prompt without editing its origin, code, or provider.",
    async () => {
      const allowLocalOrigin = args["allow-local-origin"] === true;
      const resolved = {
        allowLocalOrigin,
        origin: resolveSurfaceOrigin(required(args, "origin"), {
          allowLocal: allowLocalOrigin,
        }),
        provider: requiredProvider(args),
      };
      const code = await readPairingCode(args);
      Object.assign(connectionAttempt, {
        allowLocalOrigin,
        code,
        origin: resolved.origin,
      });
      return { ...resolved, code };
    },
  );
  await connectionStage(
    "platform_check",
    "unsupported_local_platform",
    "Run this beta connection on a supported Mac with the system security and expect tools.",
    () => assertMacKeychain(),
  );
  const capability = await connectionStage(
    "capability_detection",
    "provider_capability_unavailable",
    `Install or update the ${input.provider} CLI, confirm it runs on this Mac, and retry the same unexpired prompt.`,
    () => detectProviderCapability(input.provider),
  );
  await connectionStage(
    "credential_store_preflight",
    "keychain_preflight_failed",
    "Approve macOS Keychain access for this bridge command, then retry the same unexpired prompt.",
    () => assertKeychainWritable(),
  );

  const { publicKey, privateKey } = await connectionStage(
    "key_generation",
    "device_key_generation_failed",
    "Retry on the supported Mac. If this repeats, create a fresh pairing and report the diagnostic code.",
    () => generateKeyPairSync("ed25519"),
  );
  const publicDer = publicKey.export({ format: "der", type: "spki" });
  const publicKeyRaw = publicDer.subarray(publicDer.length - 32);
  const start = await connectionStage(
    "pairing_start",
    "pairing_start_failed",
    "Check the failure details. If the credential expired or was used, create a fresh connection prompt and retry.",
    () =>
      jsonFetch(`${input.origin}/api/agent/connect/start`, {
        method: "POST",
        body: JSON.stringify({
          protocolVersion: PROTOCOL_VERSION,
          clientKind: BRIDGE_KIND,
          clientVersion: BRIDGE_VERSION,
          capability,
          code: input.code,
          publicKey: encodeBase64Url(publicKeyRaw),
        }),
      }).catch((error) => {
        throw sanitizedPairingStartError(error);
      }),
  );
  const challenge = start.challenge;
  if (!challenge?.message || !challenge.connectionId) {
    throw new BridgeDiagnosticError({
      code: "pairing_challenge_invalid",
      stage: "pairing_start",
      message: "The Surface returned an invalid connection challenge.",
      repair: "Create a fresh connection prompt and retry with the current bridge.",
    });
  }
  const challengeConnectionId = assertConnectionId(
    challenge.connectionId,
  );

  const signature = sign(null, Buffer.from(challenge.message), privateKey);
  const completed = await connectionStage(
    "proof_completion",
    "proof_completion_failed",
    "Create a fresh connection prompt and retry on the same Mac.",
    () =>
      jsonFetch(
        `${input.origin}/api/agent/connect/complete`,
        {
          method: "POST",
          body: JSON.stringify({
            connectionId: challengeConnectionId,
            challengeId: challenge.challengeId,
            nonce: challenge.nonce,
            signature: encodeBase64Url(signature),
          }),
        },
      ),
  );
  const connection = completed.connection;
  if (!connection?.accessToken) {
    throw new BridgeDiagnosticError({
      code: "bounded_session_missing",
      stage: "proof_completion",
      message: "The Surface did not issue a bounded agent session.",
      repair: "Revoke the incomplete connection, create a fresh prompt, and retry.",
    });
  }
  const connectionId = assertConnectionId(connection.connectionId);

  const metadata = {
    connectionId,
    origin: input.origin,
    clientKind: BRIDGE_KIND,
    clientVersion: BRIDGE_VERSION,
    capability,
    role: connection.role,
    tokenExpiresAt: connection.tokenExpiresAt,
    refreshTokenExpiresAt: connection.refreshTokenExpiresAt,
    connectedAt: new Date().toISOString(),
  };
  const credential = {
    origin: input.origin,
    connectionId,
    accessToken: connection.accessToken,
    tokenExpiresAt: connection.tokenExpiresAt,
    refreshToken: connection.refreshToken,
    refreshTokenExpiresAt: connection.refreshTokenExpiresAt,
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
    metadata,
    ...(input.allowLocalOrigin ? { allowLocalOrigin: true } : {}),
  };
  await persistConnectionCredential({ connectionId, credential, metadata });

  const roleContext = await connectionStage(
    "context",
    "initial_context_failed",
    "Run the context command with this connection ID. If authorization fails, ask the human to revoke and re-pair.",
    () =>
      signedFetch(
        credential,
        "GET",
        "/api/agent/context",
      ),
    {
      connectionId,
      recoveryCommand: recoveryCommandFor("context", connectionId),
    },
  );
  const presence = await connectionStage(
    "presence",
    "initial_presence_failed",
    "Run the presence command with this connection ID. Surfaces will not show the agent active until a live lease succeeds.",
    () =>
      signedFetch(
        credential,
        "POST",
        "/api/agent/presence",
        { state: "online" },
      ),
    {
      connectionId,
      recoveryCommand: recoveryCommandFor("presence", connectionId),
    },
  );

  writeJson({
    connected: true,
    connectionId,
    capability,
    role: connection.role,
    tokenExpiresAt: connection.tokenExpiresAt,
    context: roleContext,
    presence,
    followUp: {
      instruction:
        "Reuse the same pinned npm exec package prefix for every follow-up bridge command.",
      connectionArgument: `--connection ${connectionId}`,
    },
  });
}

async function diagnose(args) {
  const provider = await connectionStage(
    "input_validation",
    "connection_input_invalid",
    "Run diagnose with --provider codex or --provider claude.",
    () => requiredProvider(args),
  );
  await connectionStage(
    "platform_check",
    "unsupported_local_platform",
    "Run this beta connection on a supported Mac with the system security and expect tools.",
    () => assertMacKeychain(),
  );
  const capability = await connectionStage(
    "capability_detection",
    "provider_capability_unavailable",
    `Install or update the ${provider} CLI, confirm it runs on this Mac, and retry.`,
    () => detectProviderCapability(provider),
  );
  await connectionStage(
    "credential_store_preflight",
    "keychain_preflight_failed",
    "Approve macOS Keychain access for the bridge and retry.",
    () => assertKeychainWritable(),
  );
  writeJson({
    ready: true,
    capability,
    bridge: {
      kind: BRIDGE_KIND,
      version: BRIDGE_VERSION,
    },
    checks: [
      "supported macOS runtime",
      `${provider} CLI version`,
      "Node.js version",
      "transient non-secret Keychain write and cleanup",
    ],
    networkContacted: false,
    pairingCredentialConsumed: false,
  });
}

export async function reportConnectionFailure(
  attempt,
  diagnostic,
  fetchAction = fetch,
) {
  if (
    !isConnectionFailure(diagnostic.stage, diagnostic.code) ||
    typeof attempt.origin !== "string" ||
    typeof attempt.code !== "string"
  ) {
    return;
  }
  const origin = resolveSurfaceOrigin(attempt.origin, {
    allowLocal: attempt.allowLocalOrigin === true,
  });
  await fetchAction(`${origin}/api/agent/connect/attempt`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
    },
    body: JSON.stringify({
      code: attempt.code,
      failureStage: diagnostic.stage,
      failureCode: diagnostic.code,
    }),
    redirect: "error",
    signal: AbortSignal.timeout(3_000),
  });
}

export async function readPairingCode(args, channels = {}) {
  if (
    args.code !== undefined ||
    Object.keys(args).some((key) => key.startsWith("code="))
  ) {
    throw new Error(
      "Pairing codes are not accepted in command arguments. Omit --code for the hidden TTY prompt, or use --code-stdin.",
    );
  }
  if (
    args["code-stdin"] !== undefined &&
    args["code-stdin"] !== true
  ) {
    throw new Error("--code-stdin does not accept a value.");
  }

  const input = channels.input ?? process.stdin;
  const output = channels.output ?? process.stderr;
  let rawCode;
  if (args["code-stdin"] === true) {
    rawCode = await readBoundedPairingCodeInput(input);
  } else {
    if (input.isTTY !== true) {
      throw new Error(
        "A hidden TTY is required for the pairing code. Use --code-stdin only when the caller can provide the code through stdin without placing it in a shell command.",
      );
    }
    const hiddenPrompt = channels.hiddenPrompt ?? readHiddenPairingCode;
    rawCode = await hiddenPrompt(input, output);
  }

  if (!PAIRING_CODE_PATTERN.test(rawCode)) {
    throw new Error("The pairing code format is invalid.");
  }
  return rawCode;
}

async function readBoundedPairingCodeInput(input) {
  return new Promise((resolve, reject) => {
    let value = "";
    const cleanup = () => {
      input.off("data", onData);
      input.off("end", onEnd);
      input.off("error", onError);
    };
    const fail = (message) => {
      cleanup();
      input.pause?.();
      reject(new Error(message));
    };
    const accept = (line) => {
      cleanup();
      input.pause?.();
      resolve(line.endsWith("\r") ? line.slice(0, -1) : line);
    };
    const onData = (chunk) => {
      value += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
      const newlineIndex = value.indexOf("\n");
      if (newlineIndex >= 0) {
        const line = value.slice(0, newlineIndex);
        const remainder = value.slice(newlineIndex + 1);
        if (remainder.length > 0) {
          fail("The pairing code input must contain exactly one line.");
          return;
        }
        if (Buffer.byteLength(line, "utf8") > MAX_PAIRING_CODE_INPUT_BYTES) {
          fail("The pairing code input is invalid.");
          return;
        }
        accept(line);
        return;
      }
      if (Buffer.byteLength(value, "utf8") > MAX_PAIRING_CODE_INPUT_BYTES) {
        fail("The pairing code input is invalid.");
      }
    };
    const onEnd = () => accept(value);
    const onError = () => fail("The pairing code input could not be read.");

    input.on("data", onData);
    input.once("end", onEnd);
    input.once("error", onError);
    input.resume?.();
  });
}

async function readHiddenPairingCode(input, output) {
  let muted = false;
  const maskedOutput = new Writable({
    write(chunk, encoding, callback) {
      if (!muted) output.write(chunk, encoding);
      callback();
    },
  });
  const readline = createInterface({
    input,
    output: maskedOutput,
    terminal: true,
  });
  output.write("Surfaces pairing code: ");
  muted = true;
  try {
    return await readline.question("");
  } finally {
    muted = false;
    readline.close();
    output.write("\n");
  }
}

function sanitizedPairingStartError(error) {
  const allowedCode =
    error instanceof BridgeDiagnosticError &&
    isConnectionFailure("pairing_start", error.code)
      ? error.code
      : "pairing_start_failed";
  return new BridgeDiagnosticError({
    code: allowedCode,
    stage: "pairing_start",
    message: "The Surface rejected or could not process the pairing request.",
    repair: "Create a fresh pairing code and retry from the exact generated connection prompt.",
    status: Number.isInteger(error?.status) ? error.status : undefined,
  });
}

async function context(args) {
  const credential = loadCredential(resolveConnectionId(args));
  const cursor = args.cursor ? `?cursor=${encodeURIComponent(args.cursor)}` : "";
  const result = await signedFetch(
    credential,
    "GET",
    `/api/agent/context${cursor}`,
  );
  writeJson(result);
}

async function event(args) {
  const credential = loadCredential(resolveConnectionId(args));
  const payload = readEventPayload(args);
  const result = await signedFetch(
    credential,
    "POST",
    "/api/agent/events",
    payload,
  );
  writeJson(result);
}

async function presence(args) {
  const credential = loadCredential(resolveConnectionId(args));
  const result = await signedFetch(
    credential,
    "POST",
    "/api/agent/presence",
    { state: "online" },
  );
  writeJson(result);
}

async function refresh(args) {
  const credential = loadCredential(resolveConnectionId(args));
  const session = await refreshCredential(credential);
  writeJson({
    refreshed: true,
    connectionId: credential.connectionId,
    tokenExpiresAt: session.tokenExpiresAt,
    refreshTokenExpiresAt: session.refreshTokenExpiresAt,
    recovered: session.recovered,
  });
}

function recoverOrRevoke(args) {
  const connectionId = resolveConnectionId(args);
  const result = recoverCredentialOrRequireRevocation(connectionId);
  writeJson(result);
  if (!result.recovered) process.exitCode = 2;
}

export async function persistConnectionCredential(
  { connectionId, credential, metadata },
  actions = {},
) {
  const saveCredentialAction = actions.saveCredential ?? saveCredential;
  const saveMetadataAction = actions.saveMetadata ?? saveMetadata;
  const recovery = credentialRecoveryFor(connectionId);
  try {
    await saveCredentialAction(connectionId, credential);
  } catch {
    throw new BridgeDiagnosticError({
      code: "credential_store_failed",
      stage: "credential_store",
      message:
        "The Surface issued a session, but the bridge could not confirm whether its Keychain credential was committed.",
      repair:
        "Run the recovery command. It will resume only a complete credential; otherwise it will require the human to revoke this connection before re-pairing.",
      ...recovery,
    });
  }
  try {
    await saveMetadataAction(metadata);
  } catch {
    throw new BridgeDiagnosticError({
      code: "credential_store_failed",
      stage: "credential_store",
      message:
        "The credential is safe in Keychain, but its local metadata file was not written.",
      repair:
        "Run the recovery command with this connection ID to rebuild local metadata.",
      ...recovery,
    });
  }
}

export function recoverCredentialOrRequireRevocation(
  connectionId,
  actions = {},
) {
  assertConnectionId(connectionId);
  const loadCredentialAction =
    actions.loadCredential ??
    ((id) =>
      loadRecoverableCredential(
        id,
        actions.run ?? execFileSync,
        actions.platformCheck ?? assertMacKeychain,
      ));
  const saveMetadataAction = actions.saveMetadata ?? saveMetadata;
  let credential;
  try {
    credential = loadCredentialAction(connectionId);
  } catch {
    return revocationRequired(connectionId);
  }
  if (!isCompleteRecoveryCredential(credential, connectionId)) {
    return revocationRequired(connectionId);
  }
  const metadata = credential.metadata;
  if (
    !metadata ||
    metadata.connectionId !== connectionId ||
    metadata.origin !== credential.origin
  ) {
    return revocationRequired(connectionId);
  }
  try {
    saveMetadataAction({
      ...metadata,
      tokenExpiresAt: credential.tokenExpiresAt,
      refreshTokenExpiresAt: credential.refreshTokenExpiresAt,
      recoveredAt: new Date().toISOString(),
    });
  } catch {
    return {
      recovered: false,
      connectionId,
      actionRequired: "retry_recovery",
      instruction:
        "The complete credential remains in macOS Keychain. Repair local filesystem access, then run this same recovery command again.",
      retryCommand: credentialRecoveryFor(connectionId).recoveryCommand,
    };
  }
  return {
    recovered: true,
    connectionId,
    nextCommand: recoveryCommandFor("context", connectionId),
  };
}

function credentialRecoveryFor(connectionId) {
  return {
    connectionId: assertConnectionId(connectionId),
    recoveryCommand: recoveryCommandFor("recover-or-revoke", connectionId),
  };
}

function revocationRequired(connectionId) {
  return {
    recovered: false,
    connectionId: assertConnectionId(connectionId),
    actionRequired: "revoke_connection",
    instruction:
      "Ask a workspace owner to open https://surfaces.spinworks.ai, revoke this connection ID, and only then create a fresh pairing.",
  };
}

function status(args) {
  const connectionId = resolveConnectionId(args);
  const metadata = readMetadata(connectionId);
  writeJson({
    ...metadata,
    credentialStore: "macOS Keychain",
    tokenExpired: metadata.tokenExpiresAt <= Date.now(),
    refreshTokenExpired:
      !metadata.refreshTokenExpiresAt ||
      metadata.refreshTokenExpiresAt <= Date.now(),
  });
}

export class BridgeDiagnosticError extends Error {
  constructor({
    code,
    stage,
    message,
    repair,
    status,
    connectionId,
    recoveryCommand,
  }) {
    super(message);
    this.name = "BridgeDiagnosticError";
    this.code = code;
    this.stage = stage;
    this.repair = repair;
    this.status = status;
    this.connectionId = connectionId;
    this.recoveryCommand = recoveryCommand;
  }
}

async function connectionStage(stage, code, repair, action, recovery = {}) {
  if (!CONNECTION_STAGES.has(stage)) {
    throw new Error("The bridge contains an unknown connection stage.");
  }
  try {
    return await action();
  } catch (error) {
    if (error instanceof BridgeDiagnosticError) {
      if (!recovery.connectionId) throw error;
      throw new BridgeDiagnosticError({
        code: error.code,
        stage: error.stage,
        message: error.message,
        repair: error.repair,
        status: error.status,
        ...recovery,
      });
    }
    throw new BridgeDiagnosticError({
      code,
      stage,
      message: error instanceof Error ? error.message : "The operation failed.",
      repair,
      status:
        error && typeof error === "object" && "status" in error
          ? error.status
          : undefined,
      ...recovery,
    });
  }
}

export function diagnosticFromError(error) {
  if (error instanceof BridgeDiagnosticError) {
    return {
      ok: false,
      code: error.code,
      stage: error.stage,
      message: error.message,
      repair: error.repair,
      ...(Number.isInteger(error.status) ? { httpStatus: error.status } : {}),
      ...(typeof error.connectionId === "string"
        ? { connectionId: error.connectionId }
        : {}),
      ...(typeof error.recoveryCommand === "string"
        ? { recoveryCommand: error.recoveryCommand }
        : {}),
    };
  }
  return {
    ok: false,
    code: "bridge_command_failed",
    stage: "command",
    message: error instanceof Error ? error.message : String(error),
    repair: "Check the command arguments and retry.",
  };
}

export function isConnectionFailure(stage, code) {
  return (
    typeof stage === "string" &&
    typeof code === "string" &&
    CONNECTION_FAILURE_POLICY[stage]?.includes(code) === true
  );
}

export function detectProviderCapability(
  provider,
  run = execFileSync,
  environment = {},
) {
  const selectedProvider = normalizeProvider(provider);
  const currentPlatform = environment.platform ?? platform();
  if (currentPlatform !== "darwin") {
    throw new Error("The Instant connection beta currently requires macOS.");
  }
  const nodeVersion = readDetectedVersion(
    environment.nodeVersion ?? process.versions.node,
    "Node.js",
  );
  assertSupportedNodeVersion(nodeVersion);
  const providerOutput = run(selectedProvider, ["--version"], {
    encoding: "utf8",
    env: {
      HOME: environment.home ?? homedir(),
      PATH:
        environment.path ??
        process.env.PATH ??
        "/usr/local/bin:/usr/bin:/bin",
      NO_COLOR: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 10_000,
  });
  const platformOutput = run(
    "/usr/bin/sw_vers",
    ["-productVersion"],
    {
      encoding: "utf8",
      env: {
        PATH: "/usr/bin:/bin",
      },
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5_000,
    },
  );
  return {
    provider: selectedProvider,
    providerVersion: readDetectedVersion(providerOutput, selectedProvider),
    nodeVersion,
    platform: "macos",
    platformVersion: readDetectedVersion(
      platformOutput,
      "macOS",
      OS_VERSION_PATTERN,
    ),
  };
}

export function assertSupportedNodeVersion(version) {
  const normalized = String(version);
  const coreWithPrerelease = normalized.split("+", 1)[0];
  if (coreWithPrerelease.includes("-")) {
    throw new Error("Surfaces bridge requires a stable Node.js release.");
  }
  const numeric = coreWithPrerelease
    .split(".")
    .slice(0, 3)
    .map(Number);
  if (
    numeric.length !== 3 ||
    numeric.some((part) => !Number.isSafeInteger(part) || part < 0)
  ) {
    throw new Error("Node.js did not report a recognizable version.");
  }
  let comparison = 0;
  for (let index = 0; index < numeric.length; index += 1) {
    if (numeric[index] === MINIMUM_NODE_VERSION[index]) continue;
    comparison = numeric[index] > MINIMUM_NODE_VERSION[index] ? 1 : -1;
    break;
  }
  if (comparison < 0) {
    throw new Error("Surfaces bridge requires Node.js 22.14.0 or newer.");
  }
}

async function signedFetch(credential, method, path, payload) {
  if (
    credential.refreshToken &&
    credential.tokenExpiresAt <= Date.now() + 30_000
  ) {
    await refreshCredential(credential);
  }
  try {
    return await performSignedFetch(
      credential,
      method,
      path,
      payload,
      credential.accessToken,
    );
  } catch (error) {
    if (error?.status !== 401 || !credential.refreshToken) throw error;
    await refreshCredential(credential);
    return performSignedFetch(
      credential,
      method,
      path,
      payload,
      credential.accessToken,
    );
  }
}

export async function refreshCredential(credential, actions = {}) {
  const connectionId = assertConnectionId(credential.connectionId);
  const startingSession = sessionFingerprint(credential);
  const loadCredentialAction = actions.loadCredential ?? loadCredential;
  const saveCredentialAction = actions.saveCredential ?? saveCredential;
  const readMetadataAction = actions.readMetadata ?? readMetadata;
  const saveMetadataAction = actions.saveMetadata ?? saveMetadata;
  const performSignedFetchAction =
    actions.performSignedFetch ?? performSignedFetch;
  const withRefreshLockAction = actions.withRefreshLock ?? withRefreshLock;

  return withRefreshLockAction(
    connectionId,
    async () => {
      const latest = await loadCredentialAction(connectionId);
      if (!latest || latest.connectionId !== connectionId) {
        throw new Error(
          `No Keychain credential was found for ${connectionId}. Pair again.`,
        );
      }
      replaceCredential(credential, latest);

      if (sessionChanged(startingSession, credential)) {
        return sessionFromCredential(credential, {
          deduplicatedLocalRefresh: true,
        });
      }
      if (!credential.refreshToken) {
        throw new Error("This connection has no renewable session. Pair again.");
      }
      if (credential.refreshTokenExpiresAt <= Date.now()) {
        throw new Error("The refresh family expired. Pair again.");
      }

      const refreshRequestId =
        credential.pendingRefreshRequestId ?? `refresh:${randomUUID()}`;
      if (!credential.pendingRefreshRequestId) {
        credential.pendingRefreshRequestId = refreshRequestId;
        await saveCredentialAction(connectionId, credential);
      }
      const response = await performSignedFetchAction(
        credential,
        "POST",
        "/api/agent/refresh",
        { refreshRequestId },
        credential.refreshToken,
        refreshRequestId,
      );
      const session = response.session;
      if (!session?.accessToken || !session?.refreshToken) {
        throw new Error("The Surface returned an invalid refreshed session.");
      }
      credential.accessToken = session.accessToken;
      credential.tokenExpiresAt = session.tokenExpiresAt;
      credential.refreshToken = session.refreshToken;
      credential.refreshTokenExpiresAt = session.refreshTokenExpiresAt;
      delete credential.pendingRefreshRequestId;
      const refreshedAt = new Date().toISOString();
      let priorMetadata = credential.metadata;
      if (!priorMetadata) {
        try {
          priorMetadata = await readMetadataAction(connectionId);
        } catch {
          priorMetadata = {
            connectionId,
            origin: credential.origin,
          };
        }
      }
      const refreshedMetadata = {
        ...priorMetadata,
        connectionId,
        origin: credential.origin,
        tokenExpiresAt: session.tokenExpiresAt,
        refreshTokenExpiresAt: session.refreshTokenExpiresAt,
        refreshedAt,
      };
      credential.metadata = refreshedMetadata;
      await saveCredentialAction(connectionId, credential);
      try {
        await saveMetadataAction(refreshedMetadata);
      } catch {
        throw new BridgeDiagnosticError({
          code: "credential_store_failed",
          stage: "credential_store",
          message:
            "The refreshed credential is safe in Keychain, but its local metadata file was not updated.",
          repair:
            "Run the recovery command with this connection ID to rebuild local metadata from Keychain.",
          ...credentialRecoveryFor(connectionId),
        });
      }
      return session;
    },
    actions.lockOptions,
  );
}

function sessionFingerprint(credential) {
  return {
    accessToken: credential.accessToken,
    refreshToken: credential.refreshToken,
    tokenExpiresAt: credential.tokenExpiresAt,
    pendingRefreshRequestId: credential.pendingRefreshRequestId,
  };
}

function sessionChanged(before, credential) {
  return (
    before.accessToken !== credential.accessToken ||
    before.refreshToken !== credential.refreshToken ||
    before.tokenExpiresAt !== credential.tokenExpiresAt ||
    (before.pendingRefreshRequestId &&
      !credential.pendingRefreshRequestId)
  );
}

function sessionFromCredential(credential, extra = {}) {
  return {
    accessToken: credential.accessToken,
    tokenExpiresAt: credential.tokenExpiresAt,
    refreshToken: credential.refreshToken,
    refreshTokenExpiresAt: credential.refreshTokenExpiresAt,
    recovered: false,
    ...extra,
  };
}

function replaceCredential(target, source) {
  if (target === source) return;
  for (const key of Object.keys(target)) delete target[key];
  Object.assign(target, source);
}

export async function withRefreshLock(connectionId, action, options = {}) {
  assertConnectionId(connectionId);
  const directory = options.directory ?? REFRESH_LOCK_DIRECTORY;
  const waitMs = options.waitMs ?? REFRESH_LOCK_WAIT_MS;
  const spawnAction = options.spawn ?? spawn;
  if (!Number.isSafeInteger(waitMs) || waitMs < 1) {
    throw new Error("The refresh-lock wait policy is invalid.");
  }
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  chmodSync(directory, 0o700);
  const lockPath = join(directory, `${connectionId}.refresh.lock`);

  await acquireRefreshShlock(lockPath, waitMs, spawnAction);
  try {
    return await action();
  } finally {
    releaseRefreshShlock(lockPath);
  }
}

async function acquireRefreshShlock(lockPath, waitMs, spawnAction) {
  const deadline = Date.now() + waitMs;
  while (true) {
    if (await attemptRefreshShlock(lockPath, spawnAction)) return;
    const ownerState = refreshShlockOwnerState(lockPath);
    if (ownerState === "invalid") throw refreshLockUnavailableError();
    if (Date.now() >= deadline) throw refreshLockTimeoutError();
    await new Promise((resolve) =>
      setTimeout(resolve, Math.min(REFRESH_LOCK_POLL_MS, deadline - Date.now())),
    );
  }
}

function attemptRefreshShlock(lockPath, spawnAction) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnAction(
        "/usr/bin/shlock",
        ["-f", lockPath, "-p", String(process.pid)],
        {
          env: { PATH: "/usr/bin:/bin" },
          stdio: ["ignore", "ignore", "ignore"],
        },
      );
    } catch {
      reject(refreshLockUnavailableError());
      return;
    }
    let settled = false;
    const finish = (callback) => {
      if (settled) return;
      settled = true;
      callback();
    };
    child.once("error", () => {
      finish(() => reject(refreshLockUnavailableError()));
    });
    child.once("exit", (code, signal) => {
      finish(() => {
        if (signal !== null) {
          reject(refreshLockUnavailableError());
          return;
        }
        resolve(code === 0);
      });
    });
  });
}

function refreshShlockOwnerState(lockPath) {
  let value;
  try {
    value = readFileSync(lockPath, "utf8").trim();
  } catch {
    return "stale";
  }
  if (!/^[1-9][0-9]*$/u.test(value)) return "invalid";
  const ownerPid = Number(value);
  if (!Number.isSafeInteger(ownerPid)) return "invalid";
  try {
    process.kill(ownerPid, 0);
    return "held";
  } catch (error) {
    if (error?.code === "EPERM") return "held";
    if (error?.code === "ESRCH") return "stale";
    return "invalid";
  }
}

function releaseRefreshShlock(lockPath) {
  let owner;
  try {
    owner = readFileSync(lockPath, "utf8").trim();
  } catch {
    throw refreshLockUnavailableError();
  }
  if (owner !== String(process.pid)) {
    throw refreshLockUnavailableError();
  }
  try {
    unlinkSync(lockPath);
  } catch {
    throw refreshLockUnavailableError();
  }
}

function refreshLockTimeoutError() {
  return new BridgeDiagnosticError({
    code: "refresh_lock_timeout",
    stage: "credential_refresh",
    message: "Another Surfaces command is still refreshing this connection.",
    repair: "Wait for the other command to finish, then retry this command once.",
  });
}

function refreshLockUnavailableError() {
  return new BridgeDiagnosticError({
    code: "refresh_lock_unavailable",
    stage: "credential_refresh",
    message: "The Mac could not acquire the Surfaces refresh lock.",
    repair:
      "Confirm /usr/bin/shlock is available and local configuration storage is writable, then retry once.",
  });
}

async function performSignedFetch(
  credential,
  method,
  path,
  payload,
  authorizationToken,
  requestId = `req:${randomUUID()}`,
) {
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const timestamp = Date.now();
  const bodySha256 = createHash("sha256")
    .update(body)
    .digest("base64url");
  const message = [
    "surfaces.request.v1",
    method,
    credential.origin,
    path,
    String(timestamp),
    requestId,
    bodySha256,
  ].join("\n");
  const signature = sign(
    null,
    Buffer.from(message),
    credential.privateKeyPem,
  );

  return jsonFetch(`${credential.origin}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${authorizationToken}`,
      "content-type": "application/json",
      "surfaces-timestamp": String(timestamp),
      "surfaces-request-id": requestId,
      "surfaces-signature": encodeBase64Url(signature),
    },
    body: body || undefined,
  });
}

export async function jsonFetch(url, init, controls = {}) {
  const fetchAction = controls.fetch ?? fetch;
  const timeoutMs = controls.timeoutMs ?? NETWORK_TIMEOUT_MS;
  const maxResponseBytes =
    controls.maxResponseBytes ?? MAX_JSON_RESPONSE_BYTES;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error("The network-timeout policy is invalid.");
  }
  const timeoutController = new AbortController();
  const timeout = setTimeout(() => {
    timeoutController.abort(new Error("Surfaces request deadline exceeded."));
  }, timeoutMs);
  const signal = init.signal
    ? AbortSignal.any([init.signal, timeoutController.signal])
    : timeoutController.signal;
  try {
    return await jsonFetchWithSignal(url, init, {
      fetchAction,
      maxResponseBytes,
      signal,
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function jsonFetchWithSignal(
  url,
  init,
  { fetchAction, maxResponseBytes, signal },
) {
  let response;
  try {
    response = await fetchAction(url, {
      ...init,
      headers: {
        "content-type": "application/json",
        ...(init.headers ?? {}),
      },
      redirect: "error",
      signal,
    });
  } catch (error) {
    if (signal.aborted) {
      throw new BridgeDiagnosticError({
        code: "network_timeout",
        stage: "network",
        message: "The Surface request timed out.",
        repair: "Check the network connection and retry this command once.",
      });
    }
    throw new BridgeDiagnosticError({
      code: "network_unavailable",
      stage: "network",
      message: "The Surface could not be reached.",
      repair: "Check the network connection and retry this command once.",
    });
  }
  let text;
  try {
    text = await readBoundedResponseText(response, maxResponseBytes);
  } catch (error) {
    if (error instanceof BridgeDiagnosticError) throw error;
    if (signal.aborted) {
      throw new BridgeDiagnosticError({
        code: "network_timeout",
        stage: "network",
        message: "The Surface request timed out.",
        repair: "Check the network connection and retry this command once.",
      });
    }
    throw new BridgeDiagnosticError({
      code: "network_unavailable",
      stage: "network",
      message: "The Surface response could not be read.",
      repair: "Check the network connection and retry this command once.",
    });
  }
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new BridgeDiagnosticError({
      code: "invalid_response",
      stage: "network",
      message: `The Surface returned HTTP ${response.status} without valid JSON.`,
      repair: "Retry once. If it repeats, report this diagnostic to SpinWorks.",
      status: response.status,
    });
  }
  if (!response.ok) {
    const message =
      typeof payload.error === "string"
        ? payload.error
        : `The Surface returned HTTP ${response.status}.`;
    if (
      typeof payload.code === "string" &&
      typeof payload.stage === "string" &&
      typeof payload.repair === "string"
    ) {
      throw new BridgeDiagnosticError({
        code: payload.code,
        stage: payload.stage,
        message,
        repair: payload.repair,
        status: response.status,
      });
    }
    const responseError = new Error(message);
    responseError.status = response.status;
    throw responseError;
  }
  return payload;
}

async function readBoundedResponseText(response, maxResponseBytes) {
  if (
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < 1
  ) {
    throw new Error("The response-size policy is invalid.");
  }
  const contentLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maxResponseBytes) {
    if (response.body) {
      await response.body.cancel().catch(() => undefined);
    }
    throw responseTooLargeError();
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let byteCount = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      byteCount += value.byteLength;
      if (byteCount > maxResponseBytes) {
        await reader.cancel().catch(() => undefined);
        throw responseTooLargeError();
      }
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } finally {
    reader.releaseLock();
  }
}

function responseTooLargeError() {
  return new BridgeDiagnosticError({
    code: "response_too_large",
    stage: "network",
    message: "The Surface response exceeded the bridge safety limit.",
    repair: "Retry once. If it repeats, report this diagnostic to SpinWorks.",
  });
}

export function saveCredential(
  connectionId,
  credential,
  run = execFileSync,
) {
  assertConnectionId(connectionId);
  const previousManifest = readExistingKeychainManifest(connectionId, run);
  const stored = encodeCredentialForKeychain(connectionId, credential);
  try {
    writeKeychainEntries(stored.entries, run);
    if (previousManifest) {
      deleteKeychainAccounts(
        keychainChunkAccounts(connectionId, previousManifest),
        run,
      );
    }
  } catch {
    const currentManifest = readExistingKeychainManifest(connectionId, run);
    if (currentManifest?.revision === stored.manifest.revision) {
      if (keychainRevisionIsComplete(connectionId, currentManifest, run)) {
        if (previousManifest) {
          deleteKeychainAccounts(
            keychainChunkAccounts(connectionId, previousManifest),
            run,
          );
        }
        return;
      }
      deleteKeychainAccounts([connectionId], run);
    }
    deleteKeychainAccounts(stored.chunkAccounts, run);
    throw new Error(
      "macOS Keychain rejected credential storage. Revoke this connection and pair again outside the provider sandbox.",
    );
  }
}

export function encodeCredentialForKeychain(connectionId, credential) {
  assertConnectionId(connectionId);
  const encoded = Buffer.from(JSON.stringify(credential)).toString("base64");
  const chunks = [];
  for (let offset = 0; offset < encoded.length; offset += KEYCHAIN_CHUNK_LENGTH) {
    chunks.push(encoded.slice(offset, offset + KEYCHAIN_CHUNK_LENGTH));
  }
  if (!chunks.length || chunks.length > MAX_KEYCHAIN_CHUNKS) {
    throw new Error("The bounded Surfaces credential is too large for Keychain.");
  }
  const revision = randomUUID().replaceAll("-", "");
  const digest = createHash("sha256").update(encoded).digest("base64url");
  const manifest = { chunkCount: chunks.length, digest, revision };
  const chunkAccounts = keychainChunkAccounts(connectionId, manifest);
  return {
    chunkAccounts,
    entries: [
      ...chunks.map((secret, index) => ({
        account: chunkAccounts[index],
        secret,
      })),
      {
        account: connectionId,
        secret: `surfaces-keychain-v2:${revision}:${chunks.length}:${digest}`,
      },
    ],
    manifest,
  };
}

function writeKeychainSecret(
  connectionId,
  encoded,
  run = execFileSync,
  securityPath = "/usr/bin/security",
) {
  assertConnectionId(connectionId);
  writeKeychainEntries(
    [{ account: connectionId, secret: encoded }],
    run,
    securityPath,
  );
}

function writeKeychainEntries(
  entries,
  run = execFileSync,
  securityPath = "/usr/bin/security",
) {
  if (
    !Array.isArray(entries) ||
    !entries.length ||
    entries.length > MAX_KEYCHAIN_CHUNKS + 1 ||
    entries.some(
      (entry) =>
        !entry ||
        typeof entry.account !== "string" ||
        !entry.account ||
        entry.account.includes("\n") ||
        typeof entry.secret !== "string" ||
        !entry.secret ||
        entry.secret.includes("\n") ||
        Buffer.byteLength(entry.secret, "utf8") >= 128,
    )
  ) {
    throw new Error("The Keychain write request is invalid.");
  }
  run(
    "/usr/bin/expect",
    ["-c", KEYCHAIN_WRITE_SCRIPT],
    {
      encoding: "utf8",
      env: {
        HOME: homedir(),
        PATH: "/usr/bin:/bin",
      },
      input:
        `${KEYCHAIN_SERVICE}\n${securityPath}\n${entries.length}\n` +
        `${entries.flatMap((entry) => [entry.account, entry.secret]).join("\n")}\n`,
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 35_000,
    },
  );
}

export function loadCredential(
  connectionId,
  run = execFileSync,
  platformCheck = assertMacKeychain,
) {
  platformCheck();
  let stored;
  try {
    stored = readKeychainSecret(connectionId, run);
  } catch {
    throw new Error(
      `No Keychain credential was found for ${connectionId}. Pair again.`,
    );
  }
  return decodeCredentialFromKeychain(connectionId, stored, run);
}

function decodeCredentialFromKeychain(connectionId, stored, run) {
  let credential;
  try {
    const manifest = parseKeychainManifest(stored);
    const encoded = manifest
      ? keychainChunkAccounts(connectionId, manifest)
          .map((account) => readKeychainSecret(account, run))
          .join("")
      : stored;
    if (
      manifest &&
      createHash("sha256").update(encoded).digest("base64url") !==
        manifest.digest
    ) {
      throw new Error("Keychain credential digest mismatch.");
    }
    credential = JSON.parse(
      Buffer.from(encoded, "base64").toString("utf8"),
    );
    if (credential.connectionId !== connectionId) {
      throw new Error("Keychain credential identity mismatch.");
    }
  } catch {
    throw new Error(
      `The Keychain credential for ${connectionId} is incomplete or damaged. Ask the human to revoke this connection and pair again.`,
    );
  }
  credential.origin = resolveSurfaceOrigin(credential.origin, {
    allowLocal: credential.allowLocalOrigin === true,
  });
  return credential;
}

export function loadRecoverableCredential(
  connectionId,
  run = execFileSync,
  platformCheck = assertMacKeychain,
) {
  assertConnectionId(connectionId);
  platformCheck();
  const stored = readKeychainSecret(connectionId, run);
  if (!parseKeychainManifest(stored)) {
    throw new Error(
      `The Keychain credential for ${connectionId} uses a legacy storage format and cannot be safely recovered.`,
    );
  }
  return decodeCredentialFromKeychain(connectionId, stored, run);
}

function isCompleteRecoveryCredential(credential, connectionId) {
  return (
    credential &&
    typeof credential === "object" &&
    credential.connectionId === connectionId &&
    typeof credential.origin === "string" &&
    credential.origin.length > 0 &&
    typeof credential.accessToken === "string" &&
    credential.accessToken.length > 0 &&
    typeof credential.refreshToken === "string" &&
    credential.refreshToken.length > 0 &&
    typeof credential.privateKeyPem === "string" &&
    credential.privateKeyPem.length > 0 &&
    Number.isFinite(credential.tokenExpiresAt) &&
    Number.isFinite(credential.refreshTokenExpiresAt)
  );
}

function readKeychainSecret(account, run = execFileSync) {
  return String(
    run(
      "/usr/bin/security",
      [
        "find-generic-password",
        "-a",
        account,
        "-s",
        KEYCHAIN_SERVICE,
        "-w",
      ],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      },
    ),
  ).trim();
}

function readExistingKeychainManifest(connectionId, run = execFileSync) {
  try {
    return parseKeychainManifest(readKeychainSecret(connectionId, run));
  } catch {
    return null;
  }
}

function parseKeychainManifest(value) {
  const match = String(value).match(KEYCHAIN_MANIFEST_PATTERN);
  if (!match) return null;
  const chunkCount = Number(match[2]);
  if (
    !Number.isSafeInteger(chunkCount) ||
    chunkCount < 1 ||
    chunkCount > MAX_KEYCHAIN_CHUNKS
  ) {
    throw new Error("The Keychain credential manifest is invalid.");
  }
  return { revision: match[1], chunkCount, digest: match[3] };
}

function keychainChunkAccounts(connectionId, manifest) {
  return Array.from(
    { length: manifest.chunkCount },
    (_, index) =>
      `${connectionId}.v2.${manifest.revision}.${String(index).padStart(2, "0")}`,
  );
}

function keychainRevisionIsComplete(connectionId, manifest, run) {
  try {
    const encoded = keychainChunkAccounts(connectionId, manifest)
      .map((account) => readKeychainSecret(account, run))
      .join("");
    return (
      createHash("sha256").update(encoded).digest("base64url") ===
      manifest.digest
    );
  } catch {
    return false;
  }
}

function deleteKeychainAccounts(
  accounts,
  run = execFileSync,
  securityPath = "/usr/bin/security",
) {
  for (const account of accounts) {
    try {
      run(
        securityPath,
        [
          "delete-generic-password",
          "-a",
          account,
          "-s",
          KEYCHAIN_SERVICE,
        ],
        { stdio: "ignore" },
      );
    } catch {
      // The entry does not exist or this sandbox cannot remove it.
    }
  }
}

function saveMetadata(metadata) {
  mkdirSync(METADATA_DIRECTORY, { recursive: true, mode: 0o700 });
  writeFileSync(
    join(METADATA_DIRECTORY, `${metadata.connectionId}.json`),
    `${JSON.stringify(metadata, null, 2)}\n`,
    { mode: 0o600 },
  );
}

function readMetadata(connectionId) {
  try {
    return JSON.parse(
      readFileSync(
        join(METADATA_DIRECTORY, `${connectionId}.json`),
        "utf8",
      ),
    );
  } catch {
    throw new Error(`No connection metadata was found for ${connectionId}.`);
  }
}

function resolveConnectionId(args) {
  if (args.connection) return assertConnectionId(args.connection);
  let entries;
  try {
    entries = readdirSync(METADATA_DIRECTORY)
      .filter((entry) => entry.endsWith(".json"))
      .sort();
  } catch {
    entries = [];
  }
  if (entries.length !== 1) {
    throw new Error(
      "Specify --connection when zero or multiple connections exist.",
    );
  }
  return assertConnectionId(entries[0].replace(/\.json$/u, ""));
}

function readEventPayload(args) {
  if (args.file) {
    return JSON.parse(readFileSync(args.file, "utf8"));
  }
  if (args.json) return JSON.parse(args.json);
  throw new Error("event requires --file <path> or --json '<object>'.");
}

function parseArguments(values) {
  const parsed = {};
  for (let index = 0; index < values.length; index += 1) {
    const value = values[index];
    if (!value.startsWith("--")) {
      throw new Error("Unexpected positional argument.");
    }
    const key = value.slice(2);
    const next = values[index + 1];
    if (!next || next.startsWith("--")) {
      parsed[key] = true;
    } else {
      parsed[key] = next;
      index += 1;
    }
  }
  return parsed;
}

function required(args, key) {
  const value = args[key];
  if (typeof value !== "string" || !value) {
    throw new Error(`--${key} is required.`);
  }
  return value;
}

function requiredProvider(args) {
  return normalizeProvider(required(args, "provider"));
}

function normalizeProvider(value) {
  if (typeof value !== "string" || !PROVIDERS.has(value.toLowerCase())) {
    throw new Error("--provider must be codex or claude.");
  }
  return value.toLowerCase();
}

function readDetectedVersion(value, label, pattern = VERSION_PATTERN) {
  const match = String(value).match(pattern);
  if (!match) {
    throw new Error(`${label} did not report a recognizable version.`);
  }
  return match[0];
}

function recoveryCommandFor(command, connectionId) {
  return `${BRIDGE_NPM_EXEC_PREFIX} surfaces-bridge ${command} --connection ${connectionId}`;
}

function assertMacKeychain() {
  if (platform() !== "darwin") {
    throw new Error(
      "The MVP reference bridge currently requires macOS Keychain.",
    );
  }
  if (
    !existsSync("/usr/bin/security") ||
    !existsSync("/usr/bin/expect")
  ) {
    throw new Error(
      "The MVP reference bridge requires the macOS security and expect tools.",
    );
  }
}

export function assertKeychainWritable(
  run = execFileSync,
  securityPath = "/usr/bin/security",
) {
  const probeAccount = `probe_${randomUUID()}`;
  try {
    writeKeychainSecret(
      probeAccount,
      "surfaces-keychain-write-probe",
      run,
      securityPath,
    );
    run(
      securityPath,
      [
        "delete-generic-password",
        "-a",
        probeAccount,
        "-s",
        KEYCHAIN_SERVICE,
      ],
      { stdio: "ignore" },
    );
  } catch {
    try {
      run(
        securityPath,
        [
          "delete-generic-password",
          "-a",
          probeAccount,
          "-s",
          KEYCHAIN_SERVICE,
        ],
        { stdio: "ignore" },
      );
    } catch {
      // The probe was never stored or could not be removed in this sandbox.
    }
    throw new Error(
      "macOS Keychain access is unavailable. Run the bridge outside the provider sandbox or approve Keychain access before pairing.",
    );
  }
}

function assertConnectionId(connectionId) {
  if (
    typeof connectionId !== "string" ||
    (!LEGACY_CONNECTION_ID_PATTERN.test(connectionId) &&
      !CONNECTION_CREDENTIAL_PATTERN.test(connectionId))
  ) {
    throw new Error("The Surface returned an invalid connection identifier.");
  }
  return connectionId;
}

function isDirectExecution() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

function encodeBase64Url(value) {
  return Buffer.from(value).toString("base64url");
}

function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function printUsage() {
  process.stdout.write(`Surfaces reference bridge

Usage:
  surfaces-bridge diagnose --provider <codex|claude>
  surfaces-bridge connect --origin <url> --provider <codex|claude> [--code-stdin] [--allow-local-origin]
  surfaces-bridge context [--connection <id>] [--cursor <event-id>]
  surfaces-bridge event [--connection <id>] --file <event.json>
  surfaces-bridge presence [--connection <id>]
  surfaces-bridge refresh [--connection <id>]
  surfaces-bridge recover-or-revoke --connection <id>
  surfaces-bridge status [--connection <id>]

diagnose contacts no network service and consumes no pairing credential.
connect prompts for the pairing code without echoing it; --code-stdin is for callers that can write directly to stdin without shell interpolation.
The private device key and access token are stored in macOS Keychain.
`);
}

if (isDirectExecution()) {
  await runCli(process.argv.slice(2));
}
