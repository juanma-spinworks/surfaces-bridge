import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { platform, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import test from "node:test";

import { KEYCHAIN_WRITE_SCRIPT } from "../surfaces-bridge.mjs";

if (platform() !== "darwin") {
  throw new Error(
    "The Keychain prompt-channel matrix must run on a macOS worker.",
  );
}

const account = "conn_test-1";
const service = "ai.spinworks.surfaces.bridge";
const secret = "prompt-channel-sentinel";
const pairingCode =
  "srf_pair_v1.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const realKeychainTestEnabled =
  process.env.SURFACES_REAL_KEYCHAIN_TEST === "1" &&
  process.env.GITHUB_ACTIONS === "true" &&
  process.env.RUNNER_ENVIRONMENT === "github-hosted";

function run(command, argumentsList, options = {}) {
  const result = spawnSync(command, argumentsList, {
    encoding: "utf8",
    timeout: 15_000,
    ...options,
  });
  assert.equal(
    result.error,
    undefined,
    `${command} could not start: ${result.error?.message}`,
  );
  assert.equal(
    result.signal,
    null,
    `${command} was terminated by ${result.signal}`,
  );
  assert.equal(
    result.status,
    0,
    `${command} failed\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
  );
  return result;
}

test("actual hidden pairing prompt keeps the code out of PTY output and child process state", () => {
  const bridgePath = fileURLToPath(
    new URL("../surfaces-bridge.mjs", import.meta.url),
  );
  const script = String.raw`
set timeout 10
log_user 1
set node_script {const module = await import(process.env.BRIDGE_TEST_URL); await module.readPairingCode({}); process.stdout.write("accepted\n");}
spawn -noecho $env(BRIDGE_TEST_NODE) --input-type=module -e $node_script
expect {
  "Surfaces pairing code: " {
    set process_view [exec /bin/ps eww -p [exp_pid] -o command=]
    if {[string first "${pairingCode}" $process_view] >= 0} { exit 71 }
    send -- "${pairingCode}\r"
  }
  timeout { exit 72 }
  eof { exit 73 }
}
expect {
  -re {accepted\r?\n} {}
  timeout { exit 74 }
  eof { exit 75 }
}
expect eof
set result [wait]
exit [lindex $result 3]
`;
  const result = spawnSync("/usr/bin/expect", ["-c", script], {
    encoding: "utf8",
    env: {
      BRIDGE_TEST_NODE: process.execPath,
      BRIDGE_TEST_URL: pathToFileURL(bridgePath).href,
      HOME: process.env.HOME,
      PATH: "/usr/bin:/bin",
    },
    timeout: 15_000,
  });

  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  assert.equal(
    result.status,
    0,
    `stdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
  );
  assert.match(result.stdout, /Surfaces pairing code: /u);
  assert.match(result.stdout, /accepted/u);
  assert.doesNotMatch(
    `${result.stdout}\n${result.stderr}`,
    new RegExp(pairingCode, "u"),
  );
});

test(
  "production prompt writer adds, finds, and deletes a credential in an isolated Apple Keychain",
  { skip: !realKeychainTestEnabled },
  () => {
    const directory = mkdtempSync(
      join(tmpdir(), "surfaces-keychain-real-"),
    );
    const keychainPath = join(directory, "isolated.keychain-db");
    const realAccount = `integration_${randomUUID()}`;
    const realService = `ai.spinworks.surfaces.bridge.test.${randomUUID()}`;
    const realSecret = `isolated-keychain-${randomUUID()}`;
    let originalDefault;
    let defaultChanged = false;
    let keychainCreated = false;

    try {
      originalDefault = JSON.parse(
        run("/usr/bin/security", ["default-keychain", "-d", "user"])
          .stdout.trim(),
      );
      run("/usr/bin/security", ["create-keychain", "-p", "", keychainPath]);
      keychainCreated = true;
      run("/usr/bin/security", ["unlock-keychain", "-p", "", keychainPath]);
      run("/usr/bin/security", [
        "default-keychain",
        "-d",
        "user",
        "-s",
        keychainPath,
      ]);
      defaultChanged = true;

      const write = spawnSync(
        "/usr/bin/expect",
        ["-c", KEYCHAIN_WRITE_SCRIPT],
        {
          encoding: "utf8",
          env: {
            HOME: process.env.HOME,
            PATH: "/usr/bin:/bin",
          },
          input: `${realService}\n/usr/bin/security\n1\n${realAccount}\n${realSecret}\n`,
          timeout: 15_000,
        },
      );
      assert.equal(write.error, undefined);
      assert.equal(write.signal, null);
      assert.equal(
        write.status,
        0,
        "Expect-backed Keychain write failed without exposing its input",
      );
      assert.doesNotMatch(
        `${write.stdout}\n${write.stderr}`,
        new RegExp(realSecret, "u"),
      );

      const found = spawnSync(
        "/usr/bin/security",
        [
          "find-generic-password",
          "-a",
          realAccount,
          "-s",
          realService,
          "-w",
          keychainPath,
        ],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(found.error, undefined);
      assert.equal(found.signal, null);
      assert.equal(found.status, 0, "The isolated Keychain read failed.");
      assert.equal(
        createHash("sha256").update(found.stdout.trim()).digest("hex"),
        createHash("sha256").update(realSecret).digest("hex"),
      );
      const absentFromOriginal = spawnSync(
        "/usr/bin/security",
        [
          "find-generic-password",
          "-a",
          realAccount,
          "-s",
          realService,
          originalDefault,
        ],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(absentFromOriginal.error, undefined);
      assert.equal(absentFromOriginal.signal, null);
      assert.notEqual(absentFromOriginal.status, 0);
      assert.doesNotMatch(
        `${absentFromOriginal.stdout}\n${absentFromOriginal.stderr}`,
        new RegExp(realSecret, "u"),
      );

      run("/usr/bin/security", [
        "delete-generic-password",
        "-a",
        realAccount,
        "-s",
        realService,
        keychainPath,
      ]);
      const missing = spawnSync(
        "/usr/bin/security",
        [
          "find-generic-password",
          "-a",
          realAccount,
          "-s",
          realService,
          "-w",
          keychainPath,
        ],
        { encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(missing.error, undefined);
      assert.equal(missing.signal, null);
      assert.notEqual(missing.status, 0);
      assert.doesNotMatch(
        `${missing.stdout}\n${missing.stderr}`,
        new RegExp(realSecret, "u"),
      );
    } finally {
      let cleanupFailure;
      if (defaultChanged && originalDefault) {
        const restored = spawnSync(
          "/usr/bin/security",
          ["default-keychain", "-d", "user", "-s", originalDefault],
          { encoding: "utf8", timeout: 15_000 },
        );
        if (
          restored.error !== undefined ||
          restored.signal !== null ||
          restored.status !== 0
        ) {
          cleanupFailure = new Error(
            "The isolated Keychain test could not restore the original default Keychain.",
          );
        } else {
          const readback = spawnSync(
            "/usr/bin/security",
            ["default-keychain", "-d", "user"],
            { encoding: "utf8", timeout: 15_000 },
          );
          let restoredDefault;
          try {
            restoredDefault = JSON.parse(readback.stdout.trim());
          } catch {
            restoredDefault = undefined;
          }
          if (
            readback.error !== undefined ||
            readback.signal !== null ||
            readback.status !== 0 ||
            restoredDefault !== originalDefault
          ) {
            cleanupFailure = new Error(
              "The isolated Keychain test could not verify restoration of the original default Keychain.",
            );
          }
        }
      }
      if (keychainCreated) {
        const deleted = spawnSync(
          "/usr/bin/security",
          ["delete-keychain", keychainPath],
          { encoding: "utf8", timeout: 15_000 },
        );
        if (
          deleted.error !== undefined ||
          deleted.signal !== null ||
          deleted.status !== 0
        ) {
          cleanupFailure ??= new Error(
            "The isolated Keychain test could not delete its temporary Keychain.",
          );
        }
      }
      rmSync(directory, { recursive: true, force: true });
      if (cleanupFailure) throw cleanupFailure;
    }
  },
);

function writeHelper(directory, name, body) {
  const helper = join(directory, name);
  writeFileSync(
    helper,
    [
      "#!/bin/sh",
      'printf \'%s\\n\' "$@" > "$0.argv"',
      'env > "$0.env"',
      'printf \'%s\' "$$" > "$0.pid"',
      ...body,
      "",
    ].join("\n"),
    { mode: 0o700 },
  );
  chmodSync(helper, 0o700);
  return helper;
}

function runPromptScenario({
  body,
  expectedStatus,
  name,
  assertChildStopped = false,
  timeoutSeconds = 30,
}) {
  const directory = mkdtempSync(
    join(tmpdir(), `surfaces-keychain-${name}-`),
  );
  const helper = writeHelper(directory, "fake-security", body);
  const script = KEYCHAIN_WRITE_SCRIPT.replace(
    "set timeout 30",
    `set timeout ${timeoutSeconds}`,
  );
  const result = spawnSync(
    "/usr/bin/expect",
    ["-c", script],
    {
      encoding: "utf8",
      env: {
        HOME: process.env.HOME,
        PATH: "/usr/bin:/bin",
      },
      input: `${service}\n${helper}\n1\n${account}\n${secret}\n`,
      timeout: 10_000,
    },
  );

  try {
    assert.equal(result.error, undefined);
    assert.equal(result.signal, null);
    assert.equal(result.status, expectedStatus);
    assert.doesNotMatch(
      `${result.stdout}\n${result.stderr}\n${String(result.error ?? "")}`,
      new RegExp(secret, "u"),
    );

    const nestedArguments = readFileSync(`${helper}.argv`, "utf8");
    const nestedEnvironment = readFileSync(`${helper}.env`, "utf8");
    assert.equal(
      nestedArguments,
      [
        "add-generic-password",
        "-U",
        "-a",
        account,
        "-s",
        service,
        "-w",
        "",
      ].join("\n"),
    );
    assert.doesNotMatch(nestedArguments, new RegExp(secret, "u"));
    assert.doesNotMatch(nestedEnvironment, new RegExp(secret, "u"));
    if (assertChildStopped) {
      const childPid = Number(readFileSync(`${helper}.pid`, "utf8"));
      assert.throws(
        () => process.kill(childPid, 0),
        (error) => error?.code === "ESRCH",
      );
    }

    return {
      capturedSecret:
        expectedStatus === 0
          ? readFileSync(`${helper}.secret`, "utf8")
          : undefined,
    };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test("system Expect delivers two prompts without nested argv or env exposure", () => {
  const result = runPromptScenario({
    name: "success",
    expectedStatus: 0,
    body: [
      "printf 'password data for new item: '",
      "IFS= read -r first",
      "printf '\\nretype password for new item: '",
      "IFS= read -r second",
      '[ "$first" = "$second" ] || exit 2',
      'printf \'%s\\n%s\' "$first" "$second" > "$0.secret"',
    ],
  });
  assert.equal(result.capturedSecret, `${secret}\n${secret}`);
});

test("system Expect accepts a single successful password prompt", () => {
  const result = runPromptScenario({
    name: "one-prompt-success",
    expectedStatus: 0,
    body: [
      "printf 'password data for new item: '",
      "IFS= read -r first",
      'printf \'%s\' "$first" > "$0.secret"',
    ],
  });
  assert.equal(result.capturedSecret, secret);
});

for (const scenario of [
  {
    name: "zero-prompt-eof",
    expectedStatus: 66,
    body: ["exit 0"],
  },
  {
    name: "one-prompt-nonzero",
    expectedStatus: 9,
    body: [
      "printf 'password data for new item: '",
      "IFS= read -r first",
      "exit 9",
    ],
  },
  {
    name: "two-prompt-nonzero",
    expectedStatus: 9,
    body: [
      "printf 'password data for new item: '",
      "IFS= read -r first",
      "printf '\\nretype password for new item: '",
      "IFS= read -r second",
      "exit 9",
    ],
  },
  {
    name: "third-prompt",
    expectedStatus: 65,
    assertChildStopped: true,
    body: [
      "printf 'password data for new item: '",
      "IFS= read -r first",
      "printf '\\nretype password for new item: '",
      "IFS= read -r second",
      "printf '\\npassword data for new item: '",
      "IFS= read -r third",
    ],
  },
  {
    name: "timeout",
    expectedStatus: 67,
    assertChildStopped: true,
    timeoutSeconds: 1,
    body: ["sleep 5"],
  },
]) {
  test(`system Expect rejects ${scenario.name} without leaking output`, () => {
    runPromptScenario(scenario);
  });
}
