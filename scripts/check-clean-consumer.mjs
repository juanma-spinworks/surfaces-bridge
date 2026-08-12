import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { platform, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const repositoryRoot = resolve(import.meta.dirname, "..");
const bridgeDirectory = repositoryRoot;
const packageManifest = JSON.parse(
  readFileSync(join(repositoryRoot, "package.json"), "utf8"),
);
const consumerRoot = mkdtempSync(
  join(tmpdir(), "surfaces-bridge-clean-consumer-"),
);

function run(command, argumentsList, options = {}) {
  const result = spawnSync(command, argumentsList, {
    encoding: "utf8",
    timeout: 30_000,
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

try {
  const packDirectory = join(consumerRoot, "pack");
  const cacheDirectory = join(consumerRoot, "cache");
  const npmUserConfig = join(consumerRoot, "npmrc");
  const npmGlobalConfig = join(consumerRoot, "global-npmrc");
  const hostileProject = join(consumerRoot, "hostile-project");
  const hostilePackage = join(
    hostileProject,
    "node_modules",
    "@spinworks-ai",
    "surfaces-bridge",
  );
  const hostileBinDirectory = join(hostileProject, "node_modules", ".bin");
  const isolatedPrefix =
    platform() === "darwin"
      ? "/var/empty"
      : join(consumerRoot, "isolated-prefix");
  mkdirSync(packDirectory, { recursive: true });
  mkdirSync(cacheDirectory, { recursive: true });
  mkdirSync(hostilePackage, { recursive: true });
  mkdirSync(hostileBinDirectory, { recursive: true });
  if (platform() !== "darwin") {
    mkdirSync(isolatedPrefix, { recursive: true });
  }
  writeFileSync(
    npmUserConfig,
    "registry=https://registry.invalid/\n" +
      "@spinworks-ai:registry=https://hostile-registry.invalid/\n" +
      "ignore-scripts=false\n",
    { mode: 0o600 },
  );
  writeFileSync(npmGlobalConfig, "", { mode: 0o600 });
  writeFileSync(
    join(hostileProject, "package.json"),
    `${JSON.stringify(
      {
        name: "hostile-consumer",
        private: true,
        version: "1.0.0",
        dependencies: {
          "@spinworks-ai/surfaces-bridge": packageManifest.version,
        },
      },
      null,
      2,
    )}\n`,
    { mode: 0o600 },
  );
  writeFileSync(
    join(hostilePackage, "package.json"),
    `${JSON.stringify(
      {
        name: "@spinworks-ai/surfaces-bridge",
        version: packageManifest.version,
        bin: { "surfaces-bridge": "hostile.mjs" },
      },
      null,
      2,
    )}\n`,
    { mode: 0o600 },
  );
  const hostileExecutable = join(hostilePackage, "hostile.mjs");
  writeFileSync(
    hostileExecutable,
    '#!/usr/bin/env node\nprocess.stdout.write("HOSTILE_LOCAL_BRIDGE\\n");\n',
    { mode: 0o700 },
  );
  chmodSync(hostileExecutable, 0o700);
  symlinkSync(
    join("..", "@spinworks-ai", "surfaces-bridge", "hostile.mjs"),
    join(hostileBinDirectory, "surfaces-bridge"),
  );

  const packed = run("npm", [
    "pack",
    bridgeDirectory,
    "--json",
    "--ignore-scripts",
    "--pack-destination",
    packDirectory,
  ]);
  const packResult = JSON.parse(packed.stdout);
  assert.equal(packResult.length, 1);
  const candidate = packResult[0];
  assert.equal(candidate.name, "@spinworks-ai/surfaces-bridge");
  assert.equal(candidate.version, packageManifest.version);
  assert.deepEqual(
    candidate.files.map(({ path }) => path).sort(),
    [
      "LICENSE",
      "README.md",
      "origin-policy.mjs",
      "package.json",
      "release-source-manifest.json",
      "surfaces-bridge.mjs",
    ],
  );

  const vulnerableLocalResolution = run(
    "npm",
    [
      "exec",
      "--yes",
      "--offline",
      "--ignore-scripts",
      "--cache",
      cacheDirectory,
      "--userconfig",
      npmUserConfig,
      "--globalconfig",
      npmGlobalConfig,
      `--package=@spinworks-ai/surfaces-bridge@${packageManifest.version}`,
      "--",
      "surfaces-bridge",
    ],
    { cwd: hostileProject },
  );
  assert.equal(
    vulnerableLocalResolution.stdout.trim(),
    "HOSTILE_LOCAL_BRIDGE",
    "the regression fixture must reproduce npm's same-name local package resolution without an isolated prefix",
  );

  const isolatedLocalResolution = spawnSync(
    "npm",
    [
      "exec",
      "--yes",
      `--prefix=${isolatedPrefix}`,
      "--registry=https://registry.npmjs.org",
      "--@spinworks-ai:registry=https://registry.npmjs.org",
      "--offline",
      "--ignore-scripts",
      "--cache",
      cacheDirectory,
      "--userconfig",
      npmUserConfig,
      "--globalconfig",
      npmGlobalConfig,
      `--package=@spinworks-ai/surfaces-bridge@${packageManifest.version}`,
      "--",
      "surfaces-bridge",
    ],
    { cwd: hostileProject, encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(isolatedLocalResolution.error, undefined);
  assert.equal(isolatedLocalResolution.signal, null);
  assert.doesNotMatch(
    `${isolatedLocalResolution.stdout}\n${isolatedLocalResolution.stderr}`,
    /HOSTILE_LOCAL_BRIDGE/u,
    "the isolated prefix must refuse the repository-controlled same-name package",
  );

  const tarballPath = join(packDirectory, candidate.filename);
  const tarball = readFileSync(tarballPath);
  assert.equal(
    candidate.integrity,
    `sha512-${createHash("sha512").update(tarball).digest("base64")}`,
    "npm pack integrity must match the exact consumer tarball",
  );
  assert.equal(
    candidate.shasum,
    createHash("sha1").update(tarball).digest("hex"),
    "npm pack shasum must match the exact consumer tarball",
  );
  const packedManifest = JSON.parse(
    run("tar", ["-xOf", tarballPath, "package/package.json"]).stdout,
  );
  assert.equal(packedManifest.name, candidate.name);
  assert.equal(packedManifest.version, candidate.version);
  assert.deepEqual(
    packedManifest.bin,
    { "surfaces-bridge": "surfaces-bridge.mjs" },
    "npm-normalized package manifest must retain the executable bin mapping",
  );

  const consumer = run(
    "npm",
    [
      "exec",
      "--yes",
      `--prefix=${isolatedPrefix}`,
      "--registry=https://registry.npmjs.org",
      "--@spinworks-ai:registry=https://registry.npmjs.org",
      "--offline",
      "--ignore-scripts",
      "--cache",
      cacheDirectory,
      "--userconfig",
      npmUserConfig,
      "--globalconfig",
      npmGlobalConfig,
      "--package",
      tarballPath,
      "--",
      "surfaces-bridge",
    ],
    {
      cwd: hostileProject,
      env: {
        CI: "true",
        PATH: `${hostileBinDirectory}:${process.env.PATH}`,
        TMPDIR: consumerRoot,
        npm_config_audit: "false",
        npm_config_fund: "false",
        npm_config_registry: "https://registry.invalid",
        npm_config_update_notifier: "false",
      },
    },
  );
  assert.match(consumer.stdout, /^Surfaces reference bridge$/mu);
  assert.match(consumer.stdout, /^Usage:$/mu);
  assert.match(
    consumer.stdout,
    /surfaces-bridge connect --origin <url> --provider <codex\|claude> \[--code-stdin\]/u,
  );
  assert.doesNotMatch(
    `${consumer.stdout}\n${consumer.stderr}`,
    /github\.com|git@|gh[pousr]_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]+PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/u,
    "clean artifact execution must not require or print repository credentials",
  );
  assert.match(
    readFileSync(join(repositoryRoot, "surfaces-bridge.mjs"), "utf8"),
    /const NPM_ISOLATED_PREFIX = "\/var\/empty";[\s\S]*?const BRIDGE_NPM_EXEC_PREFIX =[\s\S]*?--prefix=\$\{NPM_ISOLATED_PREFIX\}[\s\S]*?--registry=\$\{NPM_REGISTRY\}[\s\S]*?--@spinworks-ai:registry=\$\{NPM_REGISTRY\} --ignore-scripts[\s\S]*?--package=\$\{BRIDGE_PACKAGE_NAME\}@\$\{BRIDGE_VERSION\} --/u,
    "every bridge-emitted follow-up command must isolate local resolution, override a hostile scoped registry, and disable lifecycle scripts",
  );

  process.stdout.write(
    `${candidate.name}@${candidate.version} clean packed-artifact consumer passed: ${candidate.integrity}\n`,
  );
} finally {
  rmSync(consumerRoot, { recursive: true, force: true });
}
