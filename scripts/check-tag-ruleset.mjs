import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

import {
  TAG_RULESET_ATTESTATION,
  TAG_RULESET_ID,
  verifyImmutableReleaseTagRuleset,
} from "./tag-ruleset-policy.mjs";

const runGh = (args) =>
  execFileSync("gh", args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();

assert.equal(
  runGh(["api", "--hostname", "github.com", "user", "--jq", ".login"]),
  "juanma-spinworks",
  "activate the authenticated juanma-spinworks GitHub account",
);
const ruleset = JSON.parse(
  runGh([
    "api",
    "--hostname",
    "github.com",
    `repos/juanma-spinworks/surfaces-bridge/rulesets/${TAG_RULESET_ID}`,
  ]),
);
verifyImmutableReleaseTagRuleset(ruleset);

process.stdout.write(
  `Authenticated admin readback passed. Use this exact workflow input:\n${TAG_RULESET_ATTESTATION}\n`,
);
