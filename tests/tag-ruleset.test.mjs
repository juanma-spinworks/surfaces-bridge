import assert from "node:assert/strict";
import test from "node:test";

import {
  TAG_RULESET_ATTESTATION,
  verifyImmutableReleaseTagRuleset,
} from "../scripts/tag-ruleset-policy.mjs";

function fixture() {
  return {
    id: 20600302,
    name: "Immutable release tags",
    target: "tag",
    source_type: "Repository",
    source: "juanma-spinworks/surfaces-bridge",
    enforcement: "active",
    conditions: {
      ref_name: { exclude: [], include: ["refs/tags/v*"] },
    },
    rules: [{ type: "update" }, { type: "deletion" }],
    bypass_actors: [],
    current_user_can_bypass: "never",
  };
}

test("release-tag policy allows creation but prevents mutation", () => {
  const ruleset = fixture();
  assert.equal(verifyImmutableReleaseTagRuleset(ruleset), ruleset);
  assert.equal(
    TAG_RULESET_ATTESTATION,
    "ruleset 20600302 read back by juanma-spinworks: active refs/tags/v* no-bypass update+deletion",
  );
});

for (const [name, mutate] of [
  ["disabled enforcement", (ruleset) => (ruleset.enforcement = "disabled")],
  ["wrong tag pattern", (ruleset) => (ruleset.conditions.ref_name.include = ["refs/tags/release-*"])],
  ["bypass actor", (ruleset) => ruleset.bypass_actors.push({ actor_id: 1 })],
  ["viewer bypass", (ruleset) => (ruleset.current_user_can_bypass = "always")],
  ["missing update rule", (ruleset) => ruleset.rules.shift()],
  ["missing deletion rule", (ruleset) => ruleset.rules.pop()],
  ["blocked creation", (ruleset) => ruleset.rules.push({ type: "creation" })],
]) {
  test(`release-tag policy fails closed on ${name}`, () => {
    const ruleset = fixture();
    mutate(ruleset);
    assert.throws(() => verifyImmutableReleaseTagRuleset(ruleset));
  });
}
