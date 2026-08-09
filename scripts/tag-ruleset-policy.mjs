import assert from "node:assert/strict";

export const TAG_RULESET_ID = 20600302;
export const TAG_RULESET_ATTESTATION =
  "ruleset 20600302 read back by juanma-spinworks: active refs/tags/v* no-bypass update+deletion";

export function verifyImmutableReleaseTagRuleset(ruleset) {
  assert.equal(ruleset.id, TAG_RULESET_ID);
  assert.equal(ruleset.name, "Immutable release tags");
  assert.equal(ruleset.target, "tag");
  assert.equal(ruleset.source_type, "Repository");
  assert.equal(ruleset.source, "juanma-spinworks/surfaces-bridge");
  assert.equal(ruleset.enforcement, "active");
  assert.deepEqual(ruleset.conditions, {
    ref_name: {
      exclude: [],
      include: ["refs/tags/v*"],
    },
  });
  assert.deepEqual(ruleset.bypass_actors, []);
  assert.equal(ruleset.current_user_can_bypass, "never");
  assert.deepEqual(
    ruleset.rules.map(({ type }) => type).sort(),
    ["deletion", "update"],
  );
  assert.equal(
    ruleset.rules.some(({ type }) => type === "creation"),
    false,
    "initial release-tag creation must remain allowed",
  );
  return ruleset;
}
