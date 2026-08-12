# npm publication and trusted-release ceremony

This ceremony publishes `@spinworks-ai/surfaces-bridge` from the protected
public `juanma-spinworks/surfaces-bridge` repository. Confirm first that the
maintainer controls the `spinworks-ai` npm scope and has account-level 2FA.

## First publication: 0.2.0

npm cannot stage a brand-new package, and a trusted publisher cannot be
configured until the package exists. The first release is therefore a narrow,
one-use bootstrap exception:

1. Create the public-repository GitHub environment `npm-production`. Restrict it
   to `main`, require a maintainer review, and disallow administrator bypass if
   the repository plan supports that rule.
2. Activate the authenticated `juanma-spinworks` GitHub CLI account and run
   `node scripts/check-tag-ruleset.mjs` immediately before creating the tag.
   This admin-only readback verifies ruleset ID `20600302`, named
   `Immutable release tags`, is active for exactly `refs/tags/v*`, has zero
   bypass actors and `current_user_can_bypass: never`, forbids update and
   deletion, and does not forbid initial creation. Anonymous access and the
   workflow's read-only token cannot prove the bypass list, so the workflow
   honestly requires the exact attestation phrase printed by this script
   instead of claiming it repeated the privileged observation.

   ```text
   ruleset 20600302 read back by juanma-spinworks: active refs/tags/v* no-bypass update+deletion
   ```
3. Require the strict successful `package` and `keychain-macos` checks on
   protected `main`, with stale approvals dismissed. Read the protection rule
   back, confirm both checks are green on the exact merge commit, then create
   and push the immutable tag `v0.2.0` at that commit. Confirm that
   `release-source-manifest.json` contains the exact public bridge and origin
   policy SHA-256 values. It deliberately contains no private-application
   commit: the private application owns the reverse pin to this public commit.
4. In the npm website, create the shortest-lived granular access token allowed
   for the single bootstrap run. Enable **Bypass 2FA** because this GitHub job is
   a noninteractive direct publish. Under **Packages and scopes**, grant
   **Read and write** only to the `@spinworks-ai` scope; organization-management
   permission alone does not grant package publishing. Give it no unrelated
   package, organization, or user permissions. Store it only as the
   `NPM_BOOTSTRAP_TOKEN` secret on the `npm-production` environment.
5. Run **Release npm package** from `main` with:
   - version: `0.2.0`
   - mode: `bootstrap`
   - confirmation: `publish @spinworks-ai/surfaces-bridge@0.2.0`
   - tag_ruleset_attestation: the exact phrase printed by the authenticated
     admin readback script
6. Inspect the candidate job, package fingerprint, and exact public source
   commit before approving the environment deployment. The candidate and
   publication jobs also use the pinned npm CLI 11.15.0 to physically install
   and audit an immutable, dependency-free npm package carrying both a registry
   signature and SLSA provenance. This live gate prevents a lockfile-only or
   incompatible audit command from reaching an irreversible publish step.
7. The guarded job publishes with
   `npm publish --access public --provenance`, compares live registry integrity
   with the approved candidate, physically installs that exact version with
   lifecycle scripts disabled, and runs npm's cryptographic signature and
   Sigstore attestation audit from a clean temporary consumer with verified
   bundles included in its JSON result. The verifier decodes that same
   npm-verified SLSA bundle—not a later fetch—and requires the exact repository,
   release workflow, tarball, workflow run, and exact public release commit.
8. Delete the GitHub environment secret and revoke the granular Bypass-2FA
   token immediately after the verified release; then verify both are absent.
9. Preserve the workflow run and `verified-release-0.2.0` evidence artifact,
   then repeat clean-Mac Codex and Claude enrollment before external alpha.

The token is not a substitute for maintaining account-level 2FA. npm currently
requires either interactive 2FA or a granular write token created with Bypass
2FA for a direct package creation. Only granular tokens are supported, and
granular tokens must be created in the npm website. This exception exists only
because staged publishing and trusted-publisher setup both require an existing
package.

The workflow pins Node.js 22.14.0, npm CLI 11.15.0, and every GitHub-owned
action to an immutable commit. It refuses a branch other than public `main`, a
source commit that differs from `origin/main`, a missing or mismatched
`vVERSION` tag, a dirty checkout, or a mistyped human confirmation.

## Subsequent publications

After the package exists:

Immutable `v0.2.1` is evidence of a failed, unpublished release candidate. Keep
that tag and source commit unchanged; never retry, republish, or allowlist
`0.2.1`. Evidence: tag `v0.2.1` resolves to
`c741eac50f41799664825dc14344ecd6ed46edf8`, workflow
[run 31381175287](https://github.com/juanma-spinworks/surfaces-bridge/actions/runs/31381175287)
ended in failure, and the public npm registry returned `E404` for exact version
`0.2.1` on 2026-08-10. Version `0.2.2` then completed the token-free
trusted-stage and verify-published sequence from protected commit
`fdb56921f64d33bb00a817734da97f3f53817862`: workflow runs
[31407783194](https://github.com/juanma-spinworks/surfaces-bridge/actions/runs/31407783194)
and
[31408112446](https://github.com/juanma-spinworks/surfaces-bridge/actions/runs/31408112446)
staged, human-approved, and independently verified the live npm artifact.
Version `0.2.3` completed the ordinary trusted-publisher path with
cross-process refresh serialization and bounded network reads. Version `0.2.4`
completed the same path with organization-bound pairing credential input.
Version `0.2.5` completed that pairing-credential release and was independently
verified from the public registry.
Version `0.2.6` is the next ordinary trusted-publisher candidate; it preserves
the canonical npmjs.org and lifecycle-script trust boundary in every generated
recovery and follow-up command, isolates package resolution from repository
dependencies with the root-owned macOS `/var/empty` prefix, and accepts
the exact organization-bound connection credential returned by the server
after pairing while retaining safe legacy beta identifiers. Merge the reviewed
`0.2.6` source, create `v0.2.6` at that exact protected-main commit,
and use the same trusted-stage and verify-published sequence below.
The verification read allows
at most seven registry reads over a total 105-second inter-read delay window,
and retries only npm `E404` while newly published metadata propagates. npm's
internal fetch retries are disabled; each fetch has an 8-second timeout, each
npm process has a 10-second hard timeout, and successful propagation must remain
inside a three-minute total elapsed bound. Both post-publication verification
jobs also have a 15-minute defense-in-depth timeout. Authentication, transport,
timeout, malformed metadata, fingerprint, signature, provenance, source, and
tag failures do not retry. The verified receipt records the observed read count,
inter-read wait, actual elapsed time, and every reviewed timeout. The release
preflight permanently rejects bootstrap mode for
every version other than `0.2.0`, so `0.2.6` cannot use the historical npm-token
path even if that workflow option is selected.

1. Configure its npm trusted publisher with:
   - GitHub owner: `juanma-spinworks`
   - repository: `surfaces-bridge`
   - workflow filename: `release.yml`
   - environment: `npm-production`
   - allowed action: stage-only `npm stage publish`
2. In package publishing access, select
   **Require two-factor authentication and disallow tokens**.
3. Confirm that no npm publication token remains.
4. For each version, merge and test the version bump. Immediately before
   tagging, rerun the authenticated admin ruleset readback above, then tag the
   exact current `main`. Run the workflow in `trusted-stage` mode with
   confirmation `stage @spinworks-ai/surfaces-bridge@VERSION` and the exact
   `tag_ruleset_attestation` phrase printed by that readback.
5. Inspect the staged record and tarball on npm, then approve it with
   maintainer 2FA. Staging does not require 2FA; approval always does.
6. Record the trusted-stage workflow's numeric run ID and run attempt from its
   summary. After npm reports the version live, rerun **Release npm package**
   from the same tagged `main` commit with all of these inputs:
   - version: `VERSION`
   - mode: `verify-published`
   - confirmation: `verify @spinworks-ai/surfaces-bridge@VERSION`
   - tag_ruleset_attestation: rerun the authenticated admin readback immediately
     before this workflow and paste its exact phrase
   - publication_run_id: the exact trusted-stage workflow run ID
   - publication_run_attempt: the exact trusted-stage run attempt

   The verification job downloads that exact trusted-stage run's preserved
   candidate manifest, proves its package fingerprint, commit, workflow mode,
   run ID, and attempt match the approved release, then compares registry
   integrity and shasum, cryptographically audits registry signatures and
   provenance, and preserves a verified receipt. It never substitutes evidence
   generated by the later verification run for the publishing run's evidence.
7. Only after that verification succeeds may the private Surfaces application
   update its allowlist to the exact public bridge commit, version, and source
   hashes and run its own fetch-and-parity deployment gate.

Trusted staging uses GitHub OIDC and carries no npm token. npm's current
staged-publishing requirements are npm CLI 11.15.0 or later and Node.js 22.14.0
or later. The package must already exist because staged publishing cannot
create a brand-new package.

Primary npm references:

- <https://docs.npmjs.com/staged-publishing/>
- <https://docs.npmjs.com/trusted-publishers/>
- <https://docs.npmjs.com/creating-and-viewing-access-tokens/>
