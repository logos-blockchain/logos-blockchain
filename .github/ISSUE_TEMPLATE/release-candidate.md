---
name: Release Candidate Checklist
about: Checklist for releasing a new candidate
title: Release Checklist for X.Y.Z-rc.N
labels: release
---

<!---

Most of the template content is the same or very similar to what is in `release.md`. So any changes to this file should be reflected there where relevant, and viceversa.

--->

# IMPORTANT

**READ THIS BEFORE STARTING WITH THE RELEASE**

* Choose the [release path](#release-path) first: it decides which steps below apply.
* Every release candidate and release of the `X.Y` line is tagged on the line's branch, `release/X.Y`. The line's first candidate cuts it from `master`; from then on, it only takes fixes. [RELEASING.md][releasing] describes the branches, what a patch may change, and where a fix goes.
* A fix the candidate needs reaches `release/X.Y` through a pull request against it, as [RELEASING.md][releasing-fixes] describes: a cherry-pick (`git cherry-pick -x`) of the fix merged into `master`; a fix of its own, with a counterpart on `master`, when the change made on `master` does not apply; or a fix only the line needs. Link each one in this issue. Only the version bump of this checklist is pushed to `release/X.Y` directly
* From the first candidate of `X.Y.Z` until `X.Y.Z` is released, merge into `release/X.Y` only the fixes meant for `X.Y.Z`: each one needs a new candidate
* The steps name the paths and workflow inputs of `master`, but the workflows run from the candidate's tag, with the files of `release/X.Y`: where the line's differ, follow the line's
* Progress on the checklist must be provided as comments to the issue.
* Release tags must be signed and annotated (`git tag -s`), with a key registered on your GitHub account: the bundling workflow refuses a tag whose signature GitHub doesn't verify.

---

## Release path

Tick one option in each list, then delete the steps and sections of the options not taken. Steps and sections that name no option apply to all of them.

**Where the candidate comes from**

- [ ] **New line**: a candidate of `X.Y.0`, the first release of the line. The line's first candidate cuts `release/X.Y` from `master`: it is the way to release what only `master` has
- [ ] **Patch**: a candidate of a later release of the line, `X.Y.Z`, cut from `release/X.Y`. Use it when everything the release needs is on `release/X.Y`, or can be backported to it, and the release is [compatible][releasing-patch] with the line's previous release

Below, `<previous release>` is, for a patch, the line's latest release, and for a new line, the latest release of the line before it.

**What the candidate does to the devnet chain**

Pick it for the devnet alone. It usually matches what the release does to the chain it ships for, but the devnet can always start a new chain instead.

- [ ] **A. New chain**: the devnet starts a new chain from a new genesis, made by the ceremony. The state of the previous devnet chain is discarded
- [ ] **B. Hard fork**: the devnet keeps its chain and adds to its schedule an era with the ruleset and parameter changes the release brings. Nodes that do not upgrade before the era starts stop following the chain. No ceremony
- [ ] **C. No chain change**: the devnet keeps its chain and its schedule, and the candidate is deployed on top. Nodes of the previous release and of this one follow the same chain. No ceremony

## Branch Setup

- [ ] Edit the name of this issue to use the actual version being released
- [ ] Post `<previous release>`, and the version the devnet runs now (`NODE_IMAGE_LABEL` in `deployment/.env.devnet` on the `devnet` branch). The devnet runs one line at a time: if that version is of another line, deploying this candidate ends that line's testing on the devnet
- [ ] If this is not the first release candidate for this version, post the link of the previous release candidate GH release and the previous release candidate checklist. E.g., for the `X.Y.Z-rc.2` candidate, post the checklist and GH release for `X.Y.Z-rc.1`

### New line

- [ ] **First candidate**: cut `release/X.Y` from the `master` commit the line starts from, one whose [post-merge checks][post-merge-checks] passed, and push it: `git switch -c release/X.Y <commit> && git push -u origin release/X.Y`. Post the commit
- [ ] **First candidate**: create the `backport/X.Y` label, e.g., `gh label create backport/X.Y --description "On the master PR of a fix release/X.Y needs too"`
- [ ] **Later candidates**: check that every fix the release needs from `master` is merged into `release/X.Y`. Such fixes carry the `backport/X.Y` label on their `master` pull request: each one (`is:pr is:merged base:master label:backport/X.Y`) has its backport or counterpart merged, or waits for a later release. Post the ones that wait
- [ ] **Later candidates**: check that no pull request against `release/X.Y` meant for this release is still open (`is:pr is:open base:release/X.Y`)
- [ ] **Later candidates**: post the pull requests merged into `release/X.Y` since the previous candidate. Each one says whether it is a backport, has a counterpart on `master`, or is release only
- [ ] **Later candidates that need more of `master` than a few backports**: re-cut the line, which is only allowed until `X.Y.0` is released. Hard reset `release/X.Y` onto the new `master` commit, cherry-pick onto it with `git cherry-pick -x` the line's commits that `master` does not have, version bumps aside, and force-push it, which the branch protection must allow. Post the commit the line now starts from, and the commits re-applied. Once `X.Y.0` is released, release a new line instead

### Patch

- [ ] Check that every fix the release needs from `master` is merged into `release/X.Y`. Such fixes carry the `backport/X.Y` label on their `master` pull request: each one (`is:pr is:merged base:master label:backport/X.Y`) has its backport or counterpart merged, or waits for a later release. Post the ones that wait
- [ ] Check that no pull request against `release/X.Y` meant for this release is still open (`is:pr is:open base:release/X.Y`)
- [ ] Post the pull requests merged into `release/X.Y` since `<previous release>`. Each one says whether it is a backport, has a counterpart on `master`, or is release only. Every other commit since then (`git log --oneline <previous release>..origin/release/X.Y`) is a version bump
- [ ] Check that none of them breaks the [compatibility][releasing-patch] of the release with `<previous release>`. One that does waits for the next line

## Release candidate preparation

- [ ] Checkout and pull `release/X.Y`
- [ ] Bump the Cargo workspace version to match the new release version `X.Y.Z-rc.N`
- [ ] Re-generate the workspace `Cargo.lock` file with `cargo update -w`
- [ ] Verify the `Cargo.lock` is now up to date with `cargo update -w --locked`
- [ ] Verify the `HEAD` of `release/X.Y` has green CI ✅
- [ ] Check that `scripts/logosctl.sha256` pins the `x86_64-linux` and `aarch64-linux` archives of the Logos Core release (A.B.C) the node image will use: the latest one, or for a patch, the one `<previous release>` used if the latest does not work with the line's module. If not, add them: the release page shows the SHA-256 digest of each asset
- [ ] Commit the changes, and tag them with a signed annotated tag: `git tag -s X.Y.Z-rc.N -m X.Y.Z-rc.N`
- [ ] Push the commit and the tag
- [ ] Manually trigger the [Logos Blockchain tools build workflow][build-logos-tools-docker-workflow] from the `X.Y.Z-rc.N` tag on GitHub specifying the `devnet` image tag. Leave "Optional version tag" empty.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Without waiting for the workflow to complete, move on to the next section

## Release candidate publication

- [ ] Manually trigger the [bundling workflow][release-bundling-workflow] from the `X.Y.Z-rc.N` tag on GitHub with the `release-candidate` input to prepare the GitHub release draft with the built binaries
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Without waiting for the workflow to complete, move on to the next section. The draft is published at the end of the next section, once its notes can carry the module's SHA-256

## Release candidate module

- [ ] Enter the [logos-blockchain-module] repository locally.
- [ ] **New line**, first candidate: cut the module's `release/X.Y` from its latest `master` commit, and push it
- [ ] Otherwise, check out the module's `release/X.Y`, with the module fixes the release needs merged into it the way fixes reach `release/X.Y` here. If `release/X.Y` was re-cut from `master` here, re-cut the module's from its own `master` too
- [ ] Bump the `logos-blockchain.url` input in the `flake.nix` file: `logos-blockchain.url = "github:logos-blockchain/logos-blockchain?ref=X.Y.Z-rc.N";`
- [ ] Set the version to `X.Y.Z-rc.N` inside the `metadata.json` file
- [ ] Re-generate the `flake.lock` file using the command `nix flake lock`
- [ ] Commit the changes and tag them with `X.Y.Z-rc.N`
- [ ] Push the commit and the tag
- [ ] Enter the [blockchain-modules-release] repository locally and run `git submodule update --init --recursive`
- [ ] Branch out from the latest `master` commit with a release branch named `blockchain-module-X.Y.Z-rc.N`
- [ ] Navigate to the `submodules/logos-blockchain-module` directory and checkout the `X.Y.Z-rc.N` tag
- [ ] Commit the changes to the [blockchain-modules-release] repository
- [ ] Manually trigger the [logos-blockchain-module-workflow] workflow with the `Force build` option selected from the `blockchain-module-X.Y.Z-rc.N` branch
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Wait for the workflow to complete before moving on to the next step
- [ ] Manually trigger the [node Docker image build workflow][node-docker-build-workflow] from the `X.Y.Z-rc.N` tag. Use the Logos Core release (A.B.C) pinned above for `LC Core Version`, `X.Y.Z-rc.N` for `LB Node Version`, and for `LB Module SHA256` the `sha256` that the [module index][module-index] lists for `blockchain_module` `X.Y.Z-rc.N`. Post that SHA-256 to this issue too.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Address the checklist of the generated GitHub release draft on the [releases page][github-releases]
- [ ] Post the link to the published release to this issue for easier review
- [ ] Wait for the workflow to complete before moving on to the next section

## Devnet deployment

The fleet's nodes start from the devnet chain's deployment, in `deployment/devnet/` on the `devnet` branch, and every push to the `devnet` branch deploys it. Variants B and C keep the devnet chain, so the candidate must run the rulesets of its eras unchanged: if one of them has changed since the chain started, start a new chain as in variant A instead.

### Variant A: New chain

- [ ] Checkout and hard reset the `devnet` branch to the `X.Y.Z-rc.N` tag
- [ ] Symlink the environment file to the repo root with `ln -sf deployment/.env.devnet .env.devnet`
- [ ] Create a new symlink `compose.static.yml` -> `compose.setup.yml` with `ln -sf deployment/compose.setup.yml compose.static.yml`
- [ ] Update the inscription file at `deployment/ceremony/genesis/devnet/inscribe.yaml` by setting the `chain_id` field to `X.Y.Z-rc.N` and the `genesis_time` field to be approximately 10 mins in the future, following the existing [ISO 8601](https://en.wikipedia.org/wiki/ISO_8601) datetime format. No need to change the `entropy_sources`
- [ ] Verify that `deployment/ceremony/genesis/devnet/deployment-template.yaml` declares a single era, starting at epoch 0, with the parameters the new chain should run under
- [ ] Commit and push to `devnet` branch to trigger the cleanup
- [ ] Wait around 1 minute for the previous deployment to be cleaned. Visit the [Devnet web UI][devnet-web-ui] and make sure it's in setup mode.
- [ ] Manually trigger the [ceremony workflow][ceremony-workflow] from the `HEAD` of the `devnet` branch specifying the `devnet` deployment and the right version number `X.Y.Z-rc.N`
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Wait for the workflow run to complete. The workflow will push a new commit on the `devnet` branch writing the new chain's deployment settings (`deployment/devnet/settings.yaml` and the era files it includes, in `era/schedule/`).

### Variants B and C: Keep the fleet's state

The fleet keeps its state and its keys. Do NOT run the cleanup above.

- [ ] Record the tip height and the last immutable block of a fleet node before the deployment
- [ ] Checkout and hard reset the `devnet` branch to the `X.Y.Z-rc.N` tag, and restore what the branch keeps on top of it with `git checkout origin/devnet -- .env.devnet compose.static.yml deployment/devnet`
- [ ] **B**: pick the epoch the new era starts at, a few epochs ahead of the devnet chain's current one, to leave time to deploy the candidate
- [ ] **B**: add the era to the devnet chain's deployment: copy the file of the devnet chain's current era in `deployment/devnet/era/schedule/` to a file named after the new era's number, the next one in the schedule (`1.yaml` after `0.yaml`), change in it the ruleset and the parameters the release changes, and list it under `eras` in `deployment/devnet/settings.yaml`, keyed by the epoch it starts at
- [ ] **B**: verify the genesis block and every earlier era are untouched: `git diff origin/devnet -- deployment/devnet` shows only the new era's file and the line that includes it. A changed byte in the genesis block or in an earlier era changes the fork digest: the node no longer talks to the nodes it is upgrading from, and refuses to start on the state it has already executed
- [ ] **B**: post the epoch the new era starts at, its first slot, and the UTC time of that slot (`genesis_time + first_slot × slot_duration`)
- [ ] **B**: commit, but do not push yet: the push in [Released version deployment](#released-version-deployment) deploys the era together with the candidate. A release that does not know the era's ruleset refuses to start from it

### Released version deployment

- [ ] Verify the Logos Blockchain tools Docker image was properly built and pushed to the [GitHub container registry][logos-tools-image-container-registry]
- [ ] Wait for the new node Docker image to be built after triggering the workflow. It must have the `X.Y.Z-rc.N` tag.
- [ ] Checkout `devnet` branch again, pulling the ceremony workflow's commit for variant A, and change the `compose.static.yml` symlink to now point to `deployment/compose.run.yml` with `ln -sf deployment/compose.run.yml compose.static.yml`. For variant A, the new symlink replaces the previous `deployment/compose.setup.yml`; for variants B and C this should be a no-op.
- [ ] Update `deployment/.env.devnet` file to contain `NODE_IMAGE_LABEL=X.Y.Z-rc.N` set to version being released
- [ ] Commit and push the changes to trigger environment re-deployment. For variant B, the push also deploys the new era
- [ ] Wait around 1 minute for deployment to be updated. Environment is now live.
- [ ] If needed, at any time you can download fleet nodes' configs and logs from [https://devnet.blockchain.logos.co/internal/node-data/](https://devnet.blockchain.logos.co/internal/node-data/)

### After deploying

- [ ] **A**: verify the fleet produces blocks on the new chain
- [ ] **B and C**: verify every fleet node is back online on the same chain as before, at or past the tip recorded earlier
- [ ] Go back to the [GitHub Release][github-release-candidate-section] section and finalize the release candidate

# Post-Release

- [ ] If this release candidate is ready to be "promoted" to a full release, open a new ticket using the release template and follow the checklist in there
- [ ] Update the release checklist template (this file and also `release.md`), [RELEASING.md][releasing], or the GitHub release template with anything that was missing or that was fixed during the release process. Backport to the maintained lines the fixes to the release tooling they carry

---

[releasing]: https://github.com/logos-blockchain/logos-blockchain/blob/master/RELEASING.md
[releasing-fixes]: https://github.com/logos-blockchain/logos-blockchain/blob/master/RELEASING.md#where-a-fix-goes
[releasing-patch]: https://github.com/logos-blockchain/logos-blockchain/blob/master/RELEASING.md#versions
[post-merge-checks]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/post-merge-checks.yml
[logos-tools-image-container-registry]: https://github.com/logos-blockchain/logos-blockchain/pkgs/container/logos-blockchain
[ceremony-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/genesis-ceremony.yml
[devnet-web-ui]: https://devnet.blockchain.logos.co/web
[build-logos-tools-docker-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/build-logos-tools.yml 
[release-bundling-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/prepare-release.yml
[github-release-candidate-section]: #release-candidate-publication
[node-docker-build-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/publish-node-image.yml
[module-index]: https://github.com/logos-blockchain/blockchain-modules-release/releases/download/index/index.json
[logos-blockchain-module]: https://github.com/logos-blockchain/logos-blockchain-module
[blockchain-modules-release]: https://github.com/logos-blockchain/blockchain-modules-release
[logos-blockchain-module-workflow]: https://github.com/logos-blockchain/blockchain-modules-release/actions/workflows/blockchain-module.yml
[github-releases]: https://github.com/logos-blockchain/logos-blockchain/releases
