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

* Choose the [release path](#release-path) first: it decides where the release branch comes from, how fixes reach it, and which steps below apply.
* If any changes other than release-specific ones are needed, e.g. a bugfix or some ceremony-related fix that is useful also for future releases, they should be merged with a PR against `master` and not pushed to the release branch. How they then reach the release branch depends on the path:
    * **New line**: either the release continues from the same branch, in which case the fix is cherry-picked from `master` into the release branch and the branching/reset step of the branch setup is skipped, or a new release candidate is restarted from the latest `master`: the existing `release/X.Y.Z` branch is hard-reset back onto `master` and force-pushed, discarding the previous rc's commits from the branch tip (the tags remain)
    * **Patch**: the fix is cherry-picked from `master` with `git cherry-pick -x`. The branch is never reset onto `master`, which would turn the release into a new line. If a pick needs changes to apply, explain them in its commit message
    * If the fix is to code that `master` does not have, e.g. code that only exists on this line, open the PR against the release branch instead and link it in this issue
* Progress on the checklist must be provided as comments to the issue.
* Release tags must be signed and annotated (`git tag -s`), with a key registered on your GitHub account: the bundling workflow refuses a tag whose signature GitHub doesn't verify.

---

## Release path

Tick one option in each list, then delete the steps and sections of the options not taken. Steps and sections that name no option apply to all of them.

**Where the release comes from**

- [ ] **New line**: the first release of the `X.Y` line, cut from `master`
- [ ] **Patch**: a later release of the `X.Y` line, cut from the tag of the line's latest release. Use it when the release needs nothing that only `master` has

**What the candidate does to the devnet chain**

Pick it for the devnet alone. It usually matches what the release does to the chain it ships for, but the devnet can always start a new chain instead.

- [ ] **A. New chain**: the devnet starts a new chain from a new genesis, made by the ceremony. The state of the previous devnet chain is discarded
- [ ] **B. Hard fork**: the devnet keeps its chain and adds to its schedule an era with the ruleset and parameter changes the release brings. Nodes that do not upgrade before the era starts stop following the chain. No ceremony
- [ ] **C. No chain change**: the devnet keeps its chain and its schedule, and the candidate is deployed on top. Nodes of the previous release and of this one follow the same chain. No ceremony

## Branch Setup

- [ ] Edit the name of this issue to use the actual version being released
- [ ] **New line**: branch out from the latest `master` commit with a release branch named `release/X.Y.Z`. If this is not the first release candidate for this version and the release restarts from `master`, HARD reset the branch on top of `master` and force-push the new tip
- [ ] **Patch**: for the first release candidate of this version, branch out from the tag of the line's latest release with a release branch named `release/X.Y.Z`, cherry-pick the fixes the release ships from `master` with `git cherry-pick -x`, and push. For later ones, keep the branch. Post that tag, its checklist, and the list of picked PRs
- [ ] If this is not the first release candidate for this version, post the link of the previous release candidate GH release and the previous release candidate checklist. E.g., for the `X.Y.Z-rc.2` candidate, post the checklist and GH release for `X.Y.Z-rc.1`

## Release candidate preparation

- [ ] Checkout and pull the release branch
- [ ] Bump the Cargo workspace version to match the new release version `X.Y.Z-rc.N`
- [ ] Re-generate the workspace `Cargo.lock` file with `cargo update -w`
- [ ] Verify the `Cargo.lock` is now up to date with `cargo update -w --locked`
- [ ] Verify the `HEAD` of the release branch has green CI ✅
- [ ] Check that `scripts/logosctl.sha256` pins the `x86_64-linux` and `aarch64-linux` archives of the latest Logos Core release (A.B.C), which the node image will use. If not, add them: the release page shows the SHA-256 digest of each asset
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
- [ ] **New line**: branch out from the latest `master` commit with a release branch named `release/X.Y.Z`. If this is not the first release candidate for this version and the release restarts from `master`, HARD reset the branch on top of `master` and force-push the new tip
- [ ] **Patch**: for the first release candidate of this version, branch out from the module's tag for the line's latest release with a release branch named `release/X.Y.Z`, and cherry-pick with `git cherry-pick -x` the module fixes the release needs from the module's `master`. For later ones, keep the branch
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
- [ ] Manually trigger the [node Docker image build workflow][node-docker-build-workflow] from the `X.Y.Z-rc.N` tag. Use latest (A.B.C) Logos Core release for `LC Core Version`, `X.Y.Z-rc.N` for `LB Node Version`, and for `LB Module SHA256` the `sha256` that the [module index][module-index] lists for `blockchain_module` `X.Y.Z-rc.N`. Post that SHA-256 to this issue too.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Address the checklist of the generated GitHub release draft on the [releases page][github-releases]
- [ ] Post the link to the published release to this issue for easier review
- [ ] Wait for the workflow to complete before moving on to the next section

## Devnet deployment

The fleet's nodes start from the devnet chain's deployment, in `deployment/devnet/` on the `devnet` branch, and every push to the `devnet` branch deploys it. Variants B and C keep the devnet chain, so the candidate must run the rulesets of its eras unchanged: if one of them has changed since the chain started, start a new chain as in variant A instead.

### Variant A: New chain

- [ ] Checkout and hard reset the `devnet` branch to point to the latest commit of the current release branch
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
- [ ] Checkout and hard reset the `devnet` branch to point to the latest commit of the current release branch, and restore what the branch keeps on top of it with `git checkout origin/devnet -- .env.devnet compose.static.yml deployment/devnet`
- [ ] **B**: pick the epoch the new era starts at, a few epochs ahead of the devnet chain's current one, to leave time to deploy the candidate
- [ ] **B**: add the era to the devnet chain's deployment: copy the file of the devnet chain's current era in `deployment/devnet/era/schedule/` to a file named after that epoch, change in it the ruleset and the parameters the release changes, and list it under `eras` in `deployment/devnet/settings.yaml`, keyed by that epoch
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
- [ ] Update the release checklist template (this file and also `release.md`) or the GitHub release template with anything that was missing or that was fixed during the release process

---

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
