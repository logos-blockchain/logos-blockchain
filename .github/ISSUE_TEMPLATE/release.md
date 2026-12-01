---
name: Release Checklist
about: Checklist for releasing a new version
title: Release Checklist for X.Y.Z
labels: release
---

<!---

Most of the template content is the same or very similar to what is in `release-candidate.md`. So any changes to this file should be reflected there where relevant, and viceversa.

--->

# IMPORTANT

**READ THIS BEFORE STARTING WITH THE RELEASE**

* This checklist should only be used with a release candidate that has been thoroughly tested and can be "promoted" to be a release. No changes other than what is needed to release it are supposed to be committed from the commit of the last release candidate being released
* Progress on the checklist must be provided as comments to the issue.

---

## Branch Setup

- [ ] Edit the name of this issue to use the actual version being released
- [ ] Verify that the `HEAD` of the release branch `release/X.Y.Z` is the same commit that was released in the latest rc
- [ ] Post the link of the latest release candidate GH release and the previous release candidate checklist that we are promoting to a full release

## Release type

Pick the one variant this release is, tick it, and delete the other two from the [Chain setup](#chain-setup) and [Testnet deployment](#testnet-deployment) sections. Every other section applies to all three.

- [ ] **A. New chain**: the release starts a new testnet from a new genesis. The state of the previous testnet is discarded.
- [ ] **B. Hard fork**: the release continues the existing chain and adds an era to its schedule. Nodes that do not upgrade before the era starts stop following the chain.
- [ ] **C. Patch release**: the release changes neither the genesis nor the era schedule. Nodes of the previous release and of this one follow the same chain.

If unsure between B and C: any change to a consensus rule, to an era parameter, or to an encoding or protocol name that an era's digest commits to is a hard fork.

## Chain setup

### Variant A: New chain

- [ ] Update the inscription file at `deployment/ceremony/genesis/testnet/inscribe.yaml` by setting the `chain_id` field to `X.Y.Z` and the `genesis_time` field to be approximately 10 mins in the future, following the existing [ISO 8601](https://en.wikipedia.org/wiki/ISO_8601) datetime format. No need to change the `entropy_sources`
- [ ] Verify that `deployment/ceremony/genesis/testnet/deployment-template.yaml` declares a single era, starting at epoch 0, with the parameters the new chain should run under
- [ ] Commit and push the changes
- [ ] Manually trigger the [ceremony workflow][ceremony-workflow] from the `HEAD` of the release branch specifying the `testnet` image tag and the right version number `X.Y.Z`
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Wait for the workflow run to complete. The workflow will push a new commit on the release branch overwriting the binary's embedded deployment settings (`nodes/node/binary/src/config/deployment/settings.yaml` and the era files it includes, in `era/schedule/`) with the testnet settings.

### Variant B: Hard fork

Do NOT edit the inscription file and do NOT run the ceremony workflow: either one replaces the genesis of the chain being continued.

- [ ] Verify the new era is in the embedded schedule of the chain being continued: its main file lists the era under `eras`, keyed by the epoch it starts at, and the era's file sits next to the earlier ones (for the binary's default deployment: `nodes/node/binary/src/config/deployment/settings.yaml` and `era/schedule/`)
- [ ] Post the epoch the new era starts at, its first slot, and the UTC time of that slot (`genesis_time + first_slot × slot_duration`)
- [ ] Verify that time is still far enough in the future for every operator to upgrade after this release is published. Aim for at least 1 week of notice; this is a default, not a hard requirement, as some hard forks need a faster response. If the time has passed or the notice is too short for this fork, the era must be rescheduled to a later epoch and a new release candidate cut: the epoch is part of the era's digest, so a release candidate with the earlier epoch does not validate the new schedule
- [ ] Verify the genesis block and every earlier era are untouched: `git diff <previous release tag>..HEAD` shows no change to the `genesis_block` of the main file nor to any earlier era file. A changed byte in either changes the fork digest, and the node no longer talks to the nodes it is upgrading from
- [ ] Verify the latest release candidate was run against the live chain: a node started with it synced the chain from nodes of the previous release and followed the tip. Post the evidence (node logs or the release candidate checklist)
- [ ] Verify the latest release candidate crossed the era boundary on the devnet: blocks were produced in the new era, and a node restarted after the boundary recovered. Post the evidence
- [ ] Draft the upgrade notice for operators: the version to upgrade to, the UTC time the era starts at, and that nodes not upgraded by then stop following the chain. It is sent once the release is published

### Variant C: Patch release

Do NOT edit the inscription file and do NOT run the ceremony workflow.

- [ ] Verify the release changes neither the genesis nor the era schedule: `git diff <previous release tag>..HEAD -- nodes/node/binary/src/config/deployment deployment/ceremony/genesis` shows no change to an embedded `settings.yaml` nor to any era file
- [ ] Verify the latest release candidate was run against the live chain next to nodes of the previous release, and both followed the same tip. Post the evidence

## Release preparation

- [ ] Checkout and pull the release branch. For variant A, it should contain the bot generated commit updating the deployment settings as its `HEAD`
- [ ] Bump the Cargo workspace version to match the new release version `X.Y.Z`
- [ ] Re-generate the workspace `Cargo.lock` file with `cargo update -w`
- [ ] Verify the `Cargo.lock` is now up to date with `cargo update -w --locked`
- [ ] Verify the `HEAD` of the release branch has green CI ✅
- [ ] Commit the changes, and tag them with `X.Y.Z`
- [ ] Push the commit and the tag
- [ ] Manually trigger the [Logos Blockchain tools build workflow][build-logos-tools-docker-workflow] from the `X.Y.Z` tag on GitHub specifying the `testnet` image tag. Leave "Optional version tag" empty.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Without waiting for the workflow to complete, move on to the next section

## Release publication

- [ ] Manually trigger the [bundling workflow][release-bundling-workflow] from the `X.Y.Z` tag on GitHub with the `release` input to prepare the GitHub release draft with the built binaries
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Without waiting for the workflow to complete, move on to the next section
- [ ] Address checklist of the generated GitHub release in [https://github.com/logos-blockchain/logos-blockchain/releases](https://github.com/logos-blockchain/logos-blockchain/releases)
- [ ] Publish release
- [ ] Post the link to the published release to this issue for easier review

## Release module

- [ ] Enter the [logos-blockchain-module] repository locally.
- [ ] Branch out from the latest `master` commit with a release branch named `release/X.Y.Z`. If this is not the first release candidate for this version, HARD reset the branch on top of `master` and force-push the new tip
- [ ] Bump the `logos-blockchain.url` input in the `flake.nix` file: `logos-blockchain.url = "github:logos-blockchain/logos-blockchain?ref=X.Y.Z";`
- [ ] Set the version to `X.Y.Z` inside the `metadata.json` file
- [ ] Re-generate the `flake.lock` file using the command `nix flake lock`
- [ ] Commit the changes and tag them with `X.Y.Z`
- [ ] Push the commit and the tag
- [ ] Enter the [logos-modules-release] repository locally and  run `git submodule update --init --recursive`
- [ ] Branch out from the latest `master` commit with a release branch named `blockchain-module-X.Y.Z`
- [ ] Navigate to the `submodules/logos-blockchain-module` directory and checkout the `X.Y.Z` tag
- [ ] Commit the changes to the [logos-modules-release] repository
- [ ] Create a PR for the blockchain module version changes and merge it to the master
- [ ] Wait until `blockchain_module` appears in the [index.json](https://github.com/logos-co/logos-modules-release/releases/download/index/index.json) with version `X.Y.Z`
- [ ] Manually trigger the [node Docker image build workflow][node-docker-build-workflow] from the `X.Y.Z` tag. Use latest (A.B.C) Logos Core release for `LC Core Version` and `X.Y.Z` for `LB Node Version`.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Wait for the workflow to complete before moving on to the next section

## Testnet deployment

### Variant A: New chain — existing state cleanup

- [ ] Checkout and hard reset the `testnet` branch to point to the latest commit of the current release branch
- [ ] Symlink the environment file to the repo root with `ln -sf deployment/.env.testnet .env.testnet`
- [ ] Create a new symlink `compose.static.yml` -> `compose.setup.yml` with `ln -sf deployment/compose.setup.yml compose.static.yml`
- [ ] Commit and push to `testnet` branch to trigger the cleanup
- [ ] Wait around 1 minute for the previous deployment to be cleaned. Visit the [Testnet web UI][testnet-web-ui] and make sure it's in setup mode.

### Variant B: Hard fork — before deploying

The fleet keeps its state and its keys. Do NOT run the cleanup above.

- [ ] Verify the era has not started yet, and that there is time left to deploy and to roll back before it does
- [ ] Record the tip height and the last immutable block of a fleet node before the deployment
- [ ] Checkout and hard reset the `testnet` branch to point to the latest commit of the current release branch, and restore the symlinks `.env.testnet` and `compose.static.yml` -> `deployment/compose.run.yml`

### Variant C: Patch release — before deploying

The fleet keeps its state and its keys. Do NOT run the cleanup above.

- [ ] Checkout and hard reset the `testnet` branch to point to the latest commit of the current release branch, and restore the symlinks `.env.testnet` and `compose.static.yml` -> `deployment/compose.run.yml`

### Released version deployment (all variants)

- [ ] Verify the Logos Blockchain tools Docker image was properly built and pushed to the [GitHub container registry][logos-tools-image-container-registry]
- [ ] Wait for the new node Docker image to be built after triggering the workflow. It must have the `X.Y.Z` tag.
- [ ] Checkout `testnet` branch again and change the `compose.static.yml` symlink to now point to `deployment/compose.run.yml` with `ln -sf deployment/compose.run.yml compose.static.yml`. For variant A, the new symlink replaces the previous `deployment/compose.setup.yml`; for variants B and C this should be a no-op.
- [ ] Update `deployment/.env.testnet` file to contain `NODE_IMAGE_LABEL=X.Y.Z` set to version being released
- [ ] Commit and push the changes to trigger environment re-deployment
- [ ] Wait around 1 minute for deployment to be updated. Environment is now live.
- [ ] If needed, at any time you can download fleet nodes' configs and logs from [https://testnet.blockchain.logos.co/internal/node-data/](https://testnet.blockchain.logos.co/internal/node-data/)

### After deploying

- [ ] Variant A: verify the fleet produces blocks on the new chain
- [ ] Variants B and C: verify every fleet node is back online on the same chain as before, at or past the tip recorded earlier, and still follows nodes of the previous release
- [ ] Variant B: send the upgrade notice to operators
- [ ] Variant B: once the era has started, verify the fleet produces blocks in the new era and post the first block of the era to this issue
- [ ] Go back to the [GitHub Release][github-release-section] section and finalize the release

# Post-Release

- [ ] Update the release checklist template (this file and also `release-candidate.md`) or the GitHub release template with anything that was missing or that was fixed during the release process

---

[logos-tools-image-container-registry]: https://github.com/logos-blockchain/logos-blockchain/pkgs/container/logos-blockchain
[ceremony-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/genesis-ceremony.yml
[testnet-web-ui]: https://testnet.blockchain.logos.co/web
[build-logos-tools-docker-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/build-logos-tools.yml 
[release-bundling-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/prepare-release.yml
[github-release-section]: #release-publication
[node-docker-build-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/publish-node-image.yml
[logos-blockchain-module]: https://github.com/logos-blockchain/logos-blockchain-module
[logos-modules-release]: https://github.com/logos-co/logos-modules-release
