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

* Choose the [release path](#release-path) first: it decides which steps below apply.
* Every release candidate and release of the `X.Y` line is tagged on the line's branch, `release/X.Y`. [RELEASING.md][releasing] describes the branches, what a patch may change, and where a fix goes.
* This checklist should only be used with a release candidate that has been thoroughly tested and can be "promoted" to be a release. The only commits on `release/X.Y` between the latest candidate's tag and the release's tag are this checklist's: the version bump and the testnet's deployment, that is a new genesis (variant A), a new era (variant B), or, for a new line, the deployment of the chain it continues (variants B and C). Anything else needs a new candidate. The one exception is a patch that changes nothing on the chain (variant C), which may skip release candidates: it is then tagged from `release/X.Y` once the checks of the [branch setup](#branch-setup) pass
* The steps name the paths and workflow inputs of `master`, but the workflows run from the release's tag, with the files of `release/X.Y`: where the line's differ, follow the line's
* Progress on the checklist must be provided as comments to the issue.
* Release tags must be signed and annotated (`git tag -s`), with a key registered on your GitHub account: the bundling workflow refuses a tag whose signature GitHub doesn't verify.

---

## Release path

Tick one option in each list, then delete the steps and sections of the options not taken. Steps and sections that name no option apply to all of them.

**Where the release comes from**

- [ ] **New line**: `X.Y.0`, the first release of the line, from `release/X.Y`, which its candidates cut from `master`
- [ ] **Patch**: a later release of the line, `X.Y.Z`, from `release/X.Y`, and [compatible][releasing-patch] with the line's previous release

Below, `<previous release>` is, for a patch, the line's latest release, and for a new line, the release the testnet runs.

**What the release does to the testnet chain**

Pick it for the testnet alone. It may differ from what the release candidates did to the devnet chain. The testnet can keep its chain (B or C) only if a node of this release syncs it from genesis and follows its tip, which takes running every era the chain has started as `<previous release>` does. A patch always can. A new line cannot if `master` changed the rules of one of those eras.

- [ ] **A. New chain**: the testnet starts a new chain from a new genesis, made by the ceremony. The state of the previous testnet chain is discarded
- [ ] **B. Hard fork**: the testnet keeps its chain and adds to its schedule an era with the ruleset and parameter changes the release brings. Nodes that do not upgrade before the era starts stop following the chain. No ceremony
- [ ] **C. No chain change**: the testnet keeps its chain and its schedule, and the release is deployed on top. Nodes of the previous release and of this one follow the same chain. No ceremony

## Branch Setup

- [ ] Edit the name of this issue to use the actual version being released
- [ ] Post `<previous release>`
- [ ] If the release promotes a release candidate: verify that `release/X.Y` has no commit after the latest candidate, `X.Y.Z-rc.N` (`git log --oneline X.Y.Z-rc.N..origin/release/X.Y` prints nothing), and post the link of the latest release candidate GH release and the release candidate checklist that we are promoting to a full release
- [ ] **Patch** without release candidates (variant C only): check that every fix the release needs is merged into `release/X.Y`: each merged pull request labelled `backport/X.Y` (`is:pr is:merged base:master label:backport/X.Y`) is backported or has a counterpart, and no open pull request against `release/X.Y` (`is:pr is:open base:release/X.Y`) is meant for this release
- [ ] **Patch** without release candidates: post the pull requests merged into `release/X.Y` since `<previous release>`. Each one says whether it is a backport, has a counterpart on `master`, or is release only, and none breaks the [compatibility][releasing-patch] of the release with `<previous release>`

## Chain setup

### Variant A: New chain

- [ ] Update the inscription file at `deployment/ceremony/genesis/testnet/inscribe.yaml` by setting the `chain_id` field to `X.Y.Z` and the `genesis_time` field to be approximately 10 mins in the future, following the existing [ISO 8601](https://en.wikipedia.org/wiki/ISO_8601) datetime format. No need to change the `entropy_sources`
- [ ] Verify that `deployment/ceremony/genesis/testnet/deployment-template.yaml` declares a single era, starting at epoch 0, with the parameters the new chain should run under
- [ ] Commit and push the changes to `release/X.Y`
- [ ] Manually trigger the [ceremony workflow][ceremony-workflow] from `release/X.Y` specifying the `testnet` deployment and the right version number `X.Y.Z`
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Wait for the workflow run to complete. The workflow will push a new commit on `release/X.Y` overwriting the binary's embedded deployment settings (`nodes/node/binary/src/config/deployment/settings.yaml` and the era files it includes, in `era/schedule/`) with the testnet settings.
- [ ] Verify that a node built from `release/X.Y` and started the way operators start it, with an empty deployment, reports the new chain's ID (the `chain_id` set above) on `/chain/id`

### Variant B: Hard fork

Do NOT edit the inscription file and do NOT run the ceremony workflow: either one replaces the genesis of the chain being continued. The release adds the new era to the testnet's deployment, built into the binary: its release candidates only rehearsed the era on the devnet.

- [ ] **New line**: copy the testnet's deployment from `<previous release>` with `git checkout <previous release> -- nodes/node/binary/src/config/deployment/settings.yaml nodes/node/binary/src/config/deployment/era/schedule`, and commit it. A patch already carries it
- [ ] Pick the epoch the new era starts at, far enough in the future for every operator to upgrade after this release is published. Aim for at least 1 week of notice; this is a default, not a hard requirement, as some hard forks need a faster response
- [ ] Add the era with a pull request against `release/X.Y`: copy the file of the testnet chain's current era in `nodes/node/binary/src/config/deployment/era/schedule/` to a file named after the new era's number, the next one in the schedule (`1.yaml` after `0.yaml`), change in it the ruleset and the parameters the release changes, and list it under `eras` in `nodes/node/binary/src/config/deployment/settings.yaml`, keyed by the epoch it starts at
- [ ] Verify the genesis block and every earlier era are untouched: `git diff <previous release>..HEAD -- 'nodes/node/binary/src/config/deployment/*.yaml'` shows only the new era's file and the line that includes it. A changed byte in the genesis block or in an earlier era changes the fork digest: the node no longer talks to the nodes it is upgrading from, and refuses to start on the state it has already executed
- [ ] Post the epoch the new era starts at, its first slot, and the UTC time of that slot (`genesis_time + first_slot × slot_duration`)
- [ ] Verify that a node built from `release/X.Y` and started the way operators start it, with an empty deployment, syncs the chain from nodes of the previous release and follows the tip. Post the evidence (node logs)
- [ ] Verify the latest release candidate crossed the era boundary on the devnet: blocks were produced in the new era, and a node restarted after the boundary recovered. Post the evidence
- [ ] Draft the upgrade notice for operators: the version to upgrade to, the UTC time the era starts at, and that nodes not upgraded by then stop following the chain. It is sent once the release is published

### Variant C: No chain change

Do NOT edit the inscription file and do NOT run the ceremony workflow.

- [ ] **New line**: copy the testnet's deployment from `<previous release>` with `git checkout <previous release> -- nodes/node/binary/src/config/deployment/settings.yaml nodes/node/binary/src/config/deployment/era/schedule`, and commit it. A patch already carries it
- [ ] Verify the release changes neither the genesis nor the era schedule: `git diff <previous release>..HEAD -- 'nodes/node/binary/src/config/deployment/*.yaml'` shows no change
- [ ] Verify that a node built from `release/X.Y` and started the way operators start it, with an empty deployment, follows the same tip as nodes of the previous release. Post the evidence (node logs)

## Release preparation

- [ ] Checkout and pull `release/X.Y`, with the commits of the [chain setup](#chain-setup), if any, at its tip
- [ ] Bump the Cargo workspace version to match the new release version `X.Y.Z`
- [ ] Re-generate the workspace `Cargo.lock` file with `cargo update -w`
- [ ] Verify the `Cargo.lock` is now up to date with `cargo update -w --locked`
- [ ] Verify the `HEAD` of `release/X.Y` has green CI ✅
- [ ] Check that `scripts/logosctl.sha256` pins the `x86_64-linux` and `aarch64-linux` archives of the Logos Core release (A.B.C) the node image will use: the one the latest release candidate used. **Patch** without release candidates: the latest one, or the one `<previous release>` used if the latest does not work with the line's module. If not, add them: the release page shows the SHA-256 digest of each asset
- [ ] Commit the changes, and tag them with a signed annotated tag: `git tag -s X.Y.Z -m X.Y.Z`
- [ ] Push the commit and the tag
- [ ] Manually trigger the [Logos Blockchain tools build workflow][build-logos-tools-docker-workflow] from the `X.Y.Z` tag on GitHub specifying the `testnet` image tag. Leave "Optional version tag" empty.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Without waiting for the workflow to complete, move on to the next section

## Release publication

- [ ] Manually trigger the [bundling workflow][release-bundling-workflow] from the `X.Y.Z` tag on GitHub with the `release` input to prepare the GitHub release draft with the built binaries
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Without waiting for the workflow to complete, move on to the next section. The draft is published at the end of the next section, once its notes can carry the module's SHA-256

## Release module

- [ ] Enter the [logos-blockchain-module] repository locally.
- [ ] Check out the module's `release/X.Y`. If the release promotes a release candidate, the branch has no commit after the candidate's tag. **Patch** without release candidates: merge into it first the module fixes the release needs, the way fixes reach `release/X.Y` here
- [ ] Bump the `logos-blockchain.url` input in the `flake.nix` file: `logos-blockchain.url = "github:logos-blockchain/logos-blockchain?ref=X.Y.Z";`
- [ ] Set the version to `X.Y.Z` inside the `metadata.json` file
- [ ] Re-generate the `flake.lock` file using the command `nix flake lock`
- [ ] Commit the changes and tag them with `X.Y.Z`
- [ ] Push the commit and the tag
- [ ] Enter the [logos-modules-release] repository locally and run `git submodule update --init --recursive`
- [ ] Branch out from the latest `master` commit with a release branch named `blockchain-module-X.Y.Z`
- [ ] Navigate to the `submodules/logos-blockchain-module` directory and checkout the `X.Y.Z` tag
- [ ] Commit the changes to the [logos-modules-release] repository
- [ ] Create a PR for the blockchain module version changes and merge it to the master
- [ ] Wait until `blockchain_module` appears in the [index.json](https://github.com/logos-co/logos-modules-release/releases/download/index/index.json) with version `X.Y.Z`
- [ ] Manually trigger the [node Docker image build workflow][node-docker-build-workflow] from the `X.Y.Z` tag. Use the Logos Core release (A.B.C) pinned above for `LC Core Version`, `X.Y.Z` for `LB Node Version`, and for `LB Module SHA256` the `sha256` that the [module index][module-index] lists for `blockchain_module` `X.Y.Z`. Post that SHA-256 to this issue too.
- [ ] Post the link to the workflow run to this issue for easier review
- [ ] Address the checklist of the generated GitHub release draft on the [releases page][github-releases]. If a newer line already has a release, untick *Set as the latest release* before publishing
- [ ] Post the link to the published release to this issue for easier review
- [ ] Wait for the workflow to complete before moving on to the next section
- [ ] **If a newer line already has a release**: the workflow also moved the image's `latest` tag to `X.Y.Z`. Point it back to the newest release: `docker buildx imagetools create -t ghcr.io/logos-blockchain/logos-blockchain-node:latest ghcr.io/logos-blockchain/logos-blockchain-node:<newest release>`

## Testnet deployment

The fleet's nodes start from the deployment built into the node image, as operators start their nodes, and every push to the `testnet` branch deploys the image it names.

### Variant A: New chain

- [ ] Checkout and hard reset the `testnet` branch to the `X.Y.Z` tag
- [ ] Symlink the environment file to the repo root with `ln -sf deployment/.env.testnet .env.testnet`
- [ ] Create a new symlink `compose.static.yml` -> `compose.setup.yml` with `ln -sf deployment/compose.setup.yml compose.static.yml`
- [ ] Commit and push to `testnet` branch to trigger the cleanup
- [ ] Wait around 1 minute for the previous deployment to be cleaned. Visit the [Testnet web UI][testnet-web-ui] and make sure it's in setup mode.

### Variants B and C: Keep the fleet's state

The fleet keeps its state and its keys. Do NOT run the cleanup above.

- [ ] **B**: verify the era has not started yet, and that there is time left to deploy and to roll back before it does
- [ ] Record the tip height and the last immutable block of a fleet node before the deployment
- [ ] Checkout and hard reset the `testnet` branch to the `X.Y.Z` tag, and restore what the branch keeps on top of it with `git checkout origin/testnet -- .env.testnet compose.static.yml`

### Released version deployment

- [ ] Verify the Logos Blockchain tools Docker image was properly built and pushed to the [GitHub container registry][logos-tools-image-container-registry]
- [ ] Wait for the new node Docker image to be built after triggering the workflow. It must have the `X.Y.Z` tag.
- [ ] Checkout `testnet` branch again and change the `compose.static.yml` symlink to now point to `deployment/compose.run.yml` with `ln -sf deployment/compose.run.yml compose.static.yml`. For variant A, the new symlink replaces the previous `deployment/compose.setup.yml`; for variants B and C this should be a no-op.
- [ ] Update `deployment/.env.testnet` file to contain `NODE_IMAGE_LABEL=X.Y.Z` set to version being released
- [ ] Commit and push the changes to trigger environment re-deployment. For variant B, the push also deploys the new era
- [ ] Wait around 1 minute for deployment to be updated. Environment is now live.
- [ ] If needed, at any time you can download fleet nodes' configs and logs from [https://testnet.blockchain.logos.co/internal/node-data/](https://testnet.blockchain.logos.co/internal/node-data/)

### After deploying

- [ ] **A**: verify the fleet produces blocks on the new chain
- [ ] **B and C**: verify every fleet node is back online on the same chain as before, at or past the tip recorded earlier, and still follows nodes of the previous release
- [ ] **B**: send the upgrade notice to operators
- [ ] Go back to the [GitHub Release][github-release-section] section and finalize the release

# Post-Release

- [ ] **A and B**: post which release lines no longer follow the chain: for A, every earlier line; for B, every line without the new era, once the era starts. They get no more patches for this chain
- [ ] If this release changed which lines run on the testnet, or which ones get fixes, update the [maintained lines][releasing-lines] with a pull request against `master`
- [ ] Update the release checklist template (this file and also `release-candidate.md`), [RELEASING.md][releasing], or the GitHub release template with anything that was missing or that was fixed during the release process. Backport to the maintained lines the fixes to the release tooling they carry

---

[releasing]: https://github.com/logos-blockchain/logos-blockchain/blob/master/RELEASING.md
[releasing-patch]: https://github.com/logos-blockchain/logos-blockchain/blob/master/RELEASING.md#versions
[releasing-lines]: https://github.com/logos-blockchain/logos-blockchain/blob/master/RELEASING.md#maintained-lines
[logos-tools-image-container-registry]: https://github.com/logos-blockchain/logos-blockchain/pkgs/container/logos-blockchain
[ceremony-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/genesis-ceremony.yml
[testnet-web-ui]: https://testnet.blockchain.logos.co/web
[build-logos-tools-docker-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/build-logos-tools.yml 
[release-bundling-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/prepare-release.yml
[github-release-section]: #release-publication
[node-docker-build-workflow]: https://github.com/logos-blockchain/logos-blockchain/actions/workflows/publish-node-image.yml
[module-index]: https://github.com/logos-blockchain/blockchain-modules-release/releases/download/index/index.json
[logos-blockchain-module]: https://github.com/logos-blockchain/logos-blockchain-module
[logos-modules-release]: https://github.com/logos-co/logos-modules-release
[github-releases]: https://github.com/logos-blockchain/logos-blockchain/releases
