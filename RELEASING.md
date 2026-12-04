# Releasing

How releases are branched, what a patch may change, and where a fix goes. The steps of each release are in the issue templates: the [release candidate checklist](.github/ISSUE_TEMPLATE/release-candidate.md), whose candidates run on the devnet, and the [release checklist](.github/ISSUE_TEMPLATE/release.md), whose releases run on the testnet.

## Branches

- `master` is where development happens. Every change lands there first, unless it cannot (see [Where a fix goes](#where-a-fix-goes)). It may stop being compatible with the chains the devnet and the testnet run at any time.
- `release/X.Y`, e.g. `release/0.4`, is the branch of the `X.Y` release line. It is cut from `master` for the line's first release candidate, `X.Y.0-rc.1`, and kept while the line is maintained. Every release candidate and release of the line is tagged on it. It only takes fixes and the commits of the release checklists.
- `devnet` and `testnet` are what the fleets run: a tag of a line, with the deployment's own commits on top (`.env.<env>`, `compose.static.yml`). They are reset at every deployment.

The [module repository][logos-blockchain-module] has a `release/X.Y` branch per line too, cut from its own `master` at the same time as this repository's.

## Versions

- A **new line**, `X.Y.0`, is cut from `master`: it is the only way to release what only `master` has. Depending on what `master` changed, its release starts a new chain, hard forks the chain the testnet runs, or neither.
- A **patch**, `X.Y.Z` with `Z` ≥ 1, is cut from `release/X.Y`. Operators upgrade to it in place, so it must be compatible with the line's previous release:
  - **Chain**: it has the same genesis, and the same rules for every era the chain has started: it accepts the blocks and transactions the previous release accepts, and nothing else. Changing a rule takes a new era, a hard fork, which a patch only adds when a fix needs it.
  - **Network**: it talks to nodes of the previous release, over the same protocols and encodings.
  - **Node**: it starts from the state and the `user_config.yaml` a node of the previous release left, with nothing for the operator to do.
  - **Interfaces**: its HTTP API and its module interface stay compatible.

  A change that breaks any of these waits for the next line.
- Release candidates, `X.Y.Z-rc.N`, run on the devnet. Releases, `X.Y.Z`, run on the testnet.

## Where a fix goes

| The fix is needed on | Pull requests |
| --- | --- |
| `master` and `release/X.Y`, and the change made on `master` applies to `release/X.Y` | One against `master` and, once it is merged, its cherry-pick (`git cherry-pick -x`) against `release/X.Y` |
| `master` and `release/X.Y`, but the change made on `master` does not apply to `release/X.Y` | One against each branch, each linking the other |
| `release/X.Y` only: code `master` no longer has, the line's chain or deployment, compatibility with older releases | One against `release/X.Y`, saying why `master` does not need it |

- **`master` first.** A fix needed on both is merged into `master` first, or together with the line's, so that the next line does not bring the bug back. The exception is a fix for a vulnerability that is not public yet (see [SECURITY.md](SECURITY.md)): it can be released on the line first, and reaches `master` as soon as it can be disclosed.
- **Label what a line needs.** Whoever fixes a bug that a maintained line has puts the `backport/X.Y` label on the `master` pull request and, once it is merged, opens the line's pull request. Before cutting a release candidate or a patch, the release manager checks that every labelled pull request has reached the line, or waits for a later release.
- **Say what a pull request against `release/X.Y` is.** Its description starts with `Backport of #NNNN`, `Counterpart of #NNNN`, or `Release only:` followed by why `master` does not need it. A backport keeps the title of the pull request it backports. The description names the original even when the commit does: squash merging may drop the commit's `(cherry picked from commit …)` line.
- **One fix per backport, tests included.** Backport fixes in the order they were merged into `master`. If a pick needs changes to apply, explain them in its commit message and in the pull request. If it needs a refactor the line does not have, write the fix for the line instead.
- **Only fixes.** Besides fixes, `release/X.Y` takes the commits of the release checklists (version bumps, the testnet's chain deployment), fixes to the [release tooling](#the-release-tooling-a-line-carries) it carries, and dependency updates that fix a vulnerability. No features, refactors or routine dependency updates.
- **The branches never merge.** `release/X.Y` is never merged into `master`, nor `master` into `release/X.Y`, and neither is the head branch of a pull request: backports and forward ports go through branches of their own.
- **History is never rewritten once `X.Y.0` is released.** Until then, the line can be re-cut from `master`, as the release candidate checklist describes.
- **A release candidate freezes the line.** From the first candidate of `X.Y.Z` until `X.Y.Z` is released, only the fixes meant for `X.Y.Z` are merged into `release/X.Y`, and each one needs a new candidate. The others wait until `X.Y.Z` is out.

## The release tooling a line carries

The release workflows run from a tag, so they read the files of its line, not those of `master`: the workflows themselves, the release notes template and the bootstrap peers in `.github/release/`, the Dockerfiles, `deployment/`, and `scripts/logosctl.sha256`. A change to these that a maintained line needs, new bootstrap peers for example, is backported like a fix.

The issue templates are the exception: GitHub always reads them from `master`. Their steps name the paths and workflow inputs that `master` has. Where a line's differ, follow the line's, as its own `deployment/README.md` describes them.

[logos-blockchain-module]: https://github.com/logos-blockchain/logos-blockchain-module
