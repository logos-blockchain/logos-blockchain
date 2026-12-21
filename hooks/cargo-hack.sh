#!/bin/bash

# The same check as the Clippy jobs of the Post-merge checks workflow: Clippy on every feature combination of every
# crate.
# Pass --install to only install the pinned cargo-hack version.
set -euo pipefail

# The same version must be used in the `.github/workflows/post-merge-checks.yml` file.
VERSION="0.6.48"

if [[ "${1:-}" == "--install" ]]; then
  exec cargo install cargo-hack --locked --version "$VERSION"
fi

current="$(cargo hack --version 2>/dev/null || echo "none")"

if [[ "$current" != "cargo-hack $VERSION" ]]; then
  echo "cargo-hack $VERSION required (found: $current). Install it with:" >&2
  echo "  ./hooks/cargo-hack.sh --install" >&2
  exit 1
fi

CARGO_BUILD_WARNINGS="deny" cargo hack clippy --workspace --feature-powerset --all-targets --keep-going
