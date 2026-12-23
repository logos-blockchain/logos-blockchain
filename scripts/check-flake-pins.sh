#!/usr/bin/env sh
set -eu

# Checks that Cargo and Nix use the same commit of the circuits, and the same rapidsnark version.
#
# Needs network access, to read the rapidsnark version that rust-rapidsnark downloads.
#
# Exit codes:
# - 0: the pins in Cargo.toml, flake.nix and flake.lock match.
# - 1: some pins differ, or the rapidsnark version could not be downloaded.

cd "$(dirname "$0")/.."

CIRCUITS_INPUT="logos-blockchain-circuits"
CIRCUITS_REPOSITORY="logos-blockchain/logos-blockchain-circuits"
RAPIDSNARK_INPUT="logos-blockchain-rapidsnark"
RUST_RAPIDSNARK_REPOSITORY="logos-blockchain/logos-blockchain-rust-rapidsnark"

status=0

fail() {
  echo "::error::$1"
  status=1
}

# Prints each different commit that Cargo.toml pins for a GitHub repository, one per line.
cargo_toml_commits() {
  github_repository="$1"
  grep -F "\"https://github.com/${github_repository}.git\"" Cargo.toml \
    | sed -n 's/.*[ ,]rev = "\([^"]*\)".*/\1/p' \
    | sort -u
}

flake_nix_ref() {
  github_repository="$1"
  sed -n "s|.*\"github:${github_repository}/\([^\"]*\)\".*|\1|p" flake.nix
}

# Prints the ref that flake.nix had when flake.lock was made.
flake_lock_ref() {
  input_name="$1"
  jq -r --arg input_name "$input_name" '.nodes[$input_name].original | .rev // .ref' flake.lock
}

# Prints the commit that the ref resolved to.
flake_lock_commit() {
  input_name="$1"
  jq -r --arg input_name "$input_name" '.nodes[$input_name].locked.rev' flake.lock
}

has_multiple_lines() {
  [ "$(printf '%s\n' "$1" | wc -l)" -gt 1 ]
}

download_rust_rapidsnark_checksums() {
  commit="$1"
  curl -fsSL --retry 3 "https://raw.githubusercontent.com/${RUST_RAPIDSNARK_REPOSITORY}/${commit}/crates/SHA256SUMS"
}

# The checksums file has one archive per platform, all with the same version.
rapidsnark_version_in_checksums() {
  checksums="$1"
  printf '%s\n' "$checksums" | sed -n 's/.*rapidsnark-linux-x86_64-\(.*\)\.tar\.gz$/\1/p'
}

# Verifies that Cargo and Nix use the same circuits commit.
#
# Also fails if flake.lock is out of date with flake.nix, or if the circuits crates in Cargo.toml use different commits.
check_circuits_commit() {
  cargo_commits="$(cargo_toml_commits "$CIRCUITS_REPOSITORY")"
  nix_ref="$(flake_nix_ref "$CIRCUITS_REPOSITORY")"
  locked_ref="$(flake_lock_ref "$CIRCUITS_INPUT")"
  locked_commit="$(flake_lock_commit "$CIRCUITS_INPUT")"

  if [ "$nix_ref" != "$locked_ref" ]; then
    fail "The circuits are at '$nix_ref' in flake.nix, but flake.lock was made for '$locked_ref'. Run \`nix flake lock\`."
  elif has_multiple_lines "$cargo_commits"; then
    fail "The circuits dependencies in Cargo.toml have different revs. Set the same rev in all of them."
  elif [ "$cargo_commits" != "$locked_commit" ]; then
    fail "The circuits are at '$cargo_commits' in Cargo.toml, but at '$locked_commit' in flake.lock. Set the same version in Cargo.toml and flake.nix, then run \`nix flake lock\`."
  fi
}

# Verifies that Cargo and Nix use the same rapidsnark version.
#
# Cargo.toml doesn't state that version, so we take it from the file names in rust-rapidsnark's checksums file.
check_rapidsnark_version() {
  rust_rapidsnark_commit="$(cargo_toml_commits "$RUST_RAPIDSNARK_REPOSITORY")"

  if ! rust_rapidsnark_checksums="$(download_rust_rapidsnark_checksums "$rust_rapidsnark_commit")"; then
    fail "Could not download the checksums file of rust-rapidsnark at '$rust_rapidsnark_commit'."
    return
  fi

  cargo_version="$(rapidsnark_version_in_checksums "$rust_rapidsnark_checksums")"
  nix_version="$(flake_lock_ref "$RAPIDSNARK_INPUT")"

  if [ "$cargo_version" != "$nix_version" ]; then
    fail "Cargo uses rapidsnark '$cargo_version', but Nix uses '$nix_version'. Use circuits and rust-rapidsnark versions with the same rapidsnark."
  fi
}

check_circuits_commit
check_rapidsnark_version

[ "$status" -ne 0 ] || echo "Flake pins check passed"
exit "$status"
