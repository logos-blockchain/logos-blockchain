#!/usr/bin/env sh
set -eu

# Checks that no workspace crate can be built for a target that is not 64-bit.
#
# `logos-blockchain-target-guard` fails to compile on such targets, and Cargo
# builds a crate's dependencies for the crate's own target. So a crate cannot be
# built for one either when the guard is among its normal, non-optional
# dependencies on those targets, directly or through other workspace crates.
# A crate that gets the guard through none of its workspace dependencies
# declares it itself, for those targets only, exactly as:
#
#   [target.'cfg(not(target_pointer_width = "64"))'.dependencies]
#   lb-target-guard = { workspace = true }
#
# Dependencies between workspace crates that are declared for any other `cfg`
# are not followed, so a crate that only reaches the guard through one of them
# is reported. Proc-macro crates are exempt: they are built for, and run on,
# the host.
#
# Exit codes:
# - 0: every crate depends on the guard.
# - 1: some crates do not.
# - 255: internal/tooling error while running the checker.

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
guard="logos-blockchain-target-guard"

FAILURE_DETECTED_EXIT_CODE=1
INTERNAL_ERROR_EXIT_CODE=255

for tool in cargo jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: $tool is required" >&2
    exit $INTERNAL_ERROR_EXIT_CODE
  fi
done

if ! metadata="$(cd "$repo_root" && cargo metadata --no-deps --format-version 1)"; then
  echo "error: failed to read workspace manifests via cargo metadata" >&2
  exit $INTERNAL_ERROR_EXIT_CODE
fi

if ! uncovered="$(printf '%s\n' "$metadata" | jq -r --arg guard "$guard" '
  # A dependency that is built whenever its crate is, on targets that are not 64-bit.
  def applies:
    .kind == null and (.optional | not)
    and (.target == null or .target == "cfg(not(target_pointer_width = \"64\"))");
  # Every workspace crate, by name, with the dependencies it has that way.
  (.packages | map({key: .name, value: [.dependencies[] | select(applies) | .name]}) | from_entries) as $deps
  | if $deps[$guard] == null then error("\($guard) is not a workspace crate") else . end
  | def covered($name):
      {seen: {($name): true}, todo: [$name]}
      | until(.todo == [] or .seen[$guard];
          .todo[0] as $crate
          | .todo |= .[1:]
          | reduce ($deps[$crate][] | select($deps[.] != null)) as $dep (.;
              if .seen[$dep] then . else .seen[$dep] = true | .todo += [$dep] end))
      | .seen[$guard] // false;
    .packages[]
    | select(.name != $guard)
    | select(any(.targets[]; .kind == ["proc-macro"]) | not)
    | select(covered(.name) | not)
    | "- \(.name) (\(.manifest_path))"
')"; then
  echo "error: failed to check the dependencies between workspace crates" >&2
  exit $INTERNAL_ERROR_EXIT_CODE
fi

if [ -n "$uncovered" ]; then
  echo "These crates can be built for targets that are not 64-bit, because none of their dependencies is or depends on $guard:"
  printf '%s\n' "$uncovered"
  echo "Declare it for those targets only, in each of them or in workspace crates they depend on:"
  echo "  [target.'cfg(not(target_pointer_width = \"64\"))'.dependencies]"
  echo "  lb-target-guard = { workspace = true }"
  exit $FAILURE_DETECTED_EXIT_CODE
fi

echo "64-bit target guard check passed"
