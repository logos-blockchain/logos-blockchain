---
title: "[CI GENERATED] Update Rust to version {{ env.RUST_VERSION }}"
labels: "ci-actions"
---
Update Rust to version {{ env.RUST_VERSION }}.

The Dockerfiles pin their `rust:` base images by digest: update each tag and its digest together, with the digest that `docker buildx imagetools inspect rust:<tag>` reports.

## Update the dependencies

### 1. Compatible updates

Update `Cargo.lock` to the latest compatible versions:

```sh
cargo update
```

This fails when a locked version was yanked and its fix is still within the 3-day `global-min-publish-age` cooldown set in `.cargo/config.toml`.

### 2. Latest releases (best effort)

List the crates that are still behind their latest release:

```sh
cargo update --dry-run --verbose 2>&1 | grep Unchanged
```

Entries marked `published … ago` are still in the cooldown, and a later `cargo update` takes them. The rest need a version requirement to change: either ours, for a breaking release of a direct dependency, or one in another crate. For ours, give this prompt to a coding agent:

```text
Upgrade the direct dependencies in [workspace.dependencies] of the root Cargo.toml to their latest releases, breaking ones included. This is best effort: skip any upgrade that can't be done safely, and say why.

- Find the candidates with `cargo update --dry-run --verbose` (its "Unchanged ... (available: ...)" lines). Skip releases still in the global-min-publish-age cooldown, git and path dependencies, and exact (=) pins, which are deliberate.
- Upgrade crates that share types together (e.g. arkworks, the dalek crates, rand, OpenTelemetry). Skip a family while another dependency still requires its old version, and skip releases that are yanked, empty, or reported unmaintained by RustSec.
- For each breaking release, read its changelog and migration notes and port the code. Each member crate must enable the features it uses, and only those, in its own manifest, because CI's Cargo Hack job builds every crate on its own.
- Where a dependency's output is hashed, signed, encrypted, sent over the network or stored (hashes, key derivation, signatures, RNG keystreams, serialization, database formats), prove that the new release produces the same bytes as the old one, with a small program that runs both, before keeping the upgrade. If the bytes differ, revert that upgrade and report it.
- Note the behaviour changes that affect us (defaults, retries, logging, TLS roots, entropy sources, panics).
- Verify with `cargo clippy --locked --workspace --all-targets --all-features`, `cargo hack clippy --all-targets` on the touched crates, `cargo-deny --locked --config .cargo-deny.toml check` (remove ignore entries that become unused), `scripts/check-workspace-dependency-policies.sh`, `cargo fmt` with the nightly pinned in .github/workflows/code-check.yml, `taplo fmt`, and the tests of the touched crates.
- Summarize what was upgraded, what was skipped and why, and the behaviour changes.
```
