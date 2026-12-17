//! Fails the build on targets that are not 64-bit.
//!
//! The workspace relies on `usize` being exactly as wide as `u64`, so it only
//! supports 64-bit targets. On every other target, each workspace crate depends
//! on this one, directly or through another workspace crate. Cargo builds a
//! crate's dependencies for the crate's own target, and before the crate, so
//! building any workspace crate for such a target stops here, with the message
//! below.
//!
//! A crate that gets this one through none of its workspace dependencies
//! declares it itself, for those targets only:
//!
//! ```toml
//! [target.'cfg(not(target_pointer_width = "64"))'.dependencies]
//! lb-target-guard = { workspace = true }
//! ```
//!
//! `scripts/check-target-guard.sh` checks in CI that every workspace crate
//! depends on it.

#![no_std]

#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "Only 64-bit targets are supported: the workspace relies on `usize` being exactly as wide as `u64`."
);
