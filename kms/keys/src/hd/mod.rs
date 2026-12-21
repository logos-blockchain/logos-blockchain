//! Hierarchical deterministic key derivation
//!
//! Spec: [Wallet Technical Standard](https://lip.logos.co/blockchain/raw/wallet-technical-standard.html)

use core::fmt::Debug;
use std::{fmt, str::FromStr, sync::LazyLock};

pub use arbitrary_int::u31;
use bip39::Language;
use blake2::{
    Blake2bVarCore,
    digest::{
        Output,
        block_api::{Buffer, UpdateCore as _, VariableOutputCore as _},
    },
};
use lb_groth16::{Fr, fr_from_bytes_unchecked};
use lb_poseidon2::{Digest as _, Poseidon2Bn254Hasher};
use rand_core::CryptoRng;
use serde::Deserialize;
#[cfg(feature = "unsafe")]
use serde::{Serialize, Serializer};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::keys::ZkKey;

mod path;
#[cfg(test)]
mod tests;

pub use path::{NoteRole, Path, PathError};

const BLAKE2B_PERSONA_SIZE: usize = 16;
const MASTER_KEY_PERSONALIZATION: &[u8; BLAKE2B_PERSONA_SIZE] = b"Logos_MasterKGen";
const CHILD_KEY_PERSONALIZATION: &[u8; BLAKE2B_PERSONA_SIZE] = b"Logos_ExpandSeed";
static ZK_KEY_DST: LazyLock<Fr> = LazyLock::new(|| fr_from_bytes_unchecked(b"WALLET_ZK_SK_V1"));
const HASH_SIZE: usize = 64;
const HALF_HASH_SIZE: usize = div_exact(HASH_SIZE, 2);

/// An English BIP-39 mnemonic, written as its words separated by spaces.
#[derive(Clone, PartialEq, Eq, Deserialize, ZeroizeOnDrop)]
#[serde(try_from = "String")]
pub struct Mnemonic(bip39::Mnemonic);

impl Mnemonic {
    /// The entropy of a 12-word mnemonic, in bytes.
    const ENTROPY_SIZE: usize = 16;

    /// Generates a new mnemonic of 12 words.
    #[must_use]
    pub fn generate<R>(rng: &mut R) -> Self
    where
        R: CryptoRng,
    {
        let mut entropy = Zeroizing::new([0; Self::ENTROPY_SIZE]);
        rng.fill_bytes(entropy.as_mut());
        Self(
            bip39::Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
                .expect("16 bytes are the entropy of a 12-word mnemonic"),
        )
    }
}

impl FromStr for Mnemonic {
    type Err = InvalidMnemonicError;

    fn from_str(mnemonic: &str) -> Result<Self, Self::Err> {
        Ok(Self(bip39::Mnemonic::parse_in(
            Language::English,
            mnemonic,
        )?))
    }
}

impl TryFrom<String> for Mnemonic {
    type Error = InvalidMnemonicError;

    fn try_from(mnemonic: String) -> Result<Self, Self::Error> {
        mnemonic.parse()
    }
}

#[cfg(feature = "unsafe")]
impl Serialize for Mnemonic {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mnemonic(<redacted>)")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid mnemonic: {0}")]
pub struct InvalidMnemonicError(#[from] bip39::Error);

/// A BIP-39 passphrase
#[derive(Clone, Deserialize, ZeroizeOnDrop)]
pub struct Passphrase(String);

impl From<String> for Passphrase {
    fn from(passphrase: String) -> Self {
        Self(passphrase)
    }
}

impl From<&str> for Passphrase {
    fn from(passphrase: &str) -> Self {
        Self(passphrase.to_owned())
    }
}

#[cfg(feature = "unsafe")]
impl Serialize for Passphrase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Passphrase(<redacted>)")
    }
}

/// A 64-byte master seed from which the master key is derived.
#[derive(ZeroizeOnDrop)]
pub struct MasterSeed([u8; 64]);

impl MasterSeed {
    /// Derives the master seed from a mnemonic and a passphrase, which is
    /// empty if the user set none.
    #[must_use]
    pub fn from_mnemonic(mnemonic: &Mnemonic, passphrase: Option<&Passphrase>) -> Self {
        Self(mnemonic.0.to_seed(passphrase.map_or("", |p| p.0.as_str())))
    }

    /// Derives the master key.
    #[must_use]
    pub fn to_key(&self) -> MasterKey {
        MasterKey(ExtendedSecretKey::from_hash(&blake2b512(
            MASTER_KEY_PERSONALIZATION,
            &[&self.0],
        )))
    }
}

/// The root of the key hierarchy, from which every leaf is derived.
#[derive(Clone, ZeroizeOnDrop)]
pub struct MasterKey(ExtendedSecretKey);

impl MasterKey {
    /// Derives the key at `path`.
    #[must_use]
    pub fn derive_key(&self, path: &Path) -> ExtendedSecretKey {
        path.derive(self)
    }
}

/// A secret key with a chain code, from which hardened child keys are derived.
#[derive(Clone, ZeroizeOnDrop)]
pub struct ExtendedSecretKey {
    key: [u8; HALF_HASH_SIZE],
    chain_code: [u8; HALF_HASH_SIZE],
}

impl ExtendedSecretKey {
    /// Derives the hardened child key at `index`.
    fn derive_child(&self, index: HardenedIndex) -> Self {
        Self::from_hash(&blake2b512(
            CHILD_KEY_PERSONALIZATION,
            &[&self.chain_code, &[0x00], &self.key, &index.to_be_bytes()],
        ))
    }

    fn from_hash(hash: &[u8; HASH_SIZE]) -> Self {
        let (key, chain_code) = hash.split_at(HALF_HASH_SIZE);
        Self {
            key: key.try_into().expect("Hash half is HALF_HASH_SIZE bytes"),
            chain_code: chain_code
                .try_into()
                .expect("Hash half is HALF_HASH_SIZE bytes"),
        }
    }

    /// Converts this key into the [`ZkKey`] used in logos-blockchain.
    #[must_use]
    pub fn to_zk_key(&self) -> ZkKey {
        let (left, right) = self.key.split_at(div_exact(self.key.len(), 2));
        ZkKey::new(Poseidon2Bn254Hasher::digest(&[
            *ZK_KEY_DST,
            fr_from_bytes_unchecked(left),
            fr_from_bytes_unchecked(right),
        ]))
    }

    /// Convert this key into a STARK key used for PQ (post-quantum)
    pub fn to_stark_key(&self) {
        todo!("derive/return a STARK key");
    }
}

/// The index of a hardened child key, in the range `[2^31, 2^32)`.
///
/// It is displayed in the BIP-32 notation, e.g. `3'` for the child number 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HardenedIndex(u32);

impl HardenedIndex {
    /// The smallest hardened index
    const OFFSET: u32 = 1 << 31;

    /// Converts `child_number` to the hardened index in the range `[2^31,
    /// 2^32)`, as specified in the spec and BIP-32.
    ///
    /// `child_number` must be in the range `[0, 2^31)`.
    ///
    /// Thanks to this conversion, callers can write HD paths with the small
    /// `child_number` instead of the large index.
    #[must_use]
    pub const fn new(child_number: u31) -> Self {
        Self(child_number.value().strict_add(Self::OFFSET))
    }

    /// The child number this index was converted from.
    #[must_use]
    pub const fn child_number(self) -> u31 {
        u31::new(self.0.strict_sub(Self::OFFSET))
    }

    const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for HardenedIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}'", self.child_number())
    }
}

/// Unkeyed BLAKE2b-512 with a 16-byte personalization string.
fn blake2b512(
    personalization: &[u8; BLAKE2B_PERSONA_SIZE],
    inputs: &[&[u8]],
) -> Zeroizing<[u8; HASH_SIZE]> {
    let mut core = Blake2bVarCore::new_with_params(&[], personalization, 0, HASH_SIZE);
    let mut buffer = Buffer::<Blake2bVarCore>::default();
    for input in inputs {
        buffer.digest_blocks(input, |blocks| core.update_blocks(blocks));
    }
    let mut output = Output::<Blake2bVarCore>::default();
    core.finalize_variable_core(&mut buffer, &mut output);
    Zeroizing::new(output.into())
}

/// Divides `a` by `b`, asserting that the division is exact.
///
/// Replace with `a.div_exact(b)` once `usize::div_exact` is stabilized.
const fn div_exact(a: usize, b: usize) -> usize {
    assert!(a.is_multiple_of(b), "the division must be exact");
    a.strict_div(b)
}
