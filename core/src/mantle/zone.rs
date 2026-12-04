//! The state of a zone (Mantle Zones): its configuration, the verification key
//! of its STF proofs and what it holds between steps.

use std::sync::Arc;

use ark_ff::PrimeField as _;
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::Slot;
use lb_groth16::{
    CompressedGroth16Proof, CompressedGroth16VerificationKey, Fr, Groth16AlphaBeta, Groth16Proof,
    Groth16VerificationKey, groth16_verify, serde::serde_fr,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

use crate::{
    crypto::{Digest as _, Hash, Hasher},
    mantle::{
        Value,
        channel::{SlotTimeframe, SlotTimeout},
        ops::channel::VerifiedChannelKeys,
    },
};

/// The number of public inputs of an STF proof.
///
/// They are the state root, the next state root, the config root, the next
/// config root, the `op_id` and the slot of the proven inscription, the
/// `stf_slot` of the step and `mantle_txhash_fr`.
pub const STF_PUBLIC_INPUTS: usize = 8;
/// One `ic` point per public input, plus one.
pub const ZONE_KEY_IC_LEN: usize = STF_PUBLIC_INPUTS + 1;
/// Alpha (G1), Beta, Gamma and Delta (G2) and the 9 `ic` points (G1),
/// compressed.
pub const ZONE_KEY_SIZE: usize = 32 + 3 * 64 + ZONE_KEY_IC_LEN * 32;

const ZONE_CONFIG_V1: &[u8] = b"ZONE_CONFIG_V1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ZoneKeyError {
    #[error("a zone key holds {ZONE_KEY_IC_LEN} ic points: got {0}")]
    IcCount(usize),
    #[error(
        "a zone key point is not on its curve, not in its prime order subgroup or the point at \
         infinity"
    )]
    InvalidPoint,
    #[error("a zone key point has bit 6 set or a coordinate not less than the modulus")]
    NonCanonicalPoint,
}

/// The verification key of the STF proofs of a zone, as a payload carries it.
///
/// Its compressed points each have a single encoding, and it holds exactly
/// [`ZONE_KEY_IC_LEN`] `ic` points. Whether the points are valid is checked by
/// [`Self::to_groth16`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZoneVerificationKey(CompressedGroth16VerificationKey);

impl ZoneVerificationKey {
    pub fn new(key: CompressedGroth16VerificationKey) -> Result<Self, ZoneKeyError> {
        if key.ic.len() != ZONE_KEY_IC_LEN {
            return Err(ZoneKeyError::IcCount(key.ic.len()));
        }
        key.check_encoding()
            .map_err(|_| ZoneKeyError::NonCanonicalPoint)?;
        Ok(Self(key))
    }

    #[must_use]
    pub const fn as_compressed(&self) -> &CompressedGroth16VerificationKey {
        &self.0
    }

    /// The decompressed key: every point on its curve, in its prime order
    /// subgroup and not the point at infinity.
    pub fn to_groth16(&self) -> Result<Groth16VerificationKey, ZoneKeyError> {
        Groth16VerificationKey::try_from(&self.0).map_err(|_| ZoneKeyError::InvalidPoint)
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; ZONE_KEY_SIZE] {
        self.0
            .to_bytes()
            .try_into()
            .expect("a zone key encodes to its size")
    }

    /// Reads the bytes alone, see [`Self::new`].
    pub fn try_from_bytes(bytes: &[u8; ZONE_KEY_SIZE]) -> Result<Self, ZoneKeyError> {
        Self::new(
            CompressedGroth16VerificationKey::from_bytes(bytes)
                .expect("a zone key size holds whole ic points"),
        )
    }
}

impl TryFrom<&Groth16VerificationKey> for ZoneVerificationKey {
    type Error = ZoneKeyError;

    fn try_from(key: &Groth16VerificationKey) -> Result<Self, Self::Error> {
        Self::new(
            CompressedGroth16VerificationKey::try_from(key)
                .map_err(|_| ZoneKeyError::InvalidPoint)?,
        )
    }
}

impl BinaryEncode for ZoneVerificationKey {
    fn encoded_length(&self) -> usize {
        ZONE_KEY_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bytes());
    }
}

impl BinaryDecode for ZoneVerificationKey {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, bytes) = <[u8; ZONE_KEY_SIZE]>::decode(input, &())?;
        let key = Self::try_from_bytes(&bytes)
            .map_err(|error| DecodeError::invalid_value::<Self>(error.to_string()))?;
        Ok((rest, key))
    }
}

impl Serialize for ZoneVerificationKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        lb_utils::serde::serialize_bytes_array::<ZONE_KEY_SIZE, _>(self.to_bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for ZoneVerificationKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes =
            lb_utils::serde::deserialize_bytes_array_or_seq::<ZONE_KEY_SIZE, _>(deserializer)?;
        Self::try_from_bytes(&bytes).map_err(D::Error::custom)
    }
}

/// The verification key a zone stores: its points, checked, with the pairing
/// `e(alpha, beta)` computed once, when the key is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneKey {
    key: ZoneVerificationKey,
    groth16_key: Groth16VerificationKey,
    alpha_beta: Groth16AlphaBeta,
}

impl ZoneKey {
    pub fn new(key: ZoneVerificationKey) -> Result<Self, ZoneKeyError> {
        let groth16_key = key.to_groth16()?;
        let alpha_beta = groth16_key.alpha_beta();
        Ok(Self {
            key,
            groth16_key,
            alpha_beta,
        })
    }

    #[must_use]
    pub const fn key(&self) -> &ZoneVerificationKey {
        &self.key
    }

    #[must_use]
    pub const fn groth16_key(&self) -> &Groth16VerificationKey {
        &self.groth16_key
    }

    #[must_use]
    pub const fn alpha_beta(&self) -> &Groth16AlphaBeta {
        &self.alpha_beta
    }

    /// Verifies an STF proof for its eight public inputs, with the stored
    /// `alpha_beta`.
    pub fn verify(
        &self,
        proof: &CompressedGroth16Proof,
        public: &[Fr; STF_PUBLIC_INPUTS],
    ) -> Result<bool, StfProofError> {
        let proof = Groth16Proof::try_from(proof).map_err(|_| StfProofError::Expansion)?;
        let prepared = self.groth16_key.prepare_with_alpha_beta(self.alpha_beta);
        groth16_verify(&prepared, &proof, public)
            .map_err(|error| StfProofError::Verification(error.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StfProofError {
    #[error("the STF proof does not decompress")]
    Expansion,
    #[error("{0}")]
    Verification(String),
}

// Only the points are written: the decompressed key and `alpha_beta` are
// derived again when read.
impl Serialize for ZoneKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.key.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ZoneKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(ZoneVerificationKey::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// The configuration of a zone: its accredited keys, its rotation parameters
/// and the verification key of its STF proofs. `ZONE_CREATE` sets it, and a
/// step carrying a next configuration replaces it whole.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ZoneConfig {
    pub keys: VerifiedChannelKeys,
    pub posting_timeframe: SlotTimeframe,
    pub posting_timeout: SlotTimeout,
    pub verification_key: ZoneVerificationKey,
}

impl ZoneConfig {
    /// `blake2b256(b"ZONE_CONFIG_V1" || config)` over the encoding of the
    /// configuration, reduced modulo `p` as an `op_id` is, since the STF proof
    /// takes it as a public input. A classic hash, the natural one of the
    /// zkVMs most STF circuits wrap.
    #[must_use]
    pub fn root(&self) -> Fr {
        let mut hasher = Hasher::new();
        hasher.update(ZONE_CONFIG_V1);
        hasher.update(self.encode());
        let digest: [u8; 32] = hasher.finalize().into();
        Fr::from_le_bytes_mod_order(&digest)
    }
}

/// A deposit waiting for a step to mint it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeposit {
    pub value: Value,
    /// The hash of what the depositor expects from the zone.
    #[serde(with = "serde_fr")]
    pub intent: Fr,
}

/// The zone-only part of an [`L2State`](crate::mantle::channel::L2State) of
/// kind `ZONE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneState {
    /// The verification key of the STF proofs.
    pub key: Arc<ZoneKey>,
    /// The state root after the last proven inscription.
    #[serde(with = "serde_fr")]
    pub state_root: Fr,
    /// The config root of the current configuration.
    #[serde(with = "serde_fr")]
    pub config_root: Fr,
    /// The deposits waiting to be minted, by the `op_id` of their
    /// `ZONE_DEPOSIT`.
    #[serde(with = "serde_deposits")]
    pub deposits: rpds::HashTrieMapSync<Hash, PendingDeposit>,
    /// The `op_id` and the block slot of each unproven inscription, oldest
    /// first.
    pub unproven: rpds::QueueSync<(Hash, Slot)>,
}

impl ZoneState {
    /// A zone just created: nothing deposited and nothing inscribed yet.
    #[must_use]
    pub fn new(key: ZoneKey, state_root: Fr, config_root: Fr) -> Self {
        Self {
            key: Arc::new(key),
            state_root,
            config_root,
            deposits: rpds::HashTrieMapSync::new_sync(),
            unproven: rpds::Queue::new_sync(),
        }
    }
}

// The deposits as a sequence of `(op_id, deposit)` entries: a map keyed by
// bytes has no JSON form.
mod serde_deposits {
    use serde::{Deserialize as _, Deserializer, Serializer};

    use super::PendingDeposit;
    use crate::crypto::Hash;

    type Deposits = rpds::HashTrieMapSync<Hash, PendingDeposit>;

    pub fn serialize<S: Serializer>(deposits: &Deposits, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(deposits.iter())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Deposits, D::Error> {
        let entries = Vec::<(Hash, PendingDeposit)>::deserialize(deserializer)?;
        Ok(entries
            .into_iter()
            .fold(Deposits::new_sync(), |deposits, (id, deposit)| {
                deposits.insert(id, deposit)
            }))
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils {
    use lb_cryptarchia_engine::Slot;
    use lb_groth16::Fr;

    use super::{ZoneConfig, ZoneKey, ZoneState, ZoneVerificationKey};
    pub use crate::mantle::fixtures::ops::op_values::ZONE_KEY_HEX as SAMPLE_KEY_HEX;
    use crate::mantle::{
        channel::ChannelsAndZones,
        fixtures::ops::op_values::ZONE_KEY,
        note_set::NoteSets,
        ops::channel::{L2Id, MsgId},
    };

    /// Creates the zone `zone_id` at slot 0, with `config`, the root as its
    /// tip and a state root of 0.
    #[must_use]
    pub fn create_zone(
        channels: ChannelsAndZones,
        note_sets: NoteSets,
        zone_id: L2Id,
        config: &ZoneConfig,
    ) -> (ChannelsAndZones, NoteSets) {
        let key = ZoneKey::new(config.verification_key.clone()).expect("a valid zone key");
        let zone = ZoneState::new(key, Fr::from(0u64), config.root());
        channels.create_zone(
            zone_id,
            Slot::from(0u64),
            MsgId::root(),
            config,
            zone,
            note_sets,
        )
    }

    /// The key of the zone vectors of Mantle.
    #[must_use]
    pub fn sample_key() -> ZoneVerificationKey {
        ZONE_KEY.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::{test_utils::sample_key, *};

    #[test]
    fn a_zone_state_round_trips_through_json() {
        let state = ZoneState {
            deposits: rpds::HashTrieMapSync::new_sync().insert(
                [7; 32],
                PendingDeposit {
                    value: 3,
                    intent: Fr::from(4u64),
                },
            ),
            ..ZoneState::new(
                ZoneKey::new(sample_key()).unwrap(),
                Fr::from(1u64),
                Fr::from(2u64),
            )
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<ZoneState>(&json).unwrap(), state);
    }

    #[test]
    fn the_sample_key_holds_valid_points_and_round_trips() {
        let key = sample_key();
        assert_eq!(key.encode().len(), ZONE_KEY_SIZE);
        let stored = ZoneKey::new(key.clone()).expect("the sample key has valid points");
        assert_eq!(*stored.alpha_beta(), stored.groth16_key().alpha_beta());
        assert_eq!(
            ZoneVerificationKey::try_from(stored.groth16_key()).unwrap(),
            key
        );
        let json = serde_json::to_string(&stored).unwrap();
        assert_eq!(serde_json::from_str::<ZoneKey>(&json).unwrap(), stored);
    }

    #[test]
    fn a_key_with_another_ic_count_does_not_decode() {
        let bytes = sample_key().encode();
        assert!(ZoneVerificationKey::decode_all(&bytes[..ZONE_KEY_SIZE - 32], &()).is_err());
        let mut compressed = sample_key().as_compressed().clone();
        compressed.ic.pop();
        assert_eq!(
            ZoneVerificationKey::new(compressed),
            Err(ZoneKeyError::IcCount(ZONE_KEY_IC_LEN - 1))
        );
    }

    #[test]
    fn a_point_at_infinity_or_off_its_subgroup_is_rejected_when_stored() {
        // Bit 6 of the last byte flags the point at infinity, which has no
        // encoding.
        let mut bytes = sample_key().to_bytes();
        bytes[31] |= 0x40;
        assert_eq!(
            ZoneVerificationKey::try_from_bytes(&bytes),
            Err(ZoneKeyError::NonCanonicalPoint)
        );

        // An x of 0 with the flags clear is canonical but not on G1.
        let mut bytes = sample_key().to_bytes();
        bytes[..32].fill(0);
        let key = ZoneVerificationKey::try_from_bytes(&bytes).expect("canonical bytes");
        assert_eq!(ZoneKey::new(key), Err(ZoneKeyError::InvalidPoint));
    }
}
