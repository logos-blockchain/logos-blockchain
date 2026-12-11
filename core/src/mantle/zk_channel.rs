//! The state of a ZK channel (Mantle ZK channels): its configuration, the
//! verification key of its STF proofs and what it holds between steps.

mod pending_inscriptions;

use std::{fmt, sync::Arc};

use ark_ff::PrimeField as _;
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::Slot;
use lb_groth16::{
    COMPRESSED_PROOF_SIZE, CompressedGroth16Proof, CompressedGroth16VerificationKey, Fr,
    Groth16PreparedVerificationKey, Groth16Proof, Groth16VerificationKey, groth16_verify,
    serde::serde_fr,
};
pub use pending_inscriptions::PendingInscriptions;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

use crate::{
    crypto::{Digest as _, Hash, Hasher},
    mantle::{
        Value,
        channel::{SlotTimeframe, SlotTimeout},
        ops::{ZkTransferProof, channel::VerifiedChannelKeys},
    },
};

/// The number of public inputs of an STF proof, the fields of
/// [`StfPublicInputs`].
pub const STF_PUBLIC_INPUTS: usize = 8;
/// One `ic` point per public input, plus one.
pub const ZK_CHANNEL_KEY_IC_LEN: usize = STF_PUBLIC_INPUTS + 1;
/// Alpha (G1), Beta, Gamma and Delta (G2) and the 9 `ic` points (G1),
/// compressed.
pub const ZK_CHANNEL_KEY_SIZE: usize = 32 + 3 * 64 + ZK_CHANNEL_KEY_IC_LEN * 32;

const ZK_CHANNEL_CONFIG_V1: &[u8] = b"ZK_CHANNEL_CONFIG_V1";

/// The public inputs of an STF proof: the state of a ZK channel before and
/// after a step, the inscription it proves and the transaction that carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StfPublicInputs {
    pub state_root: Fr,
    pub next_state_root: Fr,
    pub config_root: Fr,
    pub next_config_root: Fr,
    /// `op_id_k`, the `op_id` of the proven inscription.
    pub inscription_id: Fr,
    /// `slot_k`, the slot of the proven inscription.
    pub inscription_slot: Slot,
    pub stf_slot: Slot,
    /// `mantle_txhash_fr`, the hash of the transaction of the step.
    pub tx_hash: Fr,
}

impl StfPublicInputs {
    /// The public inputs in the order the STF circuit takes them.
    #[must_use]
    pub fn to_array(&self) -> [Fr; STF_PUBLIC_INPUTS] {
        [
            self.state_root,
            self.next_state_root,
            self.config_root,
            self.next_config_root,
            self.inscription_id,
            Fr::from(self.inscription_slot.into_inner()),
            Fr::from(self.stf_slot.into_inner()),
            self.tx_hash,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ZkChannelKeyError {
    #[error("a ZK channel key holds {ZK_CHANNEL_KEY_IC_LEN} ic points: got {0}")]
    IcCount(usize),
    #[error(
        "a ZK channel key point is not on its curve, not in its prime order subgroup or the point at \
         infinity"
    )]
    InvalidPoint,
    #[error("a ZK channel key point has bit 6 set or a coordinate not less than the modulus")]
    NonCanonicalPoint,
}

/// The verification key of the STF proofs of a ZK channel, as a payload carries
/// it.
///
/// Its compressed points each have a single encoding, and it holds exactly
/// [`ZK_CHANNEL_KEY_IC_LEN`] `ic` points. Whether the points are valid is
/// checked by [`Self::to_groth16`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ZkChannelVerificationKey(CompressedGroth16VerificationKey);

impl ZkChannelVerificationKey {
    pub fn new(key: CompressedGroth16VerificationKey) -> Result<Self, ZkChannelKeyError> {
        if key.ic.len() != ZK_CHANNEL_KEY_IC_LEN {
            return Err(ZkChannelKeyError::IcCount(key.ic.len()));
        }
        key.check_encoding()
            .map_err(|_| ZkChannelKeyError::NonCanonicalPoint)?;
        Ok(Self(key))
    }

    #[must_use]
    pub const fn as_compressed(&self) -> &CompressedGroth16VerificationKey {
        &self.0
    }

    /// The decompressed key: every point on its curve, in its prime order
    /// subgroup and not the point at infinity.
    pub fn to_groth16(&self) -> Result<Groth16VerificationKey, ZkChannelKeyError> {
        Groth16VerificationKey::try_from(&self.0).map_err(|_| ZkChannelKeyError::InvalidPoint)
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; ZK_CHANNEL_KEY_SIZE] {
        self.0
            .to_bytes()
            .try_into()
            .expect("a ZK channel key encodes to its size")
    }

    /// Reads the bytes alone, see [`Self::new`].
    pub fn try_from_bytes(bytes: &[u8; ZK_CHANNEL_KEY_SIZE]) -> Result<Self, ZkChannelKeyError> {
        Self::new(
            CompressedGroth16VerificationKey::from_bytes(bytes)
                .expect("a ZK channel key size holds whole ic points"),
        )
    }
}

impl TryFrom<&Groth16VerificationKey> for ZkChannelVerificationKey {
    type Error = ZkChannelKeyError;

    fn try_from(key: &Groth16VerificationKey) -> Result<Self, Self::Error> {
        Self::new(
            CompressedGroth16VerificationKey::try_from(key)
                .map_err(|_| ZkChannelKeyError::InvalidPoint)?,
        )
    }
}

impl BinaryEncode for ZkChannelVerificationKey {
    fn encoded_length(&self) -> usize {
        ZK_CHANNEL_KEY_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bytes());
    }
}

impl BinaryDecode for ZkChannelVerificationKey {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, bytes) = <[u8; ZK_CHANNEL_KEY_SIZE]>::decode(input, &())?;
        let key = Self::try_from_bytes(&bytes)
            .map_err(|error| DecodeError::invalid_value::<Self>(error.to_string()))?;
        Ok((rest, key))
    }
}

impl Serialize for ZkChannelVerificationKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        lb_utils::serde::serialize_bytes_array::<ZK_CHANNEL_KEY_SIZE, _>(
            self.to_bytes(),
            serializer,
        )
    }
}

impl<'de> Deserialize<'de> for ZkChannelVerificationKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = lb_utils::serde::deserialize_bytes_array_or_seq::<ZK_CHANNEL_KEY_SIZE, _>(
            deserializer,
        )?;
        Self::try_from_bytes(&bytes).map_err(D::Error::custom)
    }
}

/// The verification key a ZK channel stores: its points, checked, and the key
/// prepared for verification once, when it is stored: `e(alpha, beta)` and the
/// line coefficients of `-gamma` and `-delta`.
#[derive(Clone)]
pub struct ZkChannelKey {
    key: ZkChannelVerificationKey,
    prepared: Groth16PreparedVerificationKey,
}

impl ZkChannelKey {
    pub fn new(key: ZkChannelVerificationKey) -> Result<Self, ZkChannelKeyError> {
        let prepared = key.to_groth16()?.into_prepared();
        Ok(Self { key, prepared })
    }

    #[must_use]
    pub const fn key(&self) -> &ZkChannelVerificationKey {
        &self.key
    }

    #[must_use]
    pub const fn prepared(&self) -> &Groth16PreparedVerificationKey {
        &self.prepared
    }

    /// Verifies an STF proof for its public inputs, under the prepared key.
    pub fn verify(
        &self,
        proof: &StfProof,
        public: &StfPublicInputs,
    ) -> Result<bool, StfProofError> {
        let proof =
            Groth16Proof::try_from(proof.as_proof()).map_err(|_| StfProofError::Expansion)?;
        groth16_verify(&self.prepared, &proof, &public.to_array())
            .map_err(|error| StfProofError::Verification(error.to_string()))
    }
}

// The prepared key derives from the points, so the points alone tell two keys
// apart and describe one.
impl PartialEq for ZkChannelKey {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for ZkChannelKey {}

impl fmt::Debug for ZkChannelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZkChannelKey")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The STF proof of a step, `Groth16Proof` in the spec: a compressed Groth16
/// proof under the key of its ZK channel. It is encoded as a `ZkTransfer`
/// proof is, but never verified as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StfProof(CompressedGroth16Proof);

impl StfProof {
    #[must_use]
    pub const fn new(proof: CompressedGroth16Proof) -> Self {
        Self(proof)
    }

    #[must_use]
    pub const fn as_proof(&self) -> &CompressedGroth16Proof {
        &self.0
    }
}

impl Serialize for StfProof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ZkTransferProof::new(self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StfProof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ZkTransferProof::deserialize(deserializer).map(|proof| Self(*proof.as_proof()))
    }
}

impl BinaryEncode for StfProof {
    fn encoded_length(&self) -> usize {
        COMPRESSED_PROOF_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_bytes());
    }
}

impl BinaryDecode for StfProof {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, bytes) = <[u8; COMPRESSED_PROOF_SIZE]>::decode(input, &())?;
        let proof = CompressedGroth16Proof::try_from_bytes(&bytes)
            .map_err(|error| DecodeError::invalid_value::<Self>(error.to_string()))?;
        Ok((rest, Self(proof)))
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod samples {
    use lb_groth16::{COMPRESSED_PROOF_SIZE, CompressedGroth16Proof};

    use super::StfProof;
    use crate::mantle::ops::op_proof::samples::SampleProof;

    impl SampleProof for StfProof {
        fn sample() -> Self {
            Self::new(CompressedGroth16Proof::from_bytes(
                &[0; COMPRESSED_PROOF_SIZE],
            ))
        }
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
impl Serialize for ZkChannelKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.key.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ZkChannelKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(ZkChannelVerificationKey::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// The configuration of a ZK channel: its accredited keys, its rotation
/// parameters and the verification key of its STF proofs.
///
/// `ZK_CHANNEL_CREATE` sets it, and a step carrying a next configuration
/// replaces it whole.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ZkChannelConfig {
    pub keys: VerifiedChannelKeys,
    pub posting_timeframe: SlotTimeframe,
    pub posting_timeout: SlotTimeout,
    pub verification_key: ZkChannelVerificationKey,
}

impl ZkChannelConfig {
    /// `blake2b256(b"ZK_CHANNEL_CONFIG_V1" || config)` over the encoding of the
    /// configuration, reduced modulo `p` as an `op_id` is, since the STF proof
    /// takes it as a public input. A classic hash, the natural one of the
    /// zkVMs most STF circuits wrap.
    #[must_use]
    pub fn root(&self) -> Fr {
        let mut hasher = Hasher::new();
        hasher.update(ZK_CHANNEL_CONFIG_V1);
        hasher.update(self.encode());
        let digest: [u8; 32] = hasher.finalize().into();
        Fr::from_le_bytes_mod_order(&digest)
    }
}

/// A deposit waiting for a step to mint it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeposit {
    pub value: Value,
    /// The hash of what the depositor expects from the ZK channel.
    #[serde(with = "serde_fr")]
    pub intent: Fr,
}

/// The zk-channel-only part of a
/// [`ChannelState`](crate::mantle::channel::ChannelState) of kind `ZK_CHANNEL`,
/// `ZkChannelState` in the spec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkData {
    /// The verification key of the STF proofs.
    pub key: Arc<ZkChannelKey>,
    /// The state root after the last proven inscription.
    #[serde(with = "serde_fr")]
    pub state_root: Fr,
    /// The config root of the current configuration.
    #[serde(with = "serde_fr")]
    pub config_root: Fr,
    /// The deposits waiting to be minted, by the `op_id` of their
    /// `ZK_CHANNEL_DEPOSIT`.
    #[serde(with = "serde_deposits")]
    pub deposits: rpds::HashTrieMapSync<Hash, PendingDeposit>,
    /// The `op_id` and the block slot of each unproven inscription, oldest
    /// first.
    pub unproven: PendingInscriptions,
}

impl ZkData {
    /// A ZK channel just created: nothing deposited and nothing inscribed yet.
    #[must_use]
    pub fn new(key: ZkChannelKey, state_root: Fr, config_root: Fr) -> Self {
        Self {
            key: Arc::new(key),
            state_root,
            config_root,
            deposits: rpds::HashTrieMapSync::new_sync(),
            unproven: PendingInscriptions::default(),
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

    use super::{ZkChannelConfig, ZkChannelKey, ZkChannelVerificationKey, ZkData};
    pub use crate::mantle::fixtures::ops::op_values::ZK_CHANNEL_KEY_HEX as SAMPLE_KEY_HEX;
    use crate::mantle::{
        channel::Channels,
        fixtures::ops::op_values::ZK_CHANNEL_KEY,
        note_set::NoteSets,
        ops::channel::{ChannelId, MsgId, VerifiedChannelKeys},
    };

    /// A configuration with `keys` as its sequencers, a posting timeframe and
    /// timeout of 1 slot, and the key of the ZK channel vectors.
    #[must_use]
    pub fn sample_config(keys: VerifiedChannelKeys) -> ZkChannelConfig {
        ZkChannelConfig {
            keys,
            posting_timeframe: 1.into(),
            posting_timeout: 1.into(),
            verification_key: sample_key(),
        }
    }

    /// Creates the ZK channel `zk_channel_id` at slot 0, with `config`,
    /// `parent` as its tip and a state root of 0.
    #[must_use]
    pub fn create_zk_channel(
        channels: Channels,
        note_sets: NoteSets,
        zk_channel_id: ChannelId,
        parent: MsgId,
        config: &ZkChannelConfig,
    ) -> (Channels, NoteSets) {
        let key =
            ZkChannelKey::new(config.verification_key.clone()).expect("a valid ZK channel key");
        let zk_channel = ZkData::new(key, Fr::from(0u64), config.root());
        channels.create_zk_channel(
            zk_channel_id,
            Slot::from(0u64),
            parent,
            config,
            zk_channel,
            note_sets,
        )
    }

    /// The key of the ZK channel vectors of Mantle.
    #[must_use]
    pub fn sample_key() -> ZkChannelVerificationKey {
        ZK_CHANNEL_KEY.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::{test_utils::sample_key, *};

    #[test]
    fn a_zk_channel_state_round_trips_through_json() {
        let state = ZkData {
            deposits: rpds::HashTrieMapSync::new_sync().insert(
                [7; 32],
                PendingDeposit {
                    value: 3,
                    intent: Fr::from(4u64),
                },
            ),
            ..ZkData::new(
                ZkChannelKey::new(sample_key()).unwrap(),
                Fr::from(1u64),
                Fr::from(2u64),
            )
        };
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<ZkData>(&json).unwrap(), state);
    }

    #[test]
    fn the_sample_key_holds_valid_points_and_round_trips() {
        let key = sample_key();
        assert_eq!(key.encode().len(), ZK_CHANNEL_KEY_SIZE);
        let stored = ZkChannelKey::new(key.clone()).expect("the sample key has valid points");
        let groth16_key = key.to_groth16().unwrap();
        assert_eq!(
            stored.prepared().to_bytes(),
            groth16_key.clone().into_prepared().to_bytes()
        );
        assert_eq!(
            ZkChannelVerificationKey::try_from(&groth16_key).unwrap(),
            key
        );
        let json = serde_json::to_string(&stored).unwrap();
        assert_eq!(serde_json::from_str::<ZkChannelKey>(&json).unwrap(), stored);
    }

    #[test]
    fn a_key_with_another_ic_count_does_not_decode() {
        let bytes = sample_key().encode();
        assert!(
            ZkChannelVerificationKey::decode_all(&bytes[..ZK_CHANNEL_KEY_SIZE - 32], &()).is_err()
        );
        let mut compressed = sample_key().as_compressed().clone();
        compressed.ic.pop();
        assert_eq!(
            ZkChannelVerificationKey::new(compressed),
            Err(ZkChannelKeyError::IcCount(ZK_CHANNEL_KEY_IC_LEN - 1))
        );
    }

    #[test]
    fn a_point_at_infinity_or_off_its_subgroup_is_rejected_when_stored() {
        // Bit 6 of the last byte flags the point at infinity, which has no
        // encoding.
        let mut bytes = sample_key().to_bytes();
        bytes[31] |= 0x40;
        assert_eq!(
            ZkChannelVerificationKey::try_from_bytes(&bytes),
            Err(ZkChannelKeyError::NonCanonicalPoint)
        );

        // An x of 0 with the flags clear is canonical but not on G1.
        let mut bytes = sample_key().to_bytes();
        bytes[..32].fill(0);
        let key = ZkChannelVerificationKey::try_from_bytes(&bytes).expect("canonical bytes");
        assert_eq!(ZkChannelKey::new(key), Err(ZkChannelKeyError::InvalidPoint));
    }
}
