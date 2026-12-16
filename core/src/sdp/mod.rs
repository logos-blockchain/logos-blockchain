pub mod blend;

use core::{
    cmp::Ordering,
    fmt::{self, Display, Formatter},
    str::FromStr,
};
use std::{collections::HashMap, hash::Hash};

use blake2::{Blake2b, Digest as _, digest::consts::U32};
use bytes::Bytes;
use enum_ordinalize::Ordinalize;
use lb_binary_codec::{
    bincode::{self, BoundedSerializeOp, DeserializeOp as _, SerializeOp as _},
    canonical::{BinaryDecode, BinaryEncode, DecodeError},
};
use lb_blend_crypto::merkle::TOTAL_MERKLE_LEAVES;
#[cfg(any(test, feature = "test-utils"))]
use lb_blend_proofs::{
    quota::{PROOF_OF_QUOTA_SIZE, VerifiedProofOfQuota},
    selection::{PROOF_OF_SELECTION_SIZE, VerifiedProofOfSelection},
};
use lb_cryptarchia_engine::Epoch;
use lb_groth16::{Fr, serde::serde_fr};
#[cfg(any(test, feature = "test-utils"))]
use lb_key_management_system_keys::keys::Ed25519Key;
use lb_key_management_system_keys::keys::{Ed25519PublicKey, Ed25519Signature, ZkPublicKey};
use lb_utils::bounded::{BoundedVec, NonEmptyBoundedOrderedSet};
use multiaddr::{Multiaddr, Protocol};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    mantle::{
        Value,
        notes::{
            InputNullifiers, Note, NoteCommitment, NoteNullifier, OutputCommitments,
            derive_note_nonce,
        },
        ops::{OpId as _, sdp::SdpError},
        transactions::hash::TxHashView,
    },
    sdp::blend::ActivityProof,
    utils::{display_hex_bytes_newtype, serde_bytes_newtype},
};

pub type StakeThreshold = u64;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode,
)]
pub struct MinStake {
    pub threshold: StakeThreshold,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceParameters {
    /// Maximum epochs during which an activity message must be sent.
    pub inactivity_period: InactivityPeriod,
}

pub type NumberOfEpochs = Epoch;

/// Number of epochs without an activity message before a declaration is
/// considered inactive
///
/// Invariant: must be at least [`SNAPSHOT_FINALIZATION_DELAY`].
/// Otherwise, the declaration may be excluded from the active set before
/// the [`Declaration::active`] value (refreshed by an activity message)
/// is reflected in the next snapshot.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, BinaryEncode)]
#[serde(try_from = "NumberOfEpochs")]
pub struct InactivityPeriod(NumberOfEpochs);

impl InactivityPeriod {
    pub const fn new(period: NumberOfEpochs) -> Result<Self, InactivityPeriodTooSmall> {
        if period.into_inner() < SNAPSHOT_FINALIZATION_DELAY.into_inner() {
            Err(InactivityPeriodTooSmall { period })
        } else {
            Ok(Self(period))
        }
    }

    #[must_use]
    pub const fn into_inner(self) -> NumberOfEpochs {
        self.0
    }
}

impl TryFrom<u32> for InactivityPeriod {
    type Error = InactivityPeriodTooSmall;

    fn try_from(period: u32) -> Result<Self, Self::Error> {
        Self::new(period.into())
    }
}

impl TryFrom<NumberOfEpochs> for InactivityPeriod {
    type Error = InactivityPeriodTooSmall;

    fn try_from(period: NumberOfEpochs) -> Result<Self, Self::Error> {
        Self::new(period)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "inactivity_period must be >= SNAPSHOT_FINALIZATION_DELAY ({SNAPSHOT_FINALIZATION_DELAY:?}); got {period:?}"
)]
pub struct InactivityPeriodTooSmall {
    pub period: NumberOfEpochs,
}

pub const MAX_LOCATOR_BYTE_SIZE: usize = 329;

type BoundedMultiaddrBytes = BoundedVec<u8, 0, MAX_LOCATOR_BYTE_SIZE>;
/// A [`Multiaddr`] whose byte length is bounded to `[0,
/// MAX_LOCATOR_BYTE_SIZE]`.
///
/// The shared `lb_utils::bounded` wrapper enforces the byte-length invariant
/// using `Multiaddr::len()`. `Locator::try_from` performs the additional
/// locator-specific validation below: it rejects unspecified addresses, port 0
/// and peer IDs.
type BoundedMultiaddr = lb_utils::bounded::multiaddr::BoundedMultiaddr<0, MAX_LOCATOR_BYTE_SIZE>;

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, BinaryDecode,
)]
#[serde(try_from = "Multiaddr")]
#[decode(try_from = "BoundedMultiaddrBytes")]
pub struct Locator(BoundedMultiaddr);

#[cfg(feature = "openapi")]
impl utoipa::PartialSchema for Locator {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::schema::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::Type::String)
            .max_length(Some(MAX_LOCATOR_BYTE_SIZE))
            .description(Some(
                "Multiaddress, e.g. `/ip4/127.0.0.1/tcp/3000`.".to_owned(),
            ))
            .examples(["/ip4/127.0.0.1/tcp/3000"])
            .build()
            .into()
    }
}

#[cfg(feature = "openapi")]
impl utoipa::ToSchema for Locator {}

impl Locator {
    #[must_use]
    pub const fn new_unchecked(addr: Multiaddr) -> Self {
        Self(BoundedMultiaddr::new_unchecked(addr))
    }

    #[must_use]
    pub fn into_inner(self) -> Multiaddr {
        self.0.into_inner()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.as_inner().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.as_inner().is_empty()
    }
}

impl AsRef<Multiaddr> for Locator {
    fn as_ref(&self) -> &Multiaddr {
        self.0.as_inner()
    }
}

impl AsRef<[u8]> for Locator {
    fn as_ref(&self) -> &[u8] {
        self.0.as_inner().as_ref()
    }
}

impl TryFrom<Multiaddr> for Locator {
    type Error = String;

    fn try_from(value: Multiaddr) -> Result<Self, Self::Error> {
        BoundedMultiaddr::check_len_against_bounds(value.len())
            .map_err(|e| format!("Invalid multiaddr: {e}"))?;

        for protocol in &value {
            match protocol {
                Protocol::Ip4(ip) if ip.is_unspecified() => {
                    return Err(format!(
                        "Locator multiaddr must not contain an unspecified IPv4 address: {value}"
                    ));
                }
                Protocol::Ip6(ip) if ip.is_unspecified() => {
                    return Err(format!(
                        "Locator multiaddr must not contain an unspecified IPv6 address: {value}"
                    ));
                }
                Protocol::Tcp(0) | Protocol::Udp(0) => {
                    return Err(format!(
                        "Locator multiaddr must not contain port 0: {value}"
                    ));
                }
                Protocol::P2p(_) => {
                    return Err(format!(
                        "Locator multiaddr must not contain a peer ID: {value}"
                    ));
                }
                _ => {}
            }
        }

        Ok(Self(BoundedMultiaddr::new_unchecked(value)))
    }
}

impl TryFrom<Vec<u8>> for Locator {
    type Error = String;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let multiaddr =
            Multiaddr::try_from(value).map_err(|e| format!("Invalid multiaddr: {e}"))?;
        Self::try_from(multiaddr)
    }
}

impl<const MIN: usize, const MAX: usize> TryFrom<BoundedVec<u8, MIN, MAX>> for Locator {
    type Error = String;

    fn try_from(value: BoundedVec<u8, MIN, MAX>) -> Result<Self, Self::Error> {
        const {
            assert!(
                MAX <= MAX_LOCATOR_BYTE_SIZE,
                "Max size cannot be more than the maximum allowed byte size for a locator."
            );
        }
        Self::try_from(value.into_inner())
    }
}

impl FromStr for Locator {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let multiaddr = s
            .parse::<Multiaddr>()
            .map_err(|e| format!("Invalid multiaddr: {e}"))?;
        Self::try_from(multiaddr)
    }
}

impl Display for Locator {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl BinaryEncode for Locator {
    fn encoded_length(&self) -> usize {
        self.0.to_vec().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.to_vec().encode_into(out);
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    Ordinalize,
    BinaryDecode,
)]
#[repr(u8)]
#[decode(try_from = "u8")]
#[ordinalize(impl_trait = false)]
#[ordinalize(variants(pub const VARIANTS))]
#[ordinalize(from_ordinal(const fn from_ordinal))]
pub enum ServiceType {
    #[serde(rename = "BN")]
    BlendNetwork,
    #[cfg(test)]
    #[serde(rename = "TEST")]
    Test,
}

impl ServiceType {
    /// The most declarations the service registers.
    #[must_use]
    pub const fn max_declarations(self) -> usize {
        match self {
            Self::BlendNetwork => TOTAL_MERKLE_LEAVES,
            #[cfg(test)]
            Self::Test => usize::MAX,
        }
    }
}

impl AsRef<str> for ServiceType {
    fn as_ref(&self) -> &str {
        match self {
            Self::BlendNetwork => "BN",
            #[cfg(test)]
            Self::Test => "TEST",
        }
    }
}

impl From<ServiceType> for u8 {
    fn from(service_type: ServiceType) -> Self {
        service_type as Self
    }
}

impl TryFrom<u8> for ServiceType {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_ordinal(value).ok_or(())
    }
}

impl BinaryEncode for ServiceType {
    fn encoded_length(&self) -> usize {
        u8::from(*self).encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        u8::from(*self).encode_into(out);
    }
}

/// The nonce committed to by an SDP operation.
///
/// The wire value is still one little-endian `u64`: the declaration creation
/// epoch occupies the high 32 bits and the sequence occupies the low 32 bits.
/// Since the nonce is encoded in the operation payload, it participates in the
/// Mantle transaction hash covered by the operation's ZK authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, BinaryDecode)]
#[decode(from = "u64")]
pub struct Nonce {
    lifecycle_epoch: Epoch,
    sequence: u32,
}

impl Serialize for Nonce {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(self.packed_u64())
    }
}

impl<'de> Deserialize<'de> for Nonce {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let packed = u64::deserialize(deserializer)?;
        Ok(Self::from_packed_u64(packed))
    }
}

impl BinaryEncode for Nonce {
    fn encoded_length(&self) -> usize {
        self.packed_u64().encoded_length()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        self.packed_u64().encode_into(out);
    }
}

impl From<u64> for Nonce {
    fn from(packed: u64) -> Self {
        Self::from_packed_u64(packed)
    }
}

impl Nonce {
    #[must_use]
    pub const fn new(lifecycle_epoch: Epoch, sequence: u32) -> Self {
        Self {
            lifecycle_epoch,
            sequence,
        }
    }

    #[must_use]
    pub const fn lifecycle_epoch(self) -> Epoch {
        self.lifecycle_epoch
    }

    #[must_use]
    pub const fn sequence(self) -> u32 {
        self.sequence
    }

    /// Return the next sequence in this lifecycle, without wrapping into the
    /// lifecycle epoch bits.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        let sequence = self.sequence();
        if sequence == u32::MAX {
            None
        } else {
            Some(Self::new(self.lifecycle_epoch(), sequence + 1))
        }
    }

    const fn packed_u64(self) -> u64 {
        ((self.lifecycle_epoch.into_inner() as u64) << 32) | self.sequence as u64
    }

    const fn from_packed_u64(packed: u64) -> Self {
        Self {
            lifecycle_epoch: Epoch::new((packed >> 32) as u32),
            sequence: packed as u32,
        }
    }
}

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode,
)]
pub struct ProviderId(pub Ed25519PublicKey);

impl AsRef<[u8; 32]> for ProviderId {
    fn as_ref(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

#[derive(Debug)]
pub struct InvalidKeyBytesError;

/// The signature is not one of the provider over the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid signature of the provider")]
pub struct InvalidProviderSignature;

impl ProviderId {
    /// Verifies that the provider signed `message`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), InvalidProviderSignature> {
        self.0
            .verify(message, signature)
            .map_err(|_| InvalidProviderSignature)
    }
}

impl From<Ed25519PublicKey> for ProviderId {
    fn from(pk: Ed25519PublicKey) -> Self {
        Self(pk)
    }
}

impl TryFrom<[u8; 32]> for ProviderId {
    type Error = InvalidKeyBytesError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        Ed25519PublicKey::from_bytes(&bytes)
            .map(ProviderId)
            .map_err(|_| InvalidKeyBytesError)
    }
}

impl PartialOrd for ProviderId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProviderId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_ref().cmp(other.as_ref())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord, BinaryEncode, BinaryDecode)]
pub struct DeclarationId(pub [u8; 32]);
serde_bytes_newtype!(DeclarationId, 32);
display_hex_bytes_newtype!(DeclarationId);

impl AsRef<[u8; 32]> for DeclarationId {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl FromStr for DeclarationId {
    type Err = String;

    fn from_str(encoded: &str) -> Result<Self, Self::Err> {
        let encoded = encoded.strip_prefix("0x").unwrap_or(encoded);
        if encoded.len() != 64 {
            return Err("Declaration ID must contain exactly 32 bytes of hex".into());
        }

        let mut bytes = [0; 32];
        hex::decode_to_slice(encoded, &mut bytes)
            .map_err(|_| "Declaration ID contains invalid hex".to_owned())?;

        Ok(Self(bytes))
    }
}

impl BoundedSerializeOp for DeclarationId {
    type Bytes = [u8; 32];
}

impl DeclarationId {
    /// `blake2b256(b"DECLARATION_ID_V1" || service_type || zk_id)`, over the
    /// canonical encodings of the service type and of the ZK public key.
    #[must_use]
    pub fn derive(service_type: ServiceType, zk_id: ZkPublicKey) -> Self {
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(b"DECLARATION_ID_V1");
        hasher.update(service_type.encode());
        hasher.update(zk_id.encode());
        Self(hasher.finalize().into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub service_type: ServiceType,
    pub provider_id: ProviderId,
    pub service_note: NoteCommitment,
    pub locators: Locators,
    /// The key the validator proves in the Proof of Quota. It holds no funds.
    pub zk_id: ZkPublicKey,
    /// The public key and the staking key of the service note, which the
    /// rewards of the validator are created under too.
    pub note_pk: ZkPublicKey,
    pub note_stake_pk: ZkPublicKey,
    /// The epoch of the block that contained the declaration
    pub created: Epoch,
    /// The latest epoch for which the active message was sent.
    ///
    /// This is used only for checking if the declaration should
    /// be marked as inactive, not for checking if it becomes active.
    /// Idle->Active transition must be handled by the `EpochState`
    /// snapshot logic.
    // TODO: Use Option<Epoch> with a better name.
    pub active: Epoch,
    /// The epoch at which the declaration is scheduled to be withdrawn.
    pub withdraw_at: Option<Epoch>,
    pub nonce: Nonce,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderInfo {
    pub locators: Locators,
    pub zk_id: ZkPublicKey,
}

pub const SNAPSHOT_FINALIZATION_DELAY: Epoch = Epoch::new(2);
pub const WITHDRAWAL_UNLOCK_DELAY: Epoch = SNAPSHOT_FINALIZATION_DELAY.strict_add(Epoch::new(1));

impl Declaration {
    #[must_use]
    pub fn id(&self) -> DeclarationId {
        DeclarationId::derive(self.service_type, self.zk_id)
    }

    #[must_use]
    pub fn new(epoch: Epoch, declaration_msg: &DeclarationMessage) -> Self {
        Self {
            service_type: declaration_msg.service_type,
            provider_id: declaration_msg.provider_id,
            service_note: declaration_msg.service_note().commitment(),
            locators: declaration_msg.locators.clone(),
            zk_id: declaration_msg.zk_id,
            note_pk: declaration_msg.note_pk,
            note_stake_pk: declaration_msg.note_stake_pk,
            created: epoch,
            active: epoch.strict_add(SNAPSHOT_FINALIZATION_DELAY),
            withdraw_at: None,
            nonce: Nonce::new(epoch, 0),
        }
    }

    /// The first epoch whose snapshot includes the declaration.
    #[must_use]
    pub const fn first_epoch_in_snapshot(&self) -> Epoch {
        self.created.strict_add(SNAPSHOT_FINALIZATION_DELAY)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Declarations(HashMap<ServiceType, HashMap<DeclarationId, Declaration>>);

impl Declarations {
    pub fn iter(
        &self,
    ) -> impl Iterator<Item = (&ServiceType, &HashMap<DeclarationId, Declaration>)> {
        self.0.iter()
    }

    #[must_use]
    pub fn for_service(
        &self,
        service_type: &ServiceType,
    ) -> Option<&HashMap<DeclarationId, Declaration>> {
        self.0.get(service_type)
    }
}

impl From<HashMap<ServiceType, HashMap<DeclarationId, Declaration>>> for Declarations {
    fn from(value: HashMap<ServiceType, HashMap<DeclarationId, Declaration>>) -> Self {
        Self(value)
    }
}

impl FromIterator<(ServiceType, HashMap<DeclarationId, Declaration>)> for Declarations {
    fn from_iter<I: IntoIterator<Item = (ServiceType, HashMap<DeclarationId, Declaration>)>>(
        iter: I,
    ) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl TryFrom<Bytes> for Declarations {
    type Error = bincode::Error;

    fn try_from(bytes: Bytes) -> Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}

impl TryFrom<Declarations> for Bytes {
    type Error = bincode::Error;

    fn try_from(this: Declarations) -> Result<Self, Self::Error> {
        this.to_bytes()
    }
}

pub const MAX_DECLARATION_LOCATOR_COUNT: usize = 8;
pub type Locators = NonEmptyBoundedOrderedSet<Locator, MAX_DECLARATION_LOCATOR_COUNT>;

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct DeclarationMessage {
    pub service_type: ServiceType,
    pub locators: Locators,
    pub provider_id: ProviderId,
    pub zk_id: ZkPublicKey,
    /// The public key and the staking key the service note and the rewards
    /// of the validator are created under. They only build commitments: the
    /// declaration does not prove knowledge of their secrets, so both can
    /// belong to a cold wallet.
    pub note_pk: ZkPublicKey,
    pub note_stake_pk: ZkPublicKey,
    pub inputs: InputNullifiers,
    #[serde(with = "serde_fr")]
    pub commitment_merkle_root: Fr,
    pub amount: Value,
}

impl DeclarationMessage {
    #[must_use]
    pub fn id(&self) -> DeclarationId {
        DeclarationId::derive(self.service_type, self.zk_id)
    }

    // The service note of SDP_DECLARE Execution step 2, under the note_pk and
    // the note_stake_pk.
    #[must_use]
    pub fn service_note(&self) -> Note {
        let op_id = self.op_id();
        Note {
            stake_public_key: self.note_stake_pk,
            ..Note::new(
                self.amount,
                derive_note_nonce(&op_id, 0, self.amount, &self.note_pk),
                self.note_pk,
            )
        }
    }

    pub(crate) fn preverify(
        &self,
        tx_hash_view: &TxHashView,
        proof_eddsa_signature: &Ed25519Signature,
    ) -> Result<(), SdpError> {
        // Ensure ownership over the `provider_id`
        self.provider_id
            .0
            .verify(tx_hash_view.as_bytes(), proof_eddsa_signature)
            .map_err(|_| SdpError::InvalidEddsaSignature)?;

        Ok(())
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample() -> Self {
        Self {
            service_type: ServiceType::BlendNetwork,
            locators: "/ip4/127.0.0.1/udp/3000/quic-v1"
                .parse::<Locator>()
                .expect("Locator is valid.")
                .into(),
            provider_id: ProviderId(Ed25519Key::from_bytes(&[24; 32]).public_key()),
            zk_id: ZkPublicKey::from(Fr::from(25u64)),
            note_pk: ZkPublicKey::from(Fr::from(48u64)),
            note_stake_pk: ZkPublicKey::from(Fr::from(62u64)),
            inputs: [NoteNullifier(Fr::from(26u64))].into(),
            commitment_merkle_root: Fr::from(44u64),
            amount: 45,
        }
    }
}

// WithdrawMessage = DeclarationId NoteNullifier Outputs Value, encoded in field
// order. It carries no nonce: it is valid only while its declaration has no
// withdrawal scheduled, and its nullifier is consumed once.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct WithdrawMessage {
    pub declaration_id: DeclarationId,
    pub service_note_nullifier: NoteNullifier,
    pub outputs: OutputCommitments,
    pub excess_value: Value,
}

// ActiveMessage = DeclarationId Nonce Metadata — plain field-order concat.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ActiveMessage {
    pub declaration_id: DeclarationId,
    pub nonce: Nonce,
    pub metadata: ActivityMetadata,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum ActivityMetadata {
    Blend(Box<ActivityProof>),
}

impl ActivityMetadata {
    /// Returns the epoch whose activity is proven by this metadata.
    #[must_use]
    pub const fn origin_epoch(&self) -> Epoch {
        match self {
            Self::Blend(proof) => proof.epoch,
        }
    }

    /// The epoch during which this activity must be submitted/accepted.
    #[must_use]
    pub fn submission_epoch(&self) -> Epoch {
        match self {
            Self::Blend(proof) => proof.epoch.strict_add(1.into()),
        }
    }
}

/// Why the rewards of a service refuse the activity an active message reports.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ActivityError {
    #[error("Target epoch is not set")]
    TargetEpochNotSet,
    #[error("Invalid epoch: expected {expected}, got {got}")]
    InvalidEpoch { expected: Epoch, got: Epoch },
    #[error("Invalid opinion length: expected {expected}, got {got}")]
    InvalidOpinionLength { expected: usize, got: usize },
    #[error("Duplicate active message for epoch {epoch}, provider {provider_id:?}")]
    DuplicateActiveMessage {
        epoch: Epoch,
        provider_id: Box<ProviderId>,
    },
    #[error("Invalid proof type")]
    InvalidProofType,
    #[error("Invalid proof")]
    InvalidProof,
    #[error("Hamming distance too large")]
    HammingDistanceTooLarge,
    #[error("Unknown provider: {0:?}")]
    UnknownProvider(Box<ProviderId>),
}

const ACTIVE_METADATA_BLEND_TYPE: u8 = 1;

impl BinaryEncode for ActivityMetadata {
    fn encoded_length(&self) -> usize {
        match self {
            Self::Blend(proof) => {
                ACTIVE_METADATA_BLEND_TYPE.encoded_length() + proof.encoded_length()
            }
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Blend(proof) => {
                ACTIVE_METADATA_BLEND_TYPE.encode_into(out);
                proof.encode_into(out);
            }
        }
    }
}

impl BinaryDecode for ActivityMetadata {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, metadata_type) = u8::decode(input, &())?;
        match metadata_type {
            ACTIVE_METADATA_BLEND_TYPE => {
                let (input, proof) = ActivityProof::decode(input, &())?;
                Ok((input, Self::Blend(Box::new(proof))))
            }
            other => Err(DecodeError::unknown_discriminant::<Self>(u64::from(other))),
        }
    }
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::{
        bincode::{BoundedSerializeOp as _, SerializeOp as _},
        canonical::{BinaryDecodeExt as _, BinaryEncode as _, DecodeError, decode_fixture_hex},
    };
    use lb_cryptarchia_engine::Epoch;
    use lb_groth16::{AdditiveGroup as _, Fr};
    use lb_key_management_system_keys::keys::{Ed25519Key, ZkPublicKey};
    use multiaddr::Multiaddr;

    use crate::{
        mantle::{
            fixtures::ops::op_values::{SDP_DECLARE, SDP_DECLARE_PAYLOAD_HEX},
            notes::InputNullifiers,
        },
        sdp::{
            Declaration, DeclarationId, DeclarationMessage, Locator, Locators,
            MAX_LOCATOR_BYTE_SIZE, Nonce, ProviderId, ServiceType,
        },
    };

    #[test]
    fn declaration_decodes_a_locator_at_the_wire_limit() {
        // Unix multiaddr protocol 400 and path length 325 are unsigned varints,
        // followed by 325 UTF-8 bytes. The complete multiaddr is 329 bytes.
        let path = format!("/tmp/{}", "a/".repeat(160));
        let addr = Multiaddr::empty().with(multiaddr::Protocol::Unix(path.into()));
        let locator = Locator::try_from(addr).unwrap();
        assert_eq!(locator.len(), MAX_LOCATOR_BYTE_SIZE);

        let mut locator_wire = vec![0x49, 0x01, 0x90, 0x03, 0xC5, 0x02];
        locator_wire.extend_from_slice(b"/tmp/");
        locator_wire.extend(b"a/".repeat(160));
        assert_eq!(Locator::decode_all(&locator_wire).unwrap(), locator);

        let mut wire = decode_fixture_hex(SDP_DECLARE_PAYLOAD_HEX);
        // Replace the one locator after the service tag and locator count.
        wire.splice(2..15, locator_wire);
        let declaration = DeclarationMessage {
            locators: locator.into(),
            ..SDP_DECLARE.clone()
        };
        assert_eq!(DeclarationMessage::decode_all(&wire).unwrap(), declaration);
        assert_eq!(declaration.encode_to_vec(), wire);
    }

    #[test]
    fn declaration_rejects_an_oversized_locator_before_reading_its_bytes() {
        let wire = [0x00, 0x01, 0x4A, 0x01]; // Blend, one locator, 330 bytes
        assert!(matches!(
            DeclarationMessage::decode_all(&wire),
            Err(DecodeError::LengthOutOfBounds {
                len: 330,
                max: MAX_LOCATOR_BYTE_SIZE,
                ..
            })
        ));
    }

    #[test]
    fn declaration_decode_rejects_a_semantically_invalid_locator() {
        let mut wire = decode_fixture_hex(SDP_DECLARE_PAYLOAD_HEX);
        // Replace 127.0.0.1 with 0.0.0.0 in the first locator.
        wire[5..9].fill(0);
        assert!(matches!(
            DeclarationMessage::decode_all(&wire),
            Err(DecodeError::InvalidValue { type_name, .. })
                if type_name == std::any::type_name::<Locator>()
        ));
    }

    #[test]
    fn locator_rejects_multiaddr_with_peer_id() {
        assert!("/ip4/65.109.51.37/udp/3000/quic-v1/p2p/12D3KooWL7a8LBbLRYnabptHPFBCmAs49Y7cVMqvzuSdd43tAJk8".parse::<Locator>().unwrap_err().contains("must not contain a peer ID"));
    }

    #[test]
    fn locator_rejects_multiaddr_with_unspecified_ipv4() {
        assert!(
            "/ip4/0.0.0.0/udp/3000/quic-v1"
                .parse::<Locator>()
                .unwrap_err()
                .contains("must not contain an unspecified IPv4 address")
        );
    }

    #[test]
    fn locator_rejects_multiaddr_with_unspecified_ipv6() {
        assert!(
            "/ip6/::/udp/3000/quic-v1"
                .parse::<Locator>()
                .unwrap_err()
                .contains("must not contain an unspecified IPv6 address")
        );
    }

    #[test]
    fn locator_rejects_multiaddr_with_port_zero() {
        for addr in [
            "/ip4/159.195.5.169/udp/0/quic-v1",
            "/ip4/159.195.5.169/tcp/0",
        ] {
            assert!(
                addr.parse::<Locator>()
                    .unwrap_err()
                    .contains("must not contain port 0")
            );
        }
    }

    #[test]
    fn locator_accepts_specific_ip_without_peer_id() {
        let addr: Multiaddr = "/ip4/127.0.0.1/udp/3000/quic-v1".parse().unwrap();

        let result = Locator::try_from(addr.clone()).unwrap();

        assert_eq!(result.into_inner(), addr);
    }

    #[test]
    fn locators_array_serde_equivalence() {
        let locator: Locator = "/ip4/127.0.0.1/udp/3001/quic-v1".parse().unwrap();

        let locator_vector_serialized = serde_json::to_string(&vec![locator.clone()]).unwrap();
        let locators_serialized = serde_json::to_string(&Locators::from(locator.clone())).unwrap();

        assert_eq!(locator_vector_serialized, locators_serialized);

        let locator_vectors_deserialized_as_locators =
            serde_json::from_str::<Locators>(&locator_vector_serialized).unwrap();
        assert_eq!(
            locator_vectors_deserialized_as_locators,
            Locators::from(locator)
        );
    }

    #[test]
    fn empty_locators_fail_to_deserialize() {
        let empty_locators = Vec::<Locator>::new();
        let serialized = serde_json::to_string(&empty_locators).unwrap();
        assert!(
            serde_json::from_str::<Locators>(&serialized)
                .unwrap_err()
                .to_string()
                .contains("Input cannot be empty."),
            "empty locators should be rejected"
        );
    }

    #[test]
    fn declaration_initialization() {
        let msg = DeclarationMessage {
            service_type: ServiceType::BlendNetwork,
            locators: vec!["/ip4/127.0.0.1/udp/3001/quic-v1".parse().unwrap()]
                .try_into()
                .unwrap(),
            provider_id: Ed25519Key::from_bytes(&[0; _]).public_key().into(),
            zk_id: ZkPublicKey::zero(),
            note_pk: ZkPublicKey::new(Fr::from(1u64)),
            note_stake_pk: ZkPublicKey::new(Fr::from(2u64)),
            inputs: InputNullifiers::default(),
            commitment_merkle_root: Fr::ZERO,
            amount: 0,
        };

        let declaration = Declaration::new(Epoch::new(10), &msg);
        assert_eq!(declaration.service_type, msg.service_type);
        assert_eq!(declaration.provider_id, msg.provider_id);
        // The service note is under the note_pk and the note_stake_pk.
        let service_note = msg.service_note();
        assert_eq!(
            (service_note.public_key, service_note.stake_public_key),
            (msg.note_pk, msg.note_stake_pk)
        );
        assert_eq!(declaration.service_note, service_note.commitment());
        assert_eq!(declaration.locators, msg.locators);
        assert_eq!(declaration.zk_id, msg.zk_id);
        assert_eq!(
            (declaration.note_pk, declaration.note_stake_pk),
            (msg.note_pk, msg.note_stake_pk)
        );
        assert_eq!(declaration.created, Epoch::new(10));
        assert_eq!(declaration.active, Epoch::new(12)); // created + SNAPSHOT_FINALIZATION_DELAY
        assert_eq!(declaration.withdraw_at, None);
        assert_eq!(declaration.nonce, Nonce::new(declaration.created, 0));
        assert_eq!(declaration.nonce.lifecycle_epoch(), declaration.created);
        assert_eq!(declaration.nonce.sequence(), 0);
    }

    fn declaration_message(locators: Vec<Locator>) -> DeclarationMessage {
        DeclarationMessage {
            service_type: ServiceType::BlendNetwork,
            locators: locators.try_into().unwrap(),
            provider_id: Ed25519Key::from_bytes(&[1; _]).public_key().into(),
            zk_id: ZkPublicKey::new(Fr::from(3u64)),
            note_pk: ZkPublicKey::new(Fr::from(3u64)),
            note_stake_pk: ZkPublicKey::new(Fr::from(3u64)),
            inputs: InputNullifiers::default(),
            commitment_merkle_root: Fr::ZERO,
            amount: 1,
        }
    }

    #[test]
    fn declaration_id_matches_rfc_407_vector() {
        let message = DeclarationMessage {
            service_type: ServiceType::BlendNetwork,
            zk_id: ZkPublicKey::new(Fr::from(25u64)),
            ..declaration_message(vec!["/ip4/203.0.113.10/tcp/4001".parse().unwrap()])
        };

        let expected_id = DeclarationId([
            0x96, 0x4b, 0x84, 0xf6, 0x89, 0x3d, 0xed, 0x39, 0x41, 0x93, 0x7e, 0x62, 0xda, 0xe0,
            0xc9, 0x01, 0xa7, 0x51, 0xac, 0x86, 0xaa, 0x92, 0x4c, 0xd6, 0x2c, 0x94, 0xac, 0x6b,
            0xf5, 0xb5, 0x94, 0xce,
        ]);
        assert_eq!(
            DeclarationId::derive(message.service_type, message.zk_id),
            expected_id
        );
        assert_eq!(message.id(), expected_id);
        assert_eq!(Declaration::new(Epoch::new(0), &message).id(), expected_id);
    }

    /// Declaration identity depends only on its service and `zk_id`.
    #[test]
    fn declaration_id_ignores_provider_locators_and_stake() {
        let original = declaration_message(vec!["/ip4/203.0.113.10/tcp/4001".parse().unwrap()]);
        let different_provider = DeclarationMessage {
            provider_id: Ed25519Key::from_bytes(&[2; 32]).public_key().into(),
            ..original.clone()
        };
        let different_locators =
            declaration_message(vec!["/ip4/203.0.113.11/tcp/4002".parse().unwrap()]);
        let different_stake = DeclarationMessage {
            amount: original.amount + 1,
            ..original.clone()
        };

        assert_eq!(original.id(), different_provider.id());
        assert_eq!(original.id(), different_locators.id());
        assert_eq!(original.id(), different_stake.id());
    }

    /// Reusing a `zk_id` under another service produces a distinct identity.
    #[cfg(any(test, feature = "test-utils"))]
    #[test]
    fn declaration_id_is_service_scoped() {
        let blend = declaration_message(vec!["/ip4/203.0.113.10/tcp/4001".parse().unwrap()]);
        let other_service = DeclarationMessage {
            service_type: ServiceType::Test,
            ..blend.clone()
        };

        assert_eq!(blend.zk_id, other_service.zk_id);
        assert_ne!(blend.id(), other_service.id());
    }

    #[test]
    fn declaration_id_has_exact_bincode_size() {
        let id = DeclarationId([0x66; 32]);
        let ordinary = id.to_bytes().unwrap();
        let bounded = id.to_bounded_bytes().unwrap();

        assert_eq!(ordinary.len(), 32);
        assert_eq!(bounded.as_ref(), ordinary.as_ref());
    }

    #[test]
    fn declaration_id_parses_unprefixed_and_prefixed_hex() {
        let expected = DeclarationId([0x66; 32]);
        let encoded = hex::encode(expected.0);

        assert_eq!(encoded.parse::<DeclarationId>().unwrap(), expected);
        assert_eq!(
            format!("0x{encoded}").parse::<DeclarationId>().unwrap(),
            expected
        );
    }

    #[test]
    fn declaration_id_parses_uppercase_hex_and_roundtrips_display() {
        let expected = DeclarationId([0xab; 32]);
        let uppercase = hex::encode_upper(expected.0);

        assert_eq!(uppercase.parse::<DeclarationId>().unwrap(), expected);
        assert_eq!(
            expected.to_string().parse::<DeclarationId>().unwrap(),
            expected
        );
    }

    #[test]
    fn declaration_id_rejects_wrong_length_and_invalid_hex() {
        for encoded in [String::new(), "00".to_owned(), "00".repeat(33)] {
            assert_eq!(
                encoded.parse::<DeclarationId>().unwrap_err(),
                "Declaration ID must contain exactly 32 bytes of hex"
            );
        }

        let invalid_hex = format!("{}g", "0".repeat(63));
        assert_eq!(
            invalid_hex.parse::<DeclarationId>().unwrap_err(),
            "Declaration ID contains invalid hex"
        );
    }

    #[test]
    fn declaration_id_parsing_preserves_identity_and_binary_encoding() {
        let message = DeclarationMessage {
            service_type: ServiceType::BlendNetwork,
            zk_id: ZkPublicKey::new(Fr::from(25u64)),
            ..declaration_message(vec!["/ip4/203.0.113.10/tcp/4001".parse().unwrap()])
        };
        let expected = message.id();
        let parsed = expected.to_string().parse::<DeclarationId>().unwrap();

        assert_eq!(parsed, expected);
        assert_eq!(parsed.encode_to_vec(), expected.0);
        assert_eq!(parsed.to_bytes().unwrap(), expected.to_bytes().unwrap());
    }

    #[test]
    fn sdp_byte_types_borrow_their_stored_bytes() {
        let provider_id = ProviderId(Ed25519Key::from_bytes(&[0; 32]).public_key());
        let declaration_id = DeclarationId([0x66; 32]);

        assert_eq!(provider_id.as_ref(), provider_id.0.as_bytes());
        assert_eq!(declaration_id.as_ref(), &declaration_id.0);
        assert!(std::ptr::eq(provider_id.as_ref(), provider_id.0.as_bytes()));
        assert!(std::ptr::eq(
            declaration_id.as_ref(),
            &raw const declaration_id.0
        ));
    }
}

#[cfg(test)]
mod nonce_tests {
    use lb_cryptarchia_engine::Epoch;

    use crate::sdp::Nonce;

    #[test]
    fn fields_roundtrip_boundary_values() {
        for (epoch, sequence) in [(0, 0), (0, 1), (1, 0), (u32::MAX, u32::MAX)] {
            let nonce = Nonce::new(Epoch::new(epoch), sequence);
            assert_eq!(nonce.lifecycle_epoch(), Epoch::new(epoch));
            assert_eq!(nonce.sequence(), sequence);
        }
    }

    #[test]
    fn serde_keeps_nonce_as_a_scalar_integer() {
        let nonce = Nonce::new(Epoch::new(1), 2);
        let json = serde_json::to_string(&nonce).unwrap();

        assert_eq!(json, "4294967298");
        assert_eq!(serde_json::from_str::<Nonce>(&json).unwrap(), nonce);

        let maximum = Nonce::new(Epoch::new(u32::MAX), u32::MAX);
        let json = serde_json::to_string(&maximum).unwrap();
        assert_eq!(json, u64::MAX.to_string());
        assert_eq!(serde_json::from_str::<Nonce>(&json).unwrap(), maximum);
    }

    #[test]
    fn checked_next_does_not_wrap_sequence_overflow() {
        let last = Nonce::new(Epoch::new(u32::MAX), u32::MAX);
        assert_eq!(last.checked_next(), None);
        assert_eq!(
            Nonce::new(Epoch::new(u32::MAX), u32::MAX - 1).checked_next(),
            Some(last)
        );

        let next = Nonce::new(Epoch::new(10), 4).checked_next().unwrap();
        assert_eq!(next.lifecycle_epoch(), Epoch::new(10));
        assert_eq!(next.sequence(), 5);
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl WithdrawMessage {
    #[must_use]
    pub fn sample() -> Self {
        Self {
            declaration_id: DeclarationId([27u8; 32]),
            service_note_nullifier: NoteNullifier(Fr::from(28u64)),
            outputs: [NoteCommitment(Fr::from(46u64))].into(),
            excess_value: 47,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ActiveMessage {
    #[must_use]
    pub fn sample() -> Self {
        let activity = ActivityProof {
            epoch: Epoch::new(10),
            signing_key: Ed25519Key::from_bytes(&[1; 32]).public_key(),
            proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked([2u8; PROOF_OF_QUOTA_SIZE])
                .into(),
            proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked(
                [3u8; PROOF_OF_SELECTION_SIZE],
            )
            .into(),
        };

        Self {
            declaration_id: DeclarationId([30u8; 32]),
            nonce: Nonce::new(Epoch::new(0), 31),
            metadata: ActivityMetadata::Blend(Box::new(activity)),
        }
    }
}
