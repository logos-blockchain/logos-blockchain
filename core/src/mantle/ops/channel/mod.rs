pub mod config;
pub mod deposit;
pub mod inscribe;
pub mod verification;
pub mod withdraw;

use std::fmt::{Display, Formatter};

use ark_ff::PrimeField as _;
use lb_binary_codec::{
    bincode::BoundedSerializeOp,
    canonical::{BinaryDecode, BinaryEncode},
};
use lb_groth16::Fr;
use lb_key_management_system_keys::keys::{Ed25519PublicKey, UnverifiedEd25519PublicKey};
use lb_utils::bounded::NonEmptyBoundedVec;

use crate::{
    crypto::{Digest as _, Hasher},
    utils::serde_bytes_newtype,
};

pub type ChannelKeyIndex = u16;

pub const CHANNEL_MAX_KEYS: usize = u16::MAX as usize;
type ChannelKeys<Key> = NonEmptyBoundedVec<Key, CHANNEL_MAX_KEYS>;
pub type VerifiedChannelKeys = ChannelKeys<Ed25519PublicKey>;
pub type UnverifiedChannelKeys = ChannelKeys<UnverifiedEd25519PublicKey>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, BinaryEncode, BinaryDecode)]
pub struct L2Id([u8; 32]);
serde_bytes_newtype!(L2Id, 32);

pub const NULL_CHANNEL_ID: L2Id = L2Id([0; 32]);

/// The identifier a holder binds the `ZkTransfer` of its step to: the
/// BLAKE2b-256 hash, under `dst`, of the channel and of the encoded step,
/// reduced modulo `p` as an `op_id` is. No circuit recomputes it, so it need
/// not be a `zkhash`.
fn step_id(dst: &[u8], channel_id: &L2Id, step: &impl BinaryEncode) -> Fr {
    let mut hasher = Hasher::new();
    hasher.update(dst);
    hasher.update(channel_id.0);
    hasher.update(step.encode());
    let digest: [u8; 32] = hasher.finalize().into();
    Fr::from_le_bytes_mod_order(&digest)
}

/// The message an encoded channel or zone inscription leaves its tip at:
/// `blake2b256(b"INSCRIPTION_ID_V1" || inscription)`.
#[must_use]
pub fn inscription_id(encoded: &[u8]) -> MsgId {
    let mut hasher = Hasher::new();
    hasher.update(b"INSCRIPTION_ID_V1");
    hasher.update(encoded);
    MsgId(hasher.finalize().into())
}

impl BoundedSerializeOp for L2Id {
    type Bytes = [u8; 32];
}

impl Display for L2Id {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let hex_string = hex::encode(self.0);
        write!(f, "{hex_string}")
    }
}

/// The id of the previous message in the channel
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, BinaryEncode, BinaryDecode)]
pub struct MsgId([u8; 32]);
serde_bytes_newtype!(MsgId, 32);

impl BoundedSerializeOp for MsgId {
    type Bytes = [u8; 32];
}

impl Display for MsgId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let hex_string = hex::encode(self.0);
        write!(f, "{hex_string}")
    }
}

impl MsgId {
    #[must_use]
    pub const fn root() -> Self {
        Self([0; 32])
    }
}

impl From<[u8; 32]> for MsgId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8; 32]> for MsgId {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<MsgId> for [u8; 32] {
    fn from(msg_id: MsgId) -> Self {
        msg_id.0
    }
}

impl From<[u8; 32]> for L2Id {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
impl AsRef<[u8; 32]> for L2Id {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<L2Id> for [u8; 32] {
    fn from(channel_id: L2Id) -> Self {
        channel_id.0
    }
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::bincode::{BoundedSerializeOp as _, SerializeOp as _};

    use super::{L2Id, MsgId};

    #[test]
    fn channel_ids_have_exact_bincode_size() {
        let channel_id = L2Id::from([0x11; 32]);
        let msg_id = MsgId::from([0x22; 32]);

        for (ordinary, bounded) in [
            (
                channel_id.to_bytes().unwrap(),
                channel_id.to_bounded_bytes().unwrap().to_vec(),
            ),
            (
                msg_id.to_bytes().unwrap(),
                msg_id.to_bounded_bytes().unwrap().to_vec(),
            ),
        ] {
            assert_eq!(ordinary.len(), 32);
            assert_eq!(ordinary.as_ref(), bounded.as_slice());
        }
    }
}
