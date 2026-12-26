use std::num::NonZero;

use lb_core::{
    mantle::{
        OpProof,
        ops::{
            Op,
            channel::{ChannelId, MsgId, config::ChannelConfigOp},
        },
    },
    proofs::channel_multi_sig_proof::ChannelMultiSigProof,
};
use lb_key_management_system_service::keys::Ed25519Key;

/// The first configuration of a channel, which creates it with the key of
/// `signing_key` as its only accredited key. Only a `CHANNEL_CONFIG` creates a
/// channel.
#[must_use]
pub fn channel_creation_op(channel_id: ChannelId, signing_key: &Ed25519Key) -> Op {
    Op::ChannelConfig(
        ChannelConfigOp::new(
            channel_id,
            MsgId::root(),
            signing_key.public_key().into(),
            0.into(),
            0.into(),
            NonZero::<u16>::MIN,
        )
        .expect("one key reaches a threshold of one"),
    )
}

/// The proof of [`channel_creation_op`]: a channel that does not exist yet
/// accredits no key, so its first configuration carries no signature.
#[must_use]
pub fn channel_creation_proof() -> OpProof {
    OpProof::ChannelMultiSigProof(ChannelMultiSigProof::empty())
}
