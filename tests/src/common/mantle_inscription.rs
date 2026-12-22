use std::collections::HashMap;

use lb_config::{
    consensus::{GENESIS_EXECUTION_GAS_PRICE, GENESIS_STORAGE_GAS_PRICE},
    deployment::GAS_PROFILE,
};
use lb_core::mantle::{
    OpProof,
    ops::{
        ChannelInscribeProof, Op,
        channel::{
            ChannelId, MsgId,
            inscribe::{Inscription, InscriptionOp, MiniBlocks},
        },
    },
    transactions::{
        GasPrices, MantleTxBuilder,
        hash::TxHash,
        tx_list::ops::{OpsContext, OpsGasContext},
    },
};
use lb_key_management_system_service::keys::{Ed25519Key, Ed25519Signature};

use crate::common::mantle_channel::{channel_creation_op, channel_creation_proof};

/// An inscription of `signing_key` on the channel. Without a `parent` the
/// inscription is the first of a new channel, and the configuration creating
/// the channel comes before it, see [`inscription_proofs`].
pub fn build_inscription_tx_builder(
    inscription: Inscription,
    signing_key: &Ed25519Key,
    channel_id: ChannelId,
    parent: Option<MsgId>,
) -> (MantleTxBuilder, OpsContext) {
    let tx_context = OpsContext {
        gas_context: OpsGasContext::new(
            HashMap::new(),
            GasPrices::new(
                GENESIS_EXECUTION_GAS_PRICE.get(),
                GENESIS_STORAGE_GAS_PRICE.get(),
            ),
            GAS_PROFILE,
        ),
    };

    let tx_builder = if parent.is_none() {
        MantleTxBuilder::new()
            .push_op(channel_creation_op(channel_id, signing_key))
            .expect("channel creation should fit op bounds")
    } else {
        MantleTxBuilder::new()
    };
    let tx_builder = tx_builder
        .push_op(Op::ChannelInscribe(InscriptionOp {
            channel_id,
            inscription,
            parent: parent.unwrap_or_else(MsgId::root),
            signer: signing_key.public_key().into_unverified(),
            mini_blocks: MiniBlocks::default(),
        }))
        .expect("inscription test builder should fit op bounds");

    (tx_builder, tx_context)
}

/// The proofs of [`build_inscription_tx_builder`] for the same `parent`.
#[must_use]
pub fn inscription_proofs(
    tx_hash: TxHash,
    signing_key: &Ed25519Key,
    parent: Option<MsgId>,
) -> Vec<OpProof> {
    parent
        .is_none()
        .then(channel_creation_proof)
        .into_iter()
        .chain([inscription_signature_proof(tx_hash, signing_key)])
        .collect()
}

#[must_use]
pub fn inscription_signature_proof(tx_hash: TxHash, signing_key: &Ed25519Key) -> OpProof {
    OpProof::ChannelInscribe(ChannelInscribeProof::without_steps(
        Ed25519Signature::from_bytes(
            &signing_key
                .sign_payload(tx_hash.as_signing_bytes())
                .to_bytes(),
        ),
    ))
}

#[must_use]
pub fn channel_id_for_payload_size(payload_size: usize) -> ChannelId {
    // The last byte keeps an empty payload off the genesis channel, which takes
    // no inscription.
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&(payload_size as u64).to_le_bytes());
    bytes[31] = 1;

    ChannelId::from(bytes)
}

/// Helper function to create an `Inscription` from a UTF-8 string message.
#[must_use]
pub fn make_inscription(msg: &str) -> Inscription {
    Inscription::new_unchecked(msg.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use std::str::from_utf8;

    use crate::common::mantle_inscription::make_inscription;

    #[test]
    fn test_make_inscription() {
        let msg = "Hello, Mantle!";
        let inscription = make_inscription(msg);

        assert_eq!(inscription.as_slice(), msg.as_bytes());
        assert_eq!(from_utf8(inscription.as_slice()).ok().unwrap(), msg);
    }
}
