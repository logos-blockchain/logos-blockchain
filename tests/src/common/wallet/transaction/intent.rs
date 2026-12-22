//! Requested transaction shape before wallet funding is applied.

use std::collections::HashMap;

use lb_config::{
    consensus::{GENESIS_EXECUTION_GAS_PRICE, GENESIS_STORAGE_GAS_PRICE},
    deployment::GAS_PROFILE,
};
use lb_core::mantle::{
    Note, Op,
    ops::channel::{MsgId, inscribe::InscriptionOp},
    transactions::{
        GasPrices, MantleTxBuilder,
        tx_list::ops::{OpsContext, OpsGasContext},
    },
};
use lb_key_management_system_service::keys::{Ed25519Key, ZkPublicKey};

use super::{builder_funding::random_nonce, error::WalletTransactionError};
use crate::common::mantle_channel::channel_creation_op;
#[derive(Clone)]
pub struct WalletTransactionIntent {
    tx_builder: MantleTxBuilder,
    context: OpsContext,
    sender_output_total: u64,
    leading_inscription_signers: Vec<Ed25519Key>,
}

impl WalletTransactionIntent {
    #[must_use]
    const fn new(
        tx_builder: MantleTxBuilder,
        context: OpsContext,
        sender_output_total: u64,
    ) -> Self {
        Self {
            tx_builder,
            context,
            sender_output_total,
            leading_inscription_signers: Vec::new(),
        }
    }

    pub fn from_builder(
        tx_builder: MantleTxBuilder,
        context: OpsContext,
    ) -> Result<Self, WalletTransactionError> {
        let sender_output_total = transfer_output_total(&tx_builder)?;

        Ok(Self::new(tx_builder, context, sender_output_total))
    }

    pub fn transfer(receivers: &[(ZkPublicKey, u64)]) -> Result<Self, WalletTransactionError> {
        let empty_context = OpsContext {
            gas_context: OpsGasContext::new(
                HashMap::new(),
                GasPrices::new(
                    GENESIS_EXECUTION_GAS_PRICE.get(),
                    GENESIS_STORAGE_GAS_PRICE.get(),
                ),
                GAS_PROFILE,
            ),
        };
        let mut tx_builder = MantleTxBuilder::new();

        for (receiver_pk, value) in receivers {
            tx_builder =
                tx_builder.add_ledger_output(Note::new(*value, random_nonce(), *receiver_pk))?;
        }

        Self::from_builder(tx_builder, empty_context)
    }

    /// Add a channel inscription before the builder-managed transfer op.
    /// Its signature is generated after funding has fixed the complete tx hash.
    /// The first inscription of a channel, with a `ZERO` parent, comes after
    /// the configuration creating the channel.
    pub fn with_leading_inscription(
        mut self,
        operation: InscriptionOp,
        signing_key: Ed25519Key,
    ) -> Result<Self, WalletTransactionError> {
        if operation.parent == MsgId::root() {
            self.tx_builder = self
                .tx_builder
                .push_op(channel_creation_op(operation.channel_id, &signing_key))?;
        }
        self.tx_builder = self.tx_builder.push_op(Op::ChannelInscribe(operation))?;
        self.leading_inscription_signers.push(signing_key);
        Ok(self)
    }

    #[must_use]
    pub fn with_gas_prices(mut self, gas_prices: GasPrices) -> Self {
        self.context.gas_context = OpsGasContext::new(HashMap::new(), gas_prices, GAS_PROFILE);
        self
    }

    #[must_use]
    pub(super) fn into_parts(self) -> (MantleTxBuilder, OpsContext, u64, Vec<Ed25519Key>) {
        (
            self.tx_builder,
            self.context,
            self.sender_output_total,
            self.leading_inscription_signers,
        )
    }
}

fn transfer_output_total(tx_builder: &MantleTxBuilder) -> Result<u64, WalletTransactionError> {
    // The outputs are commitments, their values are in the openings of the
    // builder.
    tx_builder
        .openings()
        .values()
        .flat_map(|opening| opening.outputs.iter())
        .try_fold(0u64, |total, note| {
            total
                .checked_add(note.value)
                .ok_or(WalletTransactionError::OutputTotalOverflow)
        })
}

#[cfg(test)]
mod tests {
    use lb_core::mantle::ops::channel::{
        ChannelId,
        inscribe::{Inscription, MiniBlocks},
    };

    use super::*;

    #[test]
    fn plain_transfer_intent_keeps_the_independent_transaction_shape() {
        let intent = WalletTransactionIntent::transfer(&[(ZkPublicKey::zero(), 10)])
            .expect("plain transfer intent");
        let (builder, _, sender_output_total, inscription_signers) = intent.into_parts();

        assert_eq!(sender_output_total, 10);
        assert_eq!(inscription_signers, Vec::new());
        assert_eq!(
            builder.openings().keys().copied().collect::<Vec<_>>(),
            vec![0]
        );
    }

    fn hybrid_intent(parent: MsgId) -> (MantleTxBuilder, Vec<Ed25519Key>) {
        let signing_key = Ed25519Key::from_bytes(&[0x42; 32]);
        let inscription = InscriptionOp {
            channel_id: ChannelId::from([0x24; 32]),
            inscription: Inscription::new_unchecked(1u64.to_le_bytes().to_vec()),
            parent,
            signer: signing_key.public_key().into_unverified(),
            mini_blocks: MiniBlocks::default(),
        };
        let intent = WalletTransactionIntent::transfer(&[(ZkPublicKey::zero(), 10)])
            .expect("transfer intent")
            .with_leading_inscription(inscription, signing_key)
            .expect("hybrid intent");
        let (builder, _, _, inscription_signers) = intent.into_parts();
        (builder, inscription_signers)
    }

    #[test]
    fn hybrid_intent_creates_the_channel_of_a_first_inscription() {
        let (builder, inscription_signers) = hybrid_intent(MsgId::root());
        // the configuration creating the channel, the inscription, then the
        // funding Transfer
        assert_eq!(
            builder.openings().keys().copied().collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(inscription_signers.len(), 1);
    }

    #[test]
    fn hybrid_intent_extending_a_channel_holds_the_inscription_and_the_transfer() {
        let (builder, inscription_signers) = hybrid_intent(MsgId::from([1; 32]));
        // the funding Transfer follows the inscription
        assert_eq!(
            builder.openings().keys().copied().collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(inscription_signers.len(), 1);
    }
}
