use lb_core::{
    mantle::{
        SignedOps,
        gas::{GasCost, GasOverflow},
        ledger::verification_mode::StandardMode,
        notes::{NoteCommitment, NoteNullifier},
        transactions::{MantleTxBuilder, TxBuilderError, states::Preverified},
    },
    sdp::ActiveMessage,
};
use lb_key_management_system_keys::keys::ZkPublicKey;
use overwatch::{
    DynError,
    services::{ServiceData, relay::OutboundRelay},
};

use crate::{DeclarationRequest, RuntimeDeclaration};

#[derive(Debug, thiserror::Error)]
pub enum SdpWalletError {
    #[error(transparent)]
    WalletApi(DynError),
    #[error(
        "The wallet does not hold the service note {0:?}: it is spent, or it is under a key the \
         wallet does not know, and then only the holder of that key can prove the withdrawal"
    )]
    ServiceNoteNotHeld(NoteCommitment),
    #[error("Failed to fund the transaction: {0}")]
    Funding(DynError),
    #[error("Transaction fee exceeded the configured max fee. tx_fee={tx_fee} > max_fee={max_fee}")]
    TxFeeExceedsMaxFee { max_fee: GasCost, tx_fee: GasCost },
    #[error(transparent)]
    GasOverflow(#[from] GasOverflow),
    #[error(transparent)]
    TxBuilder(#[from] TxBuilderError),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SdpWalletConfig {
    // Hard cap on the transaction fee initiated by SDP.
    pub max_tx_fee: GasCost,

    // The key to use for paying SDP transaction fees.
    // Change notes will be returned to this same funding pk.
    pub funding_pk: ZkPublicKey,
}

#[async_trait::async_trait]
pub trait SdpWalletAdapter {
    type WalletService: ServiceData;

    fn new(outbound_relay: OutboundRelay<<Self::WalletService as ServiceData>::Message>) -> Self;

    async fn declare_tx(
        &self,
        tx_builder: MantleTxBuilder,
        declaration: DeclarationRequest,
        config: &SdpWalletConfig,
    ) -> Result<SignedOps<Preverified, StandardMode>, SdpWalletError>;

    /// Returns the signed transaction, the fee it pays and the notes the wallet
    /// reserved to fund it.
    async fn active_tx(
        &self,
        tx_builder: MantleTxBuilder,
        active_message: ActiveMessage,
        config: &SdpWalletConfig,
    ) -> Result<
        (
            SignedOps<Preverified, StandardMode>,
            GasCost,
            Vec<NoteNullifier>,
        ),
        SdpWalletError,
    >;

    /// Lets the wallet fund other transactions with `notes`, which it reserved
    /// for a transaction that won't be included.
    async fn release_notes(&self, notes: Vec<NoteNullifier>);

    // The wallet spends the service note `declaration.service_note` back to
    // `config.funding_pk`.
    async fn withdraw_tx(
        &self,
        tx_builder: MantleTxBuilder,
        declaration: &RuntimeDeclaration,
        config: &SdpWalletConfig,
    ) -> Result<SignedOps<Preverified, StandardMode>, SdpWalletError>;
}
