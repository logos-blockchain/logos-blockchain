use std::{
    fmt::{Debug, Display},
    sync::Arc,
};

use lb_core::{
    mantle::{Utxo, ledger::NoteId},
    proofs::leader_proof::{LeaderPrivate, LeaderPublic},
};
use lb_key_management_system_service::{
    KMSService,
    api::KmsServiceApi,
    backend::preload::{KeyId, PreloadKMSBackend},
    keys::{Ed25519Key, KeyOperators},
    operators::zk::leader::FindLotteryWinners,
};
use lb_ledger::{EpochState, UtxoTree};
use overwatch::{DynError, services::AsServiceId};
use tokio::sync::oneshot;

use crate::leadership::{
    PrivateInputsError, operator_for_private_inputs_arguments_for_winning_utxo_and_slot,
};

pub type PreloadKmsService<RuntimeServiceId> = KMSService<PreloadKMSBackend, RuntimeServiceId>;

#[async_trait::async_trait]
pub trait KmsAdapter<RuntimeServiceId> {
    type KeyId;

    /// The UTXOs of `key_id` that win the slot of `public_inputs`, as indices
    /// of `utxos` in ascending order.
    async fn find_lottery_winners(
        &self,
        key_id: Self::KeyId,
        utxos: Arc<[(Utxo, NoteId)]>,
        public_inputs: LeaderPublic,
    ) -> Result<Vec<usize>, DynError>;

    async fn build_private_inputs_for_winning_utxo_and_slot(
        &self,
        key_id: Self::KeyId,
        utxo: &Utxo,
        epoch_state: &EpochState,
        public_inputs: LeaderPublic,
        latest_tree: &UtxoTree,
    ) -> Result<(LeaderPrivate, Ed25519Key), PrivateInputsError>;
}

#[async_trait::async_trait]
impl<RuntimeServiceId> KmsAdapter<RuntimeServiceId>
    for KmsServiceApi<PreloadKmsService<RuntimeServiceId>, RuntimeServiceId>
where
    RuntimeServiceId:
        AsServiceId<PreloadKmsService<RuntimeServiceId>> + Debug + Display + Send + Sync + 'static,
{
    type KeyId = KeyId;

    async fn find_lottery_winners(
        &self,
        key_id: Self::KeyId,
        utxos: Arc<[(Utxo, NoteId)]>,
        public_inputs: LeaderPublic,
    ) -> Result<Vec<usize>, DynError> {
        let (output_tx, output_rx) = oneshot::channel();
        self.execute(
            key_id,
            KeyOperators::Zk(Box::new(FindLotteryWinners::new(
                output_tx,
                utxos,
                public_inputs,
            ))),
        )
        .await?;

        Ok(output_rx
            .await
            .map_err(|_| "KMS API did not respond to the lottery winners search")?)
    }

    async fn build_private_inputs_for_winning_utxo_and_slot(
        &self,
        key_id: Self::KeyId,
        utxo: &Utxo,
        epoch_state: &EpochState,
        public_inputs: LeaderPublic,
        latest_tree: &UtxoTree,
    ) -> Result<(LeaderPrivate, Ed25519Key), PrivateInputsError> {
        // clone to send
        let utxo = *utxo;
        let epoch_state = epoch_state.clone();
        let latest_tree = latest_tree.clone();
        let (operator, output_rx, key) =
            operator_for_private_inputs_arguments_for_winning_utxo_and_slot(
                &utxo,
                &epoch_state,
                public_inputs,
                &latest_tree,
            )?;
        self.execute(key_id, KeyOperators::Zk(Box::new(operator)))
            .await
            .map_err(|error| PrivateInputsError::KmsApi(Box::new(error)))?;

        Ok((
            output_rx
                .await
                .map_err(|_| PrivateInputsError::KmsResponse)?,
            key,
        ))
    }
}
