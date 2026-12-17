use std::{
    fmt::{Debug, Display},
    sync::Arc,
};

use lb_core::{
    mantle::{Note, Value, notes::NoteCommitment},
    proofs::leader_proof::{LeaderPrivate, LeaderPublic},
};
use lb_key_management_system_service::{
    KMSService,
    api::KmsServiceApi,
    backend::preload::{KeyId, PreloadKMSBackend},
    keys::KeyOperators,
    operators::zk::leader::{BuildPrivateInputsWithLeaderKey, FindLotteryWinners},
};
use lb_pol::PolWalletInputsData;
use overwatch::{DynError, services::AsServiceId};
use tokio::sync::oneshot;

use crate::leadership::PrivateInputsError;

pub type PreloadKmsService<RuntimeServiceId> = KMSService<PreloadKMSBackend, RuntimeServiceId>;

#[async_trait::async_trait]
pub trait KmsAdapter<RuntimeServiceId> {
    type KeyId;

    /// The notes of `key_id` that win the slot of `public_inputs`, as indices
    /// of `notes` in ascending order.
    async fn find_lottery_winners(
        &self,
        key_id: Self::KeyId,
        notes: Arc<[(Note, NoteCommitment)]>,
        public_inputs: LeaderPublic,
    ) -> Result<Vec<usize>, DynError>;

    async fn build_private_inputs(
        &self,
        key_id: Self::KeyId,
        public_inputs: LeaderPublic,
        wallet: PolWalletInputsData,
        reward_value: Value,
    ) -> Result<LeaderPrivate, PrivateInputsError>;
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
        notes: Arc<[(Note, NoteCommitment)]>,
        public_inputs: LeaderPublic,
    ) -> Result<Vec<usize>, DynError> {
        let (output_tx, output_rx) = oneshot::channel();
        Box::pin(self.execute(
            key_id,
            KeyOperators::Zk(Box::new(FindLotteryWinners::new(
                output_tx,
                notes,
                public_inputs,
            ))),
        ))
        .await?;

        Ok(output_rx
            .await
            .map_err(|_| "KMS API did not respond to the lottery winners search")?)
    }

    async fn build_private_inputs(
        &self,
        key_id: Self::KeyId,
        public_inputs: LeaderPublic,
        wallet: PolWalletInputsData,
        reward_value: Value,
    ) -> Result<LeaderPrivate, PrivateInputsError> {
        let (output_tx, output_rx) = oneshot::channel();
        let operator =
            BuildPrivateInputsWithLeaderKey::new(output_tx, public_inputs, wallet, reward_value);
        Box::pin(self.execute(key_id, KeyOperators::Zk(Box::new(operator))))
            .await
            .map_err(|error| PrivateInputsError::KmsApi(Box::new(error)))?;

        output_rx.await.map_err(|_| PrivateInputsError::KmsResponse)
    }
}
