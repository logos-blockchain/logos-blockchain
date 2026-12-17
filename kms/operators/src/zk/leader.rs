use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
};

use lb_core::{
    mantle::{Utxo, ledger::NoteId},
    proofs::leader_proof::{LeaderPrivate, LeaderPublic, SlotLottery},
};
use lb_groth16::Fr;
use lb_key_management_system_keys::keys::{
    Ed25519PublicKey, ZkKey, errors::KeyError, secured_key::SecureKeyOperator,
};
use lb_log_targets::kms;
use lb_utils::tokio::task::spawn_blocking;
use lb_utxotree::MerklePath;
use rayon::iter::{
    IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _,
};
use tracing::debug;

const LOG_TARGET: &str = kms::operators::ZK_LEADER;

/// The notes of the key that win a slot, as the indices of `utxos` in
/// ascending order.
///
/// The notes are checked in parallel off the KMS loop, which can serve other
/// requests meanwhile: a leader can hold many notes, and checks them all for
/// every slot.
pub struct FindLotteryWinners {
    result_channel: tokio::sync::oneshot::Sender<Vec<usize>>,
    utxos: Arc<[(Utxo, NoteId)]>,
    public_inputs: LeaderPublic,
}

impl Debug for FindLotteryWinners {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "FindLotteryWinners")
    }
}

impl FindLotteryWinners {
    #[must_use]
    pub const fn new(
        result_channel: tokio::sync::oneshot::Sender<Vec<usize>>,
        utxos: Arc<[(Utxo, NoteId)]>,
        public_inputs: LeaderPublic,
    ) -> Self {
        Self {
            result_channel,
            utxos,
            public_inputs,
        }
    }
}

#[async_trait::async_trait]
impl SecureKeyOperator for FindLotteryWinners {
    type Key = ZkKey;
    type Error = KeyError;

    async fn execute(self: Box<Self>, key: &Self::Key) -> Result<(), Self::Error> {
        let Self {
            result_channel,
            utxos,
            public_inputs,
        } = *self;
        let lottery = SlotLottery::new(public_inputs, key.to_public_key(), *key.as_fr());
        spawn_blocking("logos/kms/lottery-blocking", move || {
            let winners = utxos
                .par_iter()
                .enumerate()
                .filter(|(_, (utxo, note_id))| lottery.is_winning(utxo, note_id))
                .map(|(index, _)| index)
                .collect();
            if result_channel.send(winners).is_err() {
                debug!(target: LOG_TARGET, "Failed to send result via channel");
            }
        });
        Ok(())
    }
}

pub struct BuildPrivateInputsWithLeaderKey {
    result_channel: tokio::sync::oneshot::Sender<LeaderPrivate>,
    utxo: Utxo,
    leader_public: LeaderPublic,
    aged_path: MerklePath<Fr>,
    latest_path: MerklePath<Fr>,
    leader_pk: Ed25519PublicKey,
}

impl Debug for BuildPrivateInputsWithLeaderKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "BuildWithLeaderKey")
    }
}

impl BuildPrivateInputsWithLeaderKey {
    #[must_use]
    pub const fn new(
        result_channel: tokio::sync::oneshot::Sender<LeaderPrivate>,
        utxo: Utxo,
        leader_public: LeaderPublic,
        aged_path: MerklePath<Fr>,
        latest_path: MerklePath<Fr>,
        leader_pk: Ed25519PublicKey,
    ) -> Self {
        Self {
            result_channel,
            utxo,
            leader_public,
            aged_path,
            latest_path,
            leader_pk,
        }
    }
}

#[async_trait::async_trait]
impl SecureKeyOperator for BuildPrivateInputsWithLeaderKey {
    type Key = ZkKey;
    type Error = KeyError;

    async fn execute(self: Box<Self>, key: &Self::Key) -> Result<(), Self::Error> {
        let Self {
            result_channel,
            utxo,
            leader_public,
            aged_path,
            latest_path,
            leader_pk,
        } = *self;
        if result_channel
            .send(LeaderPrivate::new(
                leader_public,
                utxo,
                &aged_path,
                &latest_path,
                *key.as_fr(),
                &leader_pk,
            ))
            .is_err()
        {
            debug!(target: LOG_TARGET, "Failed to send result via channel");
        }
        Ok(())
    }
}
