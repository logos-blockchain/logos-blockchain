use std::num::NonZero;

pub use lb_time::{
    Epoch, Slot,
    era::{Era, EraEntryView, EraSchedule},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpochConfig {
    /// The Stake Distribution Snapshot phase, in finality windows: the slots
    /// the snapshot taken at the start of the epoch has to become final.
    pub epoch_stake_distribution_stabilization: NonZero<u8>,
    /// The Lottery Constants Finalization phase, in finality windows: the slots
    /// the epoch nonce and the inferred total stake have to become final.
    pub epoch_period_nonce_stabilization: NonZero<u8>,
}

impl EpochConfig {
    #[must_use]
    pub const fn epoch_length(&self, finality_window: NonZero<u64>) -> u64 {
        epoch_length(
            self.epoch_stake_distribution_stabilization,
            self.epoch_period_nonce_stabilization,
            finality_window,
        )
    }

    #[must_use]
    pub fn epoch(&self, slot: Slot, finality_window: NonZero<u64>) -> Epoch {
        (u64::from(slot) / self.epoch_length(finality_window))
            .try_into()
            .expect("Epoch should build from a correct configuration")
    }

    #[must_use]
    pub fn starting_slot(&self, epoch: &Epoch, finality_window: NonZero<u64>) -> Slot {
        Slot::from(u64::from(u32::from(*epoch)) * self.epoch_length(finality_window))
    }

    #[must_use]
    pub fn last_slot(&self, epoch: Epoch, finality_window: NonZero<u64>) -> Slot {
        Slot::from(u64::from(epoch.into_inner() + 1) * self.epoch_length(finality_window) - 1)
    }
}

#[must_use]
pub const fn epoch_length(
    epoch_stake_distribution_stabilization: NonZero<u8>,
    epoch_period_nonce_stabilization: NonZero<u8>,
    finality_window: NonZero<u64>,
) -> u64 {
    ((epoch_stake_distribution_stabilization.get() as u64)
        .saturating_add(epoch_period_nonce_stabilization.get() as u64))
    .saturating_mul(finality_window.get())
}
