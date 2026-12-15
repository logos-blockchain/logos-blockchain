//! Test-only helpers shared by the crate's tests.

use std::{
    num::{NonZero, NonZeroU64},
    time::Duration,
};

use lb_core::{
    block::{BlockLimits, Proposal},
    era::ForkDigest,
    mantle::gas::{Gas, GasProfile},
};
use lb_time::era::{EraEntriesAfterGenesis, EraSchedule, EraTiming};
use time::OffsetDateTime;

use crate::{PoWEraSettings, service::ServiceEraSchedule};

/// The number of slots in an epoch of the schedules [`era_schedule`] builds.
pub const SLOTS_PER_EPOCH: u64 = 100;

/// The size of a Blend payload body in the eras [`era_schedule`] builds: the
/// largest block proposal of an era that allows four uncles.
pub const PAYLOAD_BODY_SIZE: usize = Proposal::max_encoded_size(BlockLimits {
    max_uncles: 4,
    max_transactions: 1024,
    max_transactions_size: 2 * 1024 * 1024,
});

/// The costs of the deployments' current gas profile.
pub const GAS_PROFILE: GasProfile = GasProfile {
    transfer: Gas::new(10),
    channel_config: Gas::new(24),
    channel_inscribe: Gas::new(26),
    channel_deposit: Gas::new(26),
    channel_withdraw: Gas::new(33),
    sdp_declare: Gas::new(1693),
    sdp_withdraw: Gas::new(0),
    sdp_active: Gas::new(15117),
    claim_pow_reward: Gas::new(1506),
    kilobyte: Gas::new(30),
    note_set: Gas::new(8961),
    proof: Gas::new(4177),
    root: Gas::new(2332),
    buffered: Gas::new(60),
    nullifier: Gas::new(1758),
    commitment: Gas::new(58),
    signature: Gas::new(557),
    user_step: Gas::new(28),
};

/// A schedule with an era per reward window of `reward_windows`, era `i`
/// starting at epoch `i` with the reward window `reward_windows[i]`, rewards
/// enabled.
pub fn era_schedule(reward_windows: &[u64]) -> ServiceEraSchedule {
    let timing = EraTiming {
        slot_duration: Duration::from_secs(1),
        epoch_length: NonZero::new(SLOTS_PER_EPOCH).unwrap(),
    };
    let after_genesis =
        EraEntriesAfterGenesis::try_from_iter((1..reward_windows.len()).map(|first_epoch| {
            let first_epoch = NonZero::new(u32::try_from(first_epoch).unwrap()).unwrap();
            (first_epoch, timing)
        }))
        .unwrap();
    EraSchedule::new(OffsetDateTime::UNIX_EPOCH, timing, after_genesis)
        .unwrap()
        .map(|era| PoWEraSettings {
            slot_window: NonZeroU64::new(reward_windows[usize::from(era.era.into_inner())])
                .unwrap(),
            rewards_enabled: true,
            max_claim_tx_size: PAYLOAD_BODY_SIZE,
            fork_digest: ForkDigest::new([0x11; 32]),
            gas_profile: GAS_PROFILE,
        })
}
