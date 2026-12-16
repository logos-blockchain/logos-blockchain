use lb_api_common::{EraTiming, TimeInfo, bodies::chain::ChainForkResponseBody};
use lb_core::era::ForkDigest;
use lb_time_service::TimeServiceMessage;

use super::{Error, Handle, request};
use crate::TimeService;

/// The fork digest of the era the time service's clock is in.
pub async fn fork_digest_in_force(handle: &Handle) -> Result<ForkDigest, Error> {
    Ok(chain_fork(handle).await?.fork_digest)
}

/// The node's forks at the time service's clock.
///
/// The fork digest is that of the era the clock is in. The node's schedule
/// fingerprint is that of the fork of the next era of the deployment, the
/// first that has not begun, or that of the era in force when the deployment
/// holds no later era. The blocks the node proposes carry it, but for the rest
/// of the epoch its leader starts in, when the schedule it reported from before
/// gives another one then.
pub async fn chain_fork(handle: &Handle) -> Result<ChainForkResponseBody, Error> {
    let era =
        request::<TimeService, _>(handle, |sender| TimeServiceMessage::CurrentSlot { sender })
            .await?
            .era;
    let in_force = usize::from(era.into_inner());
    let fork_digest = handle
        .fork_digests
        .get(in_force)
        .copied()
        .ok_or_else(|| Error::internal(format!("The deployment has no era {in_force}")))?;
    let schedule_fingerprint = handle
        .fork_digests
        .get(in_force + 1)
        .copied()
        .unwrap_or(fork_digest)
        .fingerprint();
    Ok(ChainForkResponseBody {
        fork_digest,
        schedule_fingerprint,
    })
}

pub async fn info(handle: &Handle) -> Result<TimeInfo, Error> {
    let info =
        request::<TimeService, _>(handle, |sender| TimeServiceMessage::Info { sender }).await?;
    Ok(TimeInfo {
        genesis_time: info.genesis_time().to_utc(),
        current_slot: u64::from(info.current_slot),
        current_epoch: u32::from(info.current_epoch),
        era_timings: info
            .era_schedules
            .iter()
            .map(|era| {
                (
                    era.first_epoch.into_inner(),
                    EraTiming {
                        slot_duration: era.parameters.slot_duration,
                        slots_per_epoch: era.parameters.epoch_length,
                    },
                )
            })
            .collect(),
    })
}
