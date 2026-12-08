use lb_api_common::{EraTiming, TimeInfo};
use lb_core::era::{ForkDigest, ForkFingerprint};
use lb_time_service::TimeServiceMessage;

use super::{Error, Handle, request};
use crate::TimeService;

/// The fork digest of the era the time service's clock is in.
pub async fn fork_digest_in_force(handle: &Handle) -> Result<ForkDigest, Error> {
    let era =
        request::<TimeService, _>(handle, |sender| TimeServiceMessage::CurrentSlot { sender })
            .await?
            .era;
    handle
        .fork_digests
        .get(usize::from(era.into_inner()))
        .copied()
        .ok_or_else(|| Error::internal(format!("The deployment has no era {}", era.into_inner())))
}

/// The node's schedule fingerprint: that of the last fork of the deployment,
/// whether or not its era has begun.
///
/// The blocks the node proposes carry it from the first slot of the epoch
/// after the one its leader starts in, and until then the one they carried
/// before, if it differs.
pub fn schedule_fingerprint(handle: &Handle) -> Result<ForkFingerprint, Error> {
    handle
        .fork_digests
        .last()
        .map(ForkDigest::fingerprint)
        .ok_or_else(|| Error::internal("The deployment has no era"))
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
