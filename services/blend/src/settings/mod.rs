use core::num::{NonZeroU64, NonZeroUsize};

use lb_blend::primitives::time::RoundCount;

mod derived;
pub use self::derived::RuntimeComponents;
mod orchestrator;
pub use self::orchestrator::{EraOrchestratorSettings, OrchestratorSettings};
mod timing;
pub use self::timing::EraTimingSettings;

/// `T_M`: the message traversal time, which is what a sender waits for its
/// payload to appear on the broadcasting channel before treating the message
/// carrying it as lost.
///
/// A message is sent by its sender and by each of the `ß` blend nodes it
/// crosses, the last of which broadcasts its payload to every node. Each
/// sending reaches every node within the network absorption `η`, and each
/// blend node holds the message for at most the maximal blending delay `∆max`:
///
/// `T_M = ß · (η + ∆max) + η`
///
/// # Panics
///
/// If `T_M` does not fit a `u64` (see
/// [`checked_max_data_message_delay_in_rounds`]).
#[must_use]
pub const fn max_data_message_delay_in_rounds(
    num_blend_layers: NonZeroUsize,
    max_blend_delay_in_rounds: RoundCount,
    network_absorption_in_rounds: RoundCount,
) -> RoundCount {
    checked_max_data_message_delay_in_rounds(
        num_blend_layers,
        max_blend_delay_in_rounds,
        network_absorption_in_rounds,
    )
    .expect("The message traversal time fits a `u64`.")
}

/// `T_M` (see [`max_data_message_delay_in_rounds`]), or `None` if it does not
/// fit a `u64`.
#[must_use]
pub const fn checked_max_data_message_delay_in_rounds(
    num_blend_layers: NonZeroUsize,
    max_blend_delay_in_rounds: RoundCount,
    network_absorption_in_rounds: RoundCount,
) -> Option<RoundCount> {
    let Some(rounds_per_blend_node) = network_absorption_in_rounds
        .get()
        .checked_add(max_blend_delay_in_rounds.get())
    else {
        return None;
    };
    let Some(blend_rounds) = (num_blend_layers.get() as u64).checked_mul(rounds_per_blend_node)
    else {
        return None;
    };
    let Some(traversal_rounds) = blend_rounds.checked_add(network_absorption_in_rounds.get())
    else {
        return None;
    };
    let traversal_rounds = NonZeroU64::new(traversal_rounds)
        .expect("The network absorption makes the message traversal time non-zero.");
    Some(RoundCount::new(traversal_rounds))
}

#[cfg(test)]
mod tests {
    use core::num::{NonZeroU64, NonZeroUsize};

    use lb_blend::primitives::time::RoundCount;

    use super::max_data_message_delay_in_rounds;

    /// 3 blend nodes holding a message 3 rounds each, and 4 sendings of 2
    /// rounds each, the last the broadcast of its payload.
    #[test]
    fn the_traversal_time_is_17_rounds_at_the_reference_parameters() {
        assert_eq!(
            max_data_message_delay_in_rounds(
                NonZeroUsize::new(3).unwrap(),
                RoundCount::new(NonZeroU64::new(3).unwrap()),
                RoundCount::new(NonZeroU64::new(2).unwrap()),
            )
            .get(),
            17
        );
    }

    /// 1 blend node holding a message a round, and 2 sendings of 2 rounds
    /// each, the sender's and the broadcast of its payload.
    #[test]
    fn the_traversal_time_is_5_rounds_at_the_testnet_parameters() {
        assert_eq!(
            max_data_message_delay_in_rounds(
                NonZeroUsize::new(1).unwrap(),
                RoundCount::new(NonZeroU64::new(1).unwrap()),
                RoundCount::new(NonZeroU64::new(2).unwrap()),
            )
            .get(),
            5
        );
    }
}
