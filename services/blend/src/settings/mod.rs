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
#[must_use]
pub const fn max_data_message_delay_in_rounds(
    num_blend_layers: NonZeroUsize,
    max_blend_delay_in_rounds: RoundCount,
    network_absorption_in_rounds: RoundCount,
) -> RoundCount {
    let blend_node_rounds = network_absorption_in_rounds
        .get()
        .checked_add(max_blend_delay_in_rounds.get())
        .expect("The rounds each blend node adds fit a `u64`.");
    let traversal_rounds = (num_blend_layers.get() as u64)
        .checked_mul(blend_node_rounds)
        .expect("The rounds the blend nodes add fit a `u64`.")
        .checked_add(network_absorption_in_rounds.get())
        .expect("The message traversal time fits a `u64`.");
    RoundCount::new(
        NonZeroU64::new(traversal_rounds)
            .expect("The network absorption makes the message traversal time non-zero."),
    )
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
