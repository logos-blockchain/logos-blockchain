use core::{
    num::{NonZeroU64, NonZeroUsize},
    ops::RangeInclusive,
    time::Duration,
};

use lb_binary_codec::canonical::BinaryEncode;
use lb_blend::primitives::time::RoundCount;
use lb_blend_service::settings::{EraTimingSettings, max_data_message_delay_in_rounds};
use lb_core::blend::core_quota;
use lb_ledger::mantle::sdp::rewards::blend::RewardsParameters;
use lb_utils::math::{NonNegativeU32Ratio, PositiveU32Ratio};
use serde::{Deserialize, Serialize};

use super::{
    cryptarchia::Settings as CryptarchiaDeploymentSettings,
    time::Settings as TimeDeploymentSettings,
};
use crate::config::deployment::{InvalidDeployment, ensure};

pub(crate) mod codec;

/// The peering degrees `Φ_CC` the Blend spec allows: below 3, a node opens no
/// connection of its own; above 5, nodes must open more connections than nodes
/// can accept, and dials are refused.
const TARGET_PEERING_DEGREE: RangeInclusive<usize> = 3..=5;

/// The largest verification rate `V` the admission shares can be computed
/// from: they start from `2V`, which must fit a `usize`.
const MAXIMUM_VERIFICATION_RATE: usize = usize::MAX / 2;

/// The fewest core nodes Blend runs on.
const SMALLEST_MINIMUM_NETWORK_SIZE: usize = 2;

/// Deployment-specific Blend settings.
#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct Settings {
    pub common: CommonSettings,
    pub core: CoreSettings,
}

impl Settings {
    /// Checks the settings an era runs Blend with, in epochs of
    /// `slots_per_epoch` slots of `slot_duration`, refusing the first value
    /// found invalid.
    pub(super) fn validate(
        &self,
        slots_per_epoch: u64,
        slot_duration: &Duration,
    ) -> Result<(), InvalidDeployment> {
        let rate = self.core.verification_rate_per_second.get();
        ensure!(
            rate <= MAXIMUM_VERIFICATION_RATE,
            "The Blend verification rate, {rate}, must be at most {MAXIMUM_VERIFICATION_RATE}."
        );
        // Computed now rather than once the era runs. A share `r₁` of at least
        // one message leaves room for an edge connection too:
        // `r_E = 2V/3 − Φ_CC · r₁ ≥ r₁`.
        self.try_connection_share_per_round()?;
        self.try_edge_node_connection_timeout(slot_duration)?;
        // Computed now rather than when an epoch starts, where it would stop
        // every node. The smallest network Blend runs on gives the largest
        // quota.
        let minimum_network_size = NonZeroUsize::from(self.common.minimum_network_size);
        core_quota(
            self.rounds_per_epoch(slots_per_epoch),
            self.core.scheduler.cover.message_frequency_per_round,
            self.common.num_blend_layers,
            self.core.scheduler.cover.replication_factor.get(),
            minimum_network_size,
        )
        .map_err(|error| {
            InvalidDeployment::new(format!(
                "The core quota of a network of {minimum_network_size} nodes must fit the `PoQ` \
                 circuit: {error}."
            ))
        })?;
        Ok(())
    }

    #[must_use]
    pub const fn round_duration(&self, slot_duration: &Duration) -> Duration {
        *slot_duration
    }

    /// The rounds of an epoch of `slots_per_epoch` slots: one per slot, as a
    /// round lasts a slot (see [`Self::round_duration`]).
    #[must_use]
    pub const fn rounds_per_epoch(&self, slots_per_epoch: NonZeroU64) -> RoundCount {
        RoundCount::new(slots_per_epoch)
    }

    /// `W = ⌈M_W / (F_C · (1 + R_C) · β_C)⌉`: the observation window, the
    /// rounds in which a core connection carries `M_W` messages from cover
    /// traffic alone.
    ///
    /// `M_W = λ · (Φ_CC − 1) / (Φ_CC − 2)`, `λ` being
    /// [`CoreSettings::expected_deliveries_per_observation_window`]. A
    /// neighbour sends a node every message but the ones it first received
    /// from that node, so one with the fewest connections, `Φ_CC − 1`, each as
    /// likely to bring a message first, delivers `(Φ_CC − 2) / (Φ_CC − 1)` of
    /// them. Only `W` is rounded, from an exact quotient: `F_C` is a ratio,
    /// so both sides are whole numbers once multiplied by its denominator. The
    /// deployment checks that `Φ_CC` is in 3 to 5 when it loads, so
    /// `Φ_CC − 2` is never zero and neither side passes a `u128`.
    #[must_use]
    pub const fn rounds_per_observation_window(&self) -> NonZeroU128 {
        let peering_degree = self.core.target_peering_degree.get() as u128;
        let cover = &self.core.scheduler.cover;
        let NonNegativeU32Ratio {
            numerator,
            denominator,
        } = cover.message_frequency_per_round.get();
        // `M_W` and the cover messages of a round, `F_C · (1 + R_C) · β_C`,
        // both times the denominator of `F_C`.
        let messages = self.core.expected_deliveries_per_observation_window.get() as u128
            * (peering_degree - 1)
            * u128::from(denominator.get());
        let cover_messages_per_round = (peering_degree - 2)
            * u128::from(numerator)
            * (1 + cover.replication_factor.get() as u128)
            * self.common.num_blend_layers.get() as u128;
        NonZeroU128::new(messages.div_ceil(cover_messages_per_round))
            .expect("A window that carries messages spans at least one round.")
    }

    /// `r₁ = ⌊(2V/3) / (Φ_CC + 1)⌋`: the messages a core connection may carry
    /// in one round, in each direction.
    ///
    /// Two thirds of the verification rate is what a node at its peering degree
    /// reads, divided evenly between the connections it may hold and the edge
    /// nodes it serves.
    #[must_use]
    pub fn connection_share_per_round(&self) -> NonZeroU64 {
        self.try_connection_share_per_round()
            .expect("Checked when the deployment loads.")
    }

    /// [`Self::connection_share_per_round`], or why the era cannot run with it.
    fn try_connection_share_per_round(&self) -> Result<NonZeroU64, InvalidDeployment> {
        let readable_per_round = 2 * u64::from(self.core.verification_rate_per_second.get()) / 3;
        let shares = u64::from(self.core.target_peering_degree.get()) + 1;
        NonZeroU64::new(readable_per_round / shares).ok_or_else(|| {
            InvalidDeployment::new(
                "The verification rate must allow at least one message per connection per round."
                    .to_owned(),
            )
        })
    }

    /// `r_E = 2V/3 − Φ_CC · r₁`: the edge connections a node accepts in a
    /// round.
    #[must_use]
    pub fn accepted_edge_connections_per_round(&self) -> NonZeroU64 {
        let readable_per_round = 2 * u64::from(self.core.verification_rate_per_second.get()) / 3;
        let taken_by_core_connections = u64::from(self.core.target_peering_degree.get())
            * self.connection_share_per_round().get();
        NonZeroU64::new(readable_per_round.saturating_sub(taken_by_core_connections)).expect(
            "The verification rate must leave room for at least one edge connection per round.",
        )
    }

    /// `Φ_CE^Max`: the value the spec puts on how many edge connections a
    /// node holds at once, `2·r_E`.
    #[must_use]
    pub fn maximum_concurrent_edge_connections(&self) -> NonZeroU64 {
        self.accepted_edge_connections_per_round()
            .checked_mul(NonZeroU64::new(2).unwrap())
            .expect("The maximum number of concurrent edge connections overflowed `u64`.")
    }

    #[must_use]
    pub fn edge_node_connection_timeout(&self, slot_duration: &Duration) -> Duration {
        self.try_edge_node_connection_timeout(slot_duration)
            .expect("Checked when the deployment loads.")
    }

    /// [`Self::edge_node_connection_timeout`], or why the era cannot run with
    /// it.
    fn try_edge_node_connection_timeout(
        &self,
        slot_duration: &Duration,
    ) -> Result<Duration, InvalidDeployment> {
        let deadline_in_rounds = self.core.edge_node_send_deadline_in_rounds.get();
        let rounds = u32::try_from(deadline_in_rounds).map_err(|_| {
            InvalidDeployment::new(format!(
                "`T_E` must fit in a `u32` number of rounds, not {deadline_in_rounds}."
            ))
        })?;
        self.round_duration(slot_duration)
            .checked_mul(rounds)
            .ok_or_else(|| {
                InvalidDeployment::new(format!(
                    "The edge connection timeout of {deadline_in_rounds} rounds overflows a \
                     `Duration`."
                ))
            })
    }

    #[must_use]
    pub fn timing_settings(
        &self,
        slots_per_epoch: u64,
        slots_per_block: u64,
        slot_duration: &Duration,
    ) -> EraTimingSettings {
        EraTimingSettings {
            epoch_transition_period: self.epoch_transition(slots_per_block, slot_duration),
            round_duration_in_seconds: self
                .round_duration(slot_duration)
                .as_secs()
                .try_into()
                .expect("Round duration must be greater than `0` seconds."),
            rounds_per_observation_window: self.rounds_per_observation_window(),
            network_absorption_in_rounds: self.common.network_absorption_in_rounds,
            core_handshake_deadline_in_rounds: self.core.core_handshake_deadline_in_rounds,
            rounds_per_epoch: self.rounds_per_epoch(slots_per_epoch),
        }
    }

    /// Duration of the epoch transition period.
    #[must_use]
    pub const fn epoch_transition(
        &self,
        slots_per_block: u64,
        slot_duration: &Duration,
    ) -> Duration {
        Duration::from_secs(slot_duration.as_secs() * self.epoch_transition_slots(slots_per_block))
    }

    /// `T`: the length of the epoch transition period, in slots, a round
    /// lasting one slot.
    ///
    /// Roughly the time it takes to propose a new block, as the Blend spec
    /// sets it, but at least a round longer than the `T_M` rounds a message
    /// takes to cross the network: `T ≥ T_M + T_C`, honest clocks differing by
    /// `T_C`, less than a round. A node whose clock runs ahead still processes
    /// the past epoch's messages that are crossing the network.
    #[must_use]
    pub const fn epoch_transition_slots(&self, slots_per_block: u64) -> u64 {
        let message_traversal = max_data_message_delay_in_rounds(
            self.common.num_blend_layers,
            self.core.scheduler.delayer.maximum_release_delay_in_rounds,
            self.common.network_absorption_in_rounds,
        )
        .get();
        let shortest = message_traversal.saturating_add(1);
        if slots_per_block > shortest {
            slots_per_block
        } else {
            shortest
        }
    }

    #[must_use]
    pub fn rewards_params(
        &self,
        cryptarchia_deployment: &CryptarchiaDeploymentSettings,
        time_deployment: &TimeDeploymentSettings,
    ) -> RewardsParameters {
        RewardsParameters {
            activity_threshold_sensitivity: self.core.activity_threshold_sensitivity,
            data_replication_factor: self.common.data_replication_factor,
            message_frequency_per_round: self.core.scheduler.cover.message_frequency_per_round,
            cover_replication_factor: self.core.scheduler.cover.replication_factor.get(),
            minimum_network_size: self.common.minimum_network_size.into(),
            num_blend_layers: self.common.num_blend_layers,
            rounds_per_epoch: self.rounds_per_epoch(cryptarchia_deployment.slots_per_epoch()),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct CommonSettings {
    /// `ß_c`: expected number of blending operations for each locally generated
    /// message.
    pub num_blend_layers: NonZeroUsize,
    pub minimum_network_size: MinimumNetworkSize,
    /// `η`: the network absorption of one hop, the rounds a message spends
    /// crossing the network between two blend nodes.
    pub network_absorption_in_rounds: RoundCount,
    pub data_replication_factor: usize,
}

/// The fewest core nodes Blend runs on, and pays rewards on: at least 2.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, BinaryEncode)]
#[serde(try_from = "usize", into = "usize")]
pub struct MinimumNetworkSize(NonZeroUsize);

impl MinimumNetworkSize {
    /// `size`, if it is at least 2.
    #[must_use]
    pub const fn new(size: usize) -> Option<Self> {
        match NonZeroUsize::new(size) {
            Some(size) if size.get() >= SMALLEST_MINIMUM_NETWORK_SIZE => Some(Self(size)),
            _ => None,
        }
    }

    #[must_use]
    pub const fn inner(self) -> NonZeroUsize {
        self.0
    }
}

impl TryFrom<usize> for MinimumNetworkSize {
    type Error = String;

    fn try_from(size: usize) -> Result<Self, Self::Error> {
        Self::new(size).ok_or_else(|| {
            format!(
                "The minimum Blend network size, {size}, must be at least \
                 {SMALLEST_MINIMUM_NETWORK_SIZE}."
            )
        })
    }
}

impl From<MinimumNetworkSize> for usize {
    fn from(size: MinimumNetworkSize) -> Self {
        size.0.get()
    }
}

impl From<MinimumNetworkSize> for NonZeroUsize {
    fn from(size: MinimumNetworkSize) -> Self {
        size.0
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, BinaryEncode)]
pub struct CoreSettings {
    pub scheduler: SchedulerSettings,
    pub target_peering_degree: TargetPeeringDegree,
    /// `V`: the messages per second the slowest node the protocol targets can
    /// verify the public header of. Every admission share is sized so that what
    /// a node reads in a round stays within it.
    pub verification_rate_per_second: NonZeroUsize,
    /// `T_E`: the rounds an edge node is given to send its message, counted
    /// from the moment its connection is accepted.
    pub edge_node_send_deadline_in_rounds: RoundCount,
    /// `T_H`: the rounds a handshake with a core node is given to complete,
    /// covering the round trips of the transport handshake and of the
    /// neighbour distinction process.
    pub core_handshake_deadline_in_rounds: RoundCount,
    /// `λ`: the messages a neighbour is expected to deliver to a node in one
    /// observation window, which sizes the window with the peering degree and
    /// the cover traffic (see [`Settings::rounds_per_observation_window`]).
    pub expected_deliveries_per_observation_window: NonZeroUsize,
    pub activity_threshold_sensitivity: usize,
}

/// `Φ_CC`: the peering degree a core node maintains with other core nodes.
///
/// The Blend spec allows 3 to 5: below 3, a node opens no connection of its
/// own; above 5, nodes must open more connections than nodes can accept, and
/// dials are refused.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, BinaryEncode)]
#[serde(try_from = "usize", into = "usize")]
pub struct TargetPeeringDegree(NonZeroUsize);

impl TargetPeeringDegree {
    /// `degree`, if it is in 3 to 5.
    #[must_use]
    pub const fn new(degree: usize) -> Option<Self> {
        match NonZeroUsize::new(degree) {
            Some(degree)
                if degree.get() >= *TARGET_PEERING_DEGREE.start()
                    && degree.get() <= *TARGET_PEERING_DEGREE.end() =>
            {
                Some(Self(degree))
            }
            _ => None,
        }
    }

    #[must_use]
    pub const fn get(self) -> NonZeroUsize {
        self.0
    }
}

impl TryFrom<usize> for TargetPeeringDegree {
    type Error = String;

    fn try_from(degree: usize) -> Result<Self, Self::Error> {
        Self::new(degree).ok_or_else(|| {
            format!("The Blend peering degree, {degree}, must be in {TARGET_PEERING_DEGREE:?}.")
        })
    }
}

impl From<TargetPeeringDegree> for usize {
    fn from(degree: TargetPeeringDegree) -> Self {
        degree.0.get()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, BinaryEncode)]
pub struct SchedulerSettings {
    pub cover: CoverTrafficSettings,
    pub delayer: MessageDelayerSettings,
}

#[derive(Serialize, Deserialize, Clone, Debug, BinaryEncode)]
pub struct CoverTrafficSettings {
    /// `F_c`: frequency at which cover messages are generated per round.
    pub message_frequency_per_round: PositiveU32Ratio,
    /// `R_c`: the redundancy of cover messages. A core node's quota, and so the
    /// cover messages it sends, grow to `1 + R_c` times what `F_c` gives.
    pub replication_factor: CoverReplicationFactor,
}

/// `R_c`: the redundancy of cover messages, which is 0. Nothing in the code
/// currently replicates a cover message, so a factor would only raise the
/// quota.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, BinaryEncode)]
#[serde(try_from = "usize", into = "usize")]
pub struct CoverReplicationFactor(usize);

impl CoverReplicationFactor {
    /// `factor`, if it is 0.
    #[must_use]
    pub const fn new(factor: usize) -> Option<Self> {
        if factor == 0 {
            Some(Self(factor))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for CoverReplicationFactor {
    type Error = String;

    fn try_from(factor: usize) -> Result<Self, Self::Error> {
        Self::new(factor).ok_or_else(|| {
            format!(
                "The cover replication factor, {factor}, must be 0: cover messages are not \
                 replicated."
            )
        })
    }
}

impl From<CoverReplicationFactor> for usize {
    fn from(factor: CoverReplicationFactor) -> Self {
        factor.0
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, BinaryEncode)]
pub struct MessageDelayerSettings {
    /// ∆max: maximal delay time between two release rounds.
    pub maximum_release_delay_in_rounds: RoundCount,
}

#[cfg(test)]
mod tests {
    use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

    use lb_blend::primitives::time::RoundCount;
    use lb_utils::math::PositiveU32Ratio;

    use super::{CoverReplicationFactor, Settings, TargetPeeringDegree};
    use crate::config::DeploymentSettings;

    /// The default deployment's Blend settings, with `λ`, `Φ_CC`, `F_C` and
    /// `β_C` set to the values given, which are all the window depends on.
    fn with_window_inputs(
        expected_deliveries_per_observation_window: usize,
        target_peering_degree: usize,
        (frequency_numerator, frequency_denominator): (u32, u32),
        num_blend_layers: usize,
    ) -> Settings {
        let mut settings = DeploymentSettings::default()
            .genesis_era_parameters()
            .blend
            .clone();
        settings.core.expected_deliveries_per_observation_window =
            NonZeroUsize::new(expected_deliveries_per_observation_window).unwrap();
        settings.core.target_peering_degree =
            TargetPeeringDegree::new(target_peering_degree).unwrap();
        settings.core.scheduler.cover.message_frequency_per_round = PositiveU32Ratio::new(
            frequency_numerator,
            NonZeroU32::new(frequency_denominator).unwrap(),
        )
        .unwrap();
        settings.common.num_blend_layers = NonZeroUsize::new(num_blend_layers).unwrap();
        settings
    }

    /// The spec's 60 deliveries at a peering degree of 4, `F_C = 1` and
    /// `β_C = 3`: 90 messages, in the 30 rounds the window had when the spec
    /// fixed it at 90 messages.
    #[test]
    fn the_window_is_30_rounds_at_the_reference_parameters() {
        assert_eq!(
            with_window_inputs(60, 4, (1, 1), 3)
                .rounds_per_observation_window()
                .get(),
            30
        );
    }

    /// The spec's 60 deliveries at a peering degree of 4 on one blending
    /// layer: the 90 messages take 90 rounds.
    #[test]
    fn the_window_is_90_rounds_at_the_testnet_parameters() {
        assert_eq!(
            with_window_inputs(60, 4, (1, 1), 1)
                .rounds_per_observation_window()
                .get(),
            90
        );
    }

    /// At a peering degree of 3, a neighbour with the fewest connections, two,
    /// delivers half of the messages, so the window carries 120 of them.
    #[test]
    fn the_window_is_40_rounds_at_a_peering_degree_of_3() {
        assert_eq!(
            with_window_inputs(60, 3, (1, 1), 3)
                .rounds_per_observation_window()
                .get(),
            40
        );
    }

    /// At a peering degree of 5, the window carries 80 messages, which take
    /// 26⅔ rounds. A window that falls between two rounds takes the later one,
    /// so a connection still carries at least the messages asked for in it.
    #[test]
    fn a_window_between_two_rounds_rounds_up() {
        assert_eq!(
            with_window_inputs(60, 5, (1, 1), 3)
                .rounds_per_observation_window()
                .get(),
            27
        );
    }

    /// The reference parameters at an `F_C` of 3/10: 90 messages over 0.9 of
    /// them a round take exactly 100 rounds, which a double makes
    /// 100.00000000000001, and its ceiling 101.
    #[test]
    fn the_window_is_counted_exactly() {
        assert_eq!(
            with_window_inputs(60, 4, (3, 10), 3)
                .rounds_per_observation_window()
                .get(),
            100
        );
    }

    /// 3 blending layers holding a message 3 rounds each, and 4 sendings of 2
    /// rounds each, the last the broadcast of its payload, take 17 rounds: a
    /// period of 30 slots covers them, and one of 10 grows to 18.
    #[test]
    fn the_transition_period_outlasts_a_message_traversal_by_a_round() {
        let mut settings = DeploymentSettings::default()
            .genesis_era_parameters()
            .blend
            .clone();
        settings.common.num_blend_layers = NonZeroUsize::new(3).unwrap();
        settings.common.network_absorption_in_rounds = RoundCount::new(NonZeroU64::new(2).unwrap());
        settings
            .core
            .scheduler
            .delayer
            .maximum_release_delay_in_rounds = RoundCount::new(NonZeroU64::new(3).unwrap());

        assert_eq!(settings.epoch_transition_slots(30), 30);
        assert_eq!(settings.epoch_transition_slots(10), 18);
    }

    #[test]
    fn a_cover_replication_factor_does_not_deserialize() {
        let error = serde_yaml::from_str::<CoverReplicationFactor>("1")
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("The cover replication factor, 1, must be 0"),
            "{error}"
        );
    }
}
