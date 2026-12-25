use core::{
    num::{NonZeroU64, NonZeroU128, NonZeroUsize},
    ops::RangeInclusive,
    time::Duration,
};

use lb_binary_codec::canonical::BinaryEncode;
use lb_blend::primitives::time::RoundCount;
use lb_blend_service::settings::{EraTimingSettings, max_data_message_delay_in_rounds};
use lb_core::blend::{DataMessageQuotas, core_quota};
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
    /// `slots_per_epoch` slots of `slot_duration_in_seconds` each, a block
    /// expected every `slots_per_block` of them, a slot holding a block with
    /// probability `slot_activation_coeff`, and blocks targeting
    /// `target_transactions_per_block` transactions, refusing the first value
    /// found invalid, and gives the values derived from them that only valid
    /// settings have.
    pub(super) fn validate(
        &self,
        slots_per_epoch: NonZeroU64,
        slots_per_block: u64,
        slot_duration_in_seconds: NonZeroU64,
        slot_activation_coeff: NonNegativeU32Ratio,
        target_transactions_per_block: NonZeroU64,
    ) -> Result<DerivedSettings, InvalidDeployment> {
        let rate = self.core.verification_rate_per_second.get();
        ensure!(
            rate <= MAXIMUM_VERIFICATION_RATE,
            "The Blend verification rate, {rate}, must be at most {MAXIMUM_VERIFICATION_RATE}."
        );
        // `r₁ = ⌊(2V/3) / (Φ_CC + 1)⌋`: the messages a core connection may
        // carry in one round, in each direction. Two thirds of the
        // verification rate is what a node at its peering degree reads,
        // divided evenly between the connections it may hold and the edge
        // nodes it serves.
        let readable_per_round = 2 * rate / 3;
        let shares = self.core.target_peering_degree.get().get() + 1;
        let connection_share_per_round = NonZeroUsize::new(readable_per_round / shares)
            .ok_or_else(|| {
                InvalidDeployment::new(
                    "The verification rate must allow at least one message per connection per \
                     round."
                        .to_owned(),
                )
            })?;
        // `r_E = 2V/3 − Φ_CC · r₁`: what the shares leave over, plus `r₁`, so a
        // share of at least one message leaves room for an edge connection
        // too.
        let accepted_edge_connections_per_round = connection_share_per_round
            .checked_add(readable_per_round % shares)
            .expect("r_E is at most 2V/3, which fits a usize.");
        let edge_deadline = self.core.edge_node_send_deadline_in_rounds.get();
        let edge_node_connection_timeout =
            duration_of_slots(slot_duration_in_seconds, edge_deadline).ok_or_else(|| {
                InvalidDeployment::new(format!(
                    "`T_E`, {edge_deadline} rounds of {slot_duration_in_seconds} seconds, \
                     overflows a `u64` number of seconds."
                ))
            })?;
        // Computed now rather than once the era runs.
        let rounds_per_observation_window = self.try_rounds_per_observation_window()?;
        let epoch_transition_period =
            self.try_epoch_transition_period(slots_per_block, slot_duration_in_seconds)?;
        let handshake_deadline = self.core.core_handshake_deadline_in_rounds.get();
        ensure!(
            duration_of_slots(slot_duration_in_seconds, handshake_deadline).is_some(),
            "`T_H`, {handshake_deadline} rounds of {slot_duration_in_seconds} seconds, overflows \
             a `u64` number of seconds."
        );

        let num_blend_layers = self.common.num_blend_layers;
        let data_replication_factor = self.common.data_replication_factor;
        let data_message_quotas = DataMessageQuotas::new(num_blend_layers, data_replication_factor)
            .map_err(|error| {
                InvalidDeployment::new(format!(
                    "The leadership quota of {num_blend_layers} blending operations per message \
                     and a data replication factor of {data_replication_factor} must fit the \
                     `PoQ` circuit: {error}."
                ))
            })?;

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
        self.ensure_connection_traffic_below(
            connection_share_per_round,
            slot_activation_coeff,
            target_transactions_per_block,
        )?;
        Ok(DerivedSettings {
            connection_share_per_round,
            accepted_edge_connections_per_round,
            edge_node_connection_timeout,
            rounds_per_observation_window,
            epoch_transition_period,
            data_message_quotas,
        })
    }

    /// Refuses the settings unless `F₁`, the messages a core connection
    /// carries in a round, is below `connection_share_per_round`, `r₁`:
    ///
    /// `F₁ = (max(F_C·(1 + R_C), F_D·(1 + R_D)) + T·F_D)·β_max`
    ///
    /// `F_D` is `slot_activation_coeff`, as a round lasts a slot, and `T` is
    /// `target_transactions_per_block`. At `r₁` or above, a backlog on a
    /// connection never drains. Both sides are compared times the
    /// denominators of `F_C` and `F_D` (see [`scaled_connection_traffic`]),
    /// and a left side that overflows a `u128` is refused.
    fn ensure_connection_traffic_below(
        &self,
        connection_share_per_round: NonZeroUsize,
        slot_activation_coeff: NonNegativeU32Ratio,
        target_transactions_per_block: NonZeroU64,
    ) -> Result<(), InvalidDeployment> {
        let NonNegativeU32Ratio {
            numerator: cover_numerator,
            denominator: cover_denominator,
        } = self.core.scheduler.cover.message_frequency_per_round.get();
        let NonNegativeU32Ratio {
            numerator: data_numerator,
            denominator: data_denominator,
        } = slot_activation_coeff;
        let cover_replication = self.core.scheduler.cover.replication_factor.get();
        let data_replication = self.common.data_replication_factor;
        let num_blend_layers = self.common.num_blend_layers;
        let (b, q) = (
            NonZeroU128::from(cover_denominator).get(),
            NonZeroU128::from(data_denominator).get(),
        );
        let traffic = scaled_connection_traffic(
            (u128::from(cover_numerator), b),
            (u128::from(data_numerator), q),
            cover_replication as u128,
            data_replication as u128,
            NonZeroU128::from(target_transactions_per_block).get(),
            num_blend_layers.get() as u128,
        );
        // Refusing on overflow is exact. The right side is below `2¹²⁷`,
        // as `r₁ < 2⁶³` and `b, q < 2³²`. Every factor on the left is at
        // least 1, so every partial product is at most the left side, and an
        // overflow means the left side exceeds the right.
        let read_rate = connection_share_per_round.get() as u128 * b * q;
        ensure!(
            traffic.is_some_and(|traffic| traffic < read_rate),
            "A core connection's traffic `F₁ = (max(F_C·(1 + R_C), F_D·(1 + R_D)) + T·F_D)·β_max`, \
             with F_C = {cover_numerator}/{cover_denominator}, R_C = {cover_replication}, F_D = \
             f = {data_numerator}/{data_denominator}, R_D = {data_replication}, T = \
             {target_transactions_per_block} and β_max = {num_blend_layers}, must be below its \
             read rate `r₁ = ⌊(2V/3) / (Φ_CC + 1)⌋ = {connection_share_per_round}`, with V = {} \
             and Φ_CC = {}.",
            self.core.verification_rate_per_second,
            self.core.target_peering_degree.get(),
        );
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
    /// so both sides are whole numbers once multiplied by its denominator.
    /// `Φ_CC` is at least 3, so `Φ_CC − 2` is never zero, and at most 5, so
    /// neither side passes a `u128`. Refused if `W` does not fit a `u64`
    /// number of rounds.
    fn try_rounds_per_observation_window(&self) -> Result<RoundCount, InvalidDeployment> {
        let peering_degree = self.core.target_peering_degree.get().get() as u128;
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
        // Both sides are positive, so `W` is at least one round.
        let rounds = messages.div_ceil(cover_messages_per_round);
        u64::try_from(rounds)
            .ok()
            .and_then(NonZeroU64::new)
            .map(RoundCount::new)
            .ok_or_else(|| {
                InvalidDeployment::new(format!(
                    "`W` must fit in a `u64` number of rounds, not {rounds}."
                ))
            })
    }

    /// The epoch transition period, `T` slots of `slot_duration_in_seconds`
    /// (see [`Self::epoch_transition_slots`]), or why the era cannot run with
    /// it: refused if `T_M`, the rounds a message takes to cross the network,
    /// does not fit a `u64` with a round to spare, or if `T` does not fit a
    /// `u64` number of seconds. As `T` is longer than `T_M`, that bounds the
    /// duration the services give `T_M` too.
    fn try_epoch_transition_period(
        &self,
        slots_per_block: u64,
        slot_duration_in_seconds: NonZeroU64,
    ) -> Result<Duration, InvalidDeployment> {
        // `T_M = β_C · (∆max + η)`, computed exactly here, where the services
        // saturate it.
        let num_blend_layers = self.common.num_blend_layers.get() as u64;
        let maximum_release_delay = self
            .core
            .scheduler
            .delayer
            .maximum_release_delay_in_rounds
            .get();
        let network_absorption = self.common.network_absorption_in_rounds.get();
        ensure!(
            maximum_release_delay
                .checked_add(network_absorption)
                .and_then(|hop| num_blend_layers.checked_mul(hop))
                .and_then(|message_traversal| message_traversal.checked_add(1))
                .is_some(),
            "`T_M = β_C · (∆max + η)`, the rounds a message takes to cross the network, must be \
             below `u64::MAX`, not {num_blend_layers} · ({maximum_release_delay} + \
             {network_absorption})."
        );
        let transition_slots = self.epoch_transition_slots(slots_per_block);
        duration_of_slots(slot_duration_in_seconds, transition_slots).ok_or_else(|| {
            InvalidDeployment::new(format!(
                "The epoch transition period, {transition_slots} slots of \
                 {slot_duration_in_seconds} seconds, overflows a `u64` number of seconds."
            ))
        })
    }

    /// The timing of Blend in an era of `time_deployment` slots and epochs of
    /// `slots_per_epoch` of them, with the values `derived` from these
    /// settings.
    #[must_use]
    pub const fn timing_settings(
        &self,
        derived: &DerivedSettings,
        slots_per_epoch: NonZeroU64,
        time_deployment: &TimeDeploymentSettings,
    ) -> EraTimingSettings {
        EraTimingSettings {
            epoch_transition_period: derived.epoch_transition_period,
            // A round lasts a slot (see [`Self::round_duration`]).
            round_duration_in_seconds: time_deployment.slot_duration_in_seconds,
            rounds_per_observation_window: derived.rounds_per_observation_window,
            network_absorption_in_rounds: self.common.network_absorption_in_rounds,
            core_handshake_deadline_in_rounds: self.core.core_handshake_deadline_in_rounds,
            rounds_per_epoch: self.rounds_per_epoch(slots_per_epoch),
        }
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

    /// The parameters Blend rewards are computed with, by the values `derived`
    /// from these settings.
    #[must_use]
    pub fn rewards_params(
        &self,
        cryptarchia_deployment: &CryptarchiaDeploymentSettings,
        derived: &DerivedSettings,
    ) -> RewardsParameters {
        RewardsParameters {
            activity_threshold_sensitivity: self.core.activity_threshold_sensitivity,
            data_message_quotas: derived.data_message_quotas,
            message_frequency_per_round: self.core.scheduler.cover.message_frequency_per_round,
            cover_replication_factor: self.core.scheduler.cover.replication_factor.get(),
            minimum_network_size: self.common.minimum_network_size.into(),
            num_blend_layers: self.common.num_blend_layers,
            rounds_per_epoch: self.rounds_per_epoch(cryptarchia_deployment.slots_per_epoch()),
        }
    }
}

/// How long `slots` slots of `slot_duration_in_seconds` last, or as many
/// rounds, a round lasting a slot: `None` past a `u64` number of seconds.
fn duration_of_slots(slot_duration_in_seconds: NonZeroU64, slots: u64) -> Option<Duration> {
    slot_duration_in_seconds
        .get()
        .checked_mul(slots)
        .map(Duration::from_secs)
}

/// The values an era runs Blend with that its settings give only once checked:
/// computed when the deployment loads, which refuses an era that cannot run
/// with them.
#[derive(Debug, Clone, Copy)]
pub struct DerivedSettings {
    connection_share_per_round: NonZeroUsize,
    accepted_edge_connections_per_round: NonZeroUsize,
    edge_node_connection_timeout: Duration,
    rounds_per_observation_window: RoundCount,
    epoch_transition_period: Duration,
    data_message_quotas: DataMessageQuotas,
}

impl DerivedSettings {
    /// `r₁ = ⌊(2V/3) / (Φ_CC + 1)⌋`: the messages a core connection may carry
    /// in one round, in each direction.
    #[must_use]
    pub const fn connection_share_per_round(&self) -> NonZeroUsize {
        self.connection_share_per_round
    }

    /// `r_E = 2V/3 − Φ_CC · r₁`: the edge connections a node accepts in a
    /// round.
    #[must_use]
    pub const fn accepted_edge_connections_per_round(&self) -> NonZeroUsize {
        self.accepted_edge_connections_per_round
    }

    /// `Φ_CE^Max`: the value the spec puts on how many edge connections a
    /// node holds at once, `2·r_E`.
    #[must_use]
    pub const fn maximum_concurrent_edge_connections(&self) -> NonZeroUsize {
        self.accepted_edge_connections_per_round
            .checked_mul(NonZeroUsize::new(2).unwrap())
            .expect("The maximum number of concurrent edge connections overflowed `usize`.")
    }

    /// `T_E` as a duration: how long an edge node is given to send its message.
    #[must_use]
    pub const fn edge_node_connection_timeout(&self) -> Duration {
        self.edge_node_connection_timeout
    }

    /// `W`: the rounds of an observation window (see
    /// [`Settings::try_rounds_per_observation_window`]).
    #[must_use]
    pub const fn rounds_per_observation_window(&self) -> RoundCount {
        self.rounds_per_observation_window
    }

    /// How long the epoch transition period lasts (see
    /// [`Settings::epoch_transition_slots`]).
    #[must_use]
    pub const fn epoch_transition_period(&self) -> Duration {
        self.epoch_transition_period
    }

    #[must_use]
    pub const fn data_message_quotas(&self) -> DataMessageQuotas {
        self.data_message_quotas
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
    /// the cover traffic (see
    /// [`DerivedSettings::rounds_per_observation_window`]).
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

/// `β_max · (max(a·(1 + R_C)·q, p·(1 + R_D)·b) + T·p·b)`: `F₁` times `b·q`,
/// with `F_C = a/b` and `F_D = p/q`. `None` on overflow.
fn scaled_connection_traffic(
    (a, b): (u128, u128),
    (p, q): (u128, u128),
    cover_replication: u128,
    data_replication: u128,
    transactions: u128,
    num_blend_layers: u128,
) -> Option<u128> {
    let cover = a
        .checked_mul(cover_replication.checked_add(1)?)?
        .checked_mul(q)?;
    let data = p
        .checked_mul(data_replication.checked_add(1)?)?
        .checked_mul(b)?;
    let transactions = transactions.checked_mul(p)?.checked_mul(b)?;
    cover
        .max(data)
        .checked_add(transactions)?
        .checked_mul(num_blend_layers)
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
                .try_rounds_per_observation_window()
                .unwrap()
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
                .try_rounds_per_observation_window()
                .unwrap()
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
                .try_rounds_per_observation_window()
                .unwrap()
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
                .try_rounds_per_observation_window()
                .unwrap()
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
                .try_rounds_per_observation_window()
                .unwrap()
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
