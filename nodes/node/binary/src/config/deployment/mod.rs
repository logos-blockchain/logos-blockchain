use core::{
    num::{NonZero, NonZeroU128},
    time::Duration,
};
use std::collections::BTreeMap;

use lb_chain_service::TipEra;
use lb_core::{
    block::genesis::GenesisBlock,
    era::{AcceptedForkDigests, EraDigest, ForkDigest},
    header::HeaderId,
    mantle::{
        traits::GenesisTx as _,
        transactions::genesis_tx::{ChainId, GenesisTime},
    },
};
use lb_ledger::{LedgerError, LedgerState, config::BlockRewardsConfig};
use lb_time::{
    Epoch, Slot,
    era::{EpochLength, EraEntriesAfterGenesis, SlotDuration},
};
use lb_utils::{
    math::{NonNegativeU32Ratio, ProperU32Fraction},
    yaml::{OnUnknownKeys, deserialize_embedded_value},
};
use serde::{Deserialize, Serialize};

pub mod era;
use era::GENESIS_EPOCH;
pub use era::{EraDeclarations, EraScheduleError};

use crate::config::{
    cryptarchia::ledger_config_for_era,
    deployment::era::ruleset::{EraRuleset, v1},
    time::check_transition_periods,
};

/// Why a deployment cannot run: an era whose values the node refuses, alone or
/// after the era before it, eras that cannot be resolved, or a change to an
/// era the node has already executed.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct InvalidDeployment(String);

impl InvalidDeployment {
    pub(crate) const fn new(reason: String) -> Self {
        Self(reason)
    }
}

/// Returns an [`InvalidDeployment`] for the reason the remaining arguments
/// format unless `condition` holds: the `assert!` of the deployment's checks.
macro_rules! ensure {
    ($condition:expr, $($reason:tt)+) => {
        if !$condition {
            return Err($crate::config::deployment::InvalidDeployment::new(format!($($reason)+)));
        }
    };
}
pub(crate) use ensure;

/// The main file of the default deployment, which includes each of its eras
/// from its own file.
const SERIALIZED_DEPLOYMENT: &str = include_str!("settings.yaml");
/// The era files the default deployment includes, each keyed by the path its
/// main file includes it by: every `.yaml` file in `era/schedule/`, as the
/// build script lists them.
const SERIALIZED_ERAS: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/serialized_eras.rs"));

type EraSchedule = lb_time::era::EraSchedule<EraDefinition>;

/// An era schedule as its file declares it.
#[derive(Serialize, Deserialize)]
struct EraDefinitions {
    eras: EraDeclarations,
    genesis_block: GenesisBlock,
}

/// Everything that defines a chain: the eras of its schedule, resolved against
/// the genesis block they start from.
///
/// It is read and written as its file declares it, its eras then its genesis
/// block, and the eras are checked and resolved as it is read: loading a
/// schedule that does not resolve, or whose eras cannot run, fails.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(try_from = "EraDefinitions", into = "EraDefinitions")]
pub struct DeploymentSettings {
    eras: EraSchedule,
    genesis_block: GenesisBlock,
}

impl DeploymentSettings {
    /// The deployment whose chain starts from `genesis_block` and runs the eras
    /// `eras` declares, resolved: where each era starts, and its digest and
    /// fork digest.
    ///
    /// # Errors
    ///
    /// If an era's values cannot run, alone or after the era before it, an era
    /// starts beyond the slots or the time this node can represent, or an era
    /// ends within the transition period it opens.
    pub fn new(
        eras: &EraDeclarations,
        genesis_block: GenesisBlock,
    ) -> Result<Self, InvalidDeployment> {
        // Before resolving the eras, which reads their epoch lengths.
        let (genesis_derived, after_genesis_derived) = eras.validate()?;
        let genesis_parameters = genesis_block.genesis_tx().genesis_parameters();
        let (genesis_id, genesis_time, max_supply) = (
            genesis_block.header().id(),
            genesis_parameters.start_time,
            genesis_parameters.max_supply,
        );
        let eras_after_genesis = eras.eras_after_genesis();
        let mut era_digests = Vec::with_capacity(eras_after_genesis.len().strict_add(1));
        let mut accepted_fork_digests = Vec::with_capacity(eras_after_genesis.len().strict_add(1));
        let mut previous_ruleset: Option<EraRuleset> = None;
        // Called in activation order: the fork digest of an era is over the
        // digests of the eras up to it, and an era accepts the fork digests
        // of the eras before it until one refuses the transactions of those.
        let mut definition = |era: usize, first_epoch: Epoch, ruleset: &EraRuleset, derived| {
            // The block rewards of every era follow the supply cap the genesis
            // inscribes and the time the era's blocks take.
            let EraRuleset::V1(parameters) = ruleset;
            let block_rewards = BlockRewardsConfig::new(
                parameters.cryptarchia.block_rewards,
                max_supply,
                parameters.time.slot_duration_in_seconds,
                parameters.cryptarchia.slot_activation_coeff.get(),
            )
            .ok_or_else(|| {
                InvalidDeployment::new(format!(
                    "Era {era}: its block rewards cannot reward the blocks of a chain capped at \
                     {max_supply}, the supply cap of the genesis, under its slot duration and \
                     slot activation coefficient: a derived value does not fit, the scale of \
                     the release's weight rounds down to zero, or a reward overflows an i128."
                ))
            })?;
            let max_adjustment_factor = parameters.cryptarchia.storage_market.max_adjustment_factor;
            if !storage_price_fits(max_supply, max_adjustment_factor) {
                let NonNegativeU32Ratio {
                    numerator,
                    denominator,
                } = max_adjustment_factor.get();
                return Err(InvalidDeployment::new(format!(
                    "Era {era}: its storage price can reach ⌈{max_supply} · (1 + \
                     {numerator}/{denominator})⌉, the supply cap of the genesis times one plus \
                     the maximum adjustment factor, which does not fit a u64."
                )));
            }
            let digest = EraDigest::compute(first_epoch, ruleset);
            era_digests.push(digest);
            let fork_digest = ForkDigest::compute(genesis_id, era_digests.iter().copied());
            if previous_ruleset
                .as_ref()
                .is_some_and(|previous| ruleset.refuses_earlier_transactions(previous))
            {
                accepted_fork_digests.clear();
            }
            accepted_fork_digests.push(fork_digest);
            previous_ruleset = Some(ruleset.clone());
            Ok(EraDefinition {
                ruleset: ruleset.clone(),
                digest,
                fork_digest,
                accepted_fork_digests: AcceptedForkDigests::new(accepted_fork_digests.clone()),
                block_rewards,
                derived,
            })
        };
        let genesis = definition(0, GENESIS_EPOCH, eras.genesis_era(), genesis_derived)?;
        let after_genesis = eras_after_genesis
            .iter()
            .zip(after_genesis_derived)
            .enumerate()
            .map(|(index, ((&first_epoch, ruleset), derived))| {
                definition(
                    index.strict_add(1),
                    Epoch::new(first_epoch.get()),
                    ruleset,
                    derived,
                )
                .map(|definition| (first_epoch, definition))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let after_genesis = EraEntriesAfterGenesis::try_from_iter(after_genesis)
            .expect("The resolved eras are as many as the declared ones.");
        let eras =
            EraSchedule::new(genesis_time.into(), genesis, after_genesis).map_err(|error| {
                InvalidDeployment::new(format!("The eras cannot be resolved: {error}."))
            })?;
        check_transition_periods(&eras)?;
        Ok(Self {
            eras,
            genesis_block,
        })
    }

    /// The eras of this deployment's chain, resolved.
    #[must_use]
    pub const fn era_schedule(&self) -> &EraSchedule {
        &self.eras
    }

    /// The genesis block this deployment's chain starts from.
    #[must_use]
    pub const fn genesis_block(&self) -> &GenesisBlock {
        &self.genesis_block
    }

    /// The ledger state this deployment's chain starts from: its genesis block
    /// applied under the genesis era's parameters, or why the ledger rejects
    /// it.
    pub fn genesis_ledger_state(&self) -> Result<LedgerState, LedgerError<HeaderId>> {
        let config = ledger_config_for_era(self.eras.genesis().parameters)
            .expect("A loaded deployment has a consensus config for each of its eras.");
        LedgerState::from_genesis_tx(self.genesis_block.genesis_tx().clone(), &config)
            .map(|(state, _events)| state)
    }

    /// The chain this deployment targets, read off the genesis inscription.
    #[must_use]
    pub fn chain_id(&self) -> ChainId {
        self.genesis_block
            .genesis_tx()
            .genesis_parameters()
            .chain_id
    }

    /// The fork digest of every era of this deployment, era `n` at position
    /// `n`.
    #[must_use]
    pub fn fork_digests(&self) -> Vec<ForkDigest> {
        self.era_schedule()
            .iter()
            .map(|era| era.parameters.fork_digest)
            .collect()
    }

    /// When this deployment's chain starts, read off the genesis inscription.
    #[must_use]
    pub fn genesis_time(&self) -> GenesisTime {
        self.genesis_block
            .genesis_tx()
            .genesis_parameters()
            .start_time
    }

    /// The ID of the genesis block this deployment's chain starts from.
    #[must_use]
    pub fn genesis_id(&self) -> HeaderId {
        self.genesis_block.header().id()
    }

    /// The fork digest of the era in force by the wall clock, which names the
    /// fork-bound protocols of this deployment's chain now: the genesis era's
    /// before genesis.
    #[must_use]
    pub fn fork_digest_in_force(&self) -> ForkDigest {
        self.eras
            .at_slot(self.slot_now().unwrap_or(Slot::genesis()))
            .parameters
            .fork_digest
    }

    fn slot_now(&self) -> Option<Slot> {
        self.eras.slot_at(time::OffsetDateTime::now_utc())
    }

    /// Checks that this deployment gives the slot of the node's saved tip the
    /// fork digest the tip was applied under.
    ///
    /// # Errors
    ///
    /// If it gives the slot another fork digest: the deployment starts from
    /// another genesis block or changes an era the node has already executed,
    /// so the node would run on state executed under other rules.
    pub fn check_keeps_tip_era(&self, tip_era: TipEra) -> Result<(), InvalidDeployment> {
        let TipEra { slot, fork_digest } = tip_era;
        let scheduled = self.eras.at_slot(slot).parameters.fork_digest;
        ensure!(
            scheduled == fork_digest,
            "The node's tip, at slot {}, was applied under fork {fork_digest}, but this deployment \
             schedules that slot under fork {scheduled}: it starts from another genesis block or \
             changes an era the node has already executed. Run the release the node ran with, or \
             remove the node's state and sync again.",
            slot.into_inner()
        );
        Ok(())
    }

    /// The parameters of the genesis era, in version 1's layout, the only one
    /// there is.
    #[must_use]
    pub const fn genesis_era_parameters(&self) -> &v1::Parameters {
        match &self.eras.genesis().parameters.ruleset {
            EraRuleset::V1(parameters) => parameters,
        }
    }

    /// Changes the parameters of the genesis era with `update`, and resolves
    /// the schedule again, so the digests of every era follow the change.
    ///
    /// # Errors
    ///
    /// If [`Self::new`] does on the changed deployment, leaving this one as it
    /// was.
    pub fn update_genesis_era_parameters<Update>(
        &mut self,
        update: Update,
    ) -> Result<(), InvalidDeployment>
    where
        Update: FnOnce(&mut v1::Parameters),
    {
        let EraDefinitions {
            mut eras,
            genesis_block,
        } = EraDefinitions::from(self.clone());
        let EraRuleset::V1(parameters) = eras.genesis_era_mut();
        update(parameters);
        *self = Self::new(&eras, genesis_block)?;
        Ok(())
    }

    #[must_use]
    pub const fn genesis_blend_round_duration(&self) -> Duration {
        self.genesis_era_parameters().blend_round_duration()
    }
}

impl TryFrom<EraDefinitions> for DeploymentSettings {
    type Error = InvalidDeployment;

    fn try_from(
        EraDefinitions {
            eras,
            genesis_block,
        }: EraDefinitions,
    ) -> Result<Self, Self::Error> {
        Self::new(&eras, genesis_block)
    }
}

/// The eras as the file declares them: each era's ruleset, keyed by the epoch
/// it starts at.
impl From<DeploymentSettings> for EraDefinitions {
    fn from(
        DeploymentSettings {
            eras,
            genesis_block,
        }: DeploymentSettings,
    ) -> Self {
        let declarations = eras
            .iter()
            .map(|era| (era.first_epoch, era.parameters.ruleset.clone()))
            .collect::<BTreeMap<_, _>>();
        Self {
            eras: EraDeclarations::try_from(declarations)
                .expect("A resolved schedule declares its eras from genesis on."),
            genesis_block,
        }
    }
}

/// An era as the node runs it: its ruleset, its digest, and the fork digest in
/// force while it is, which names its protocols.
#[derive(Clone, Debug)]
pub struct EraDefinition {
    pub ruleset: EraRuleset,
    pub digest: EraDigest,
    /// The digest of the eras up to this one, in activation order.
    pub fork_digest: ForkDigest,
    /// The fork digests a transaction may carry in this era.
    pub accepted_fork_digests: AcceptedForkDigests,
    /// The block rewards of the era, on the supply cap of the genesis.
    pub block_rewards: BlockRewardsConfig,
    /// The values derived from its ruleset when the deployment loaded.
    pub derived: v1::DerivedParameters,
}

impl SlotDuration for EraDefinition {
    fn slot_duration(&self) -> Duration {
        self.ruleset.slot_duration()
    }
}

impl EpochLength for EraDefinition {
    fn epoch_length(&self) -> NonZero<u64> {
        self.ruleset.epoch_length()
    }
}

impl Default for DeploymentSettings {
    fn default() -> Self {
        deserialize_embedded_value(SERIALIZED_DEPLOYMENT, SERIALIZED_ERAS, OnUnknownKeys::Fail)
            .expect("Default deployment settings must be valid.")
    }
}

/// Whether the storage price fits the `u64` it is kept in. It never exceeds
/// `⌈S_cap · (1 + α)⌉`, with `S_cap` the supply cap and `α` the maximum
/// adjustment factor ([Storage Markets]): a transaction paid at least the
/// price out of a balance of at most `S_cap`, and one update raises the price
/// by at most `1 + α`, rounded up.
///
/// [Storage Markets]: https://lip.logos.co/blockchain/raw/storage-markets.html
fn storage_price_fits(max_supply: u64, max_adjustment_factor: ProperU32Fraction) -> bool {
    let NonNegativeU32Ratio {
        numerator,
        denominator,
    } = max_adjustment_factor.get();
    let denominator = NonZeroU128::from(denominator).get();
    // A `u64` times `α_den + α_num`, below 2^33, fits a `u128`.
    let bound = u128::from(max_supply)
        .strict_mul(denominator.strict_add(u128::from(numerator)))
        .div_ceil(denominator);
    bound <= u128::from(u64::MAX)
}

#[cfg(test)]
mod tests {
    use core::num::NonZero;
    use std::collections::{BTreeMap, BTreeSet};

    use lb_chain_service::TipEra;
    use lb_core::era::{AcceptedForkDigests, ForkDigest};
    use lb_time::{Epoch, Era, Slot, era::EpochLength as _};
    use lb_utils::{
        math::{NonNegativeU32Ratio, ProperU32Fraction},
        yaml::INCLUDE_TAG,
    };
    use serde_yaml::Value;

    use super::{
        EraDeclarations, EraDefinitions, InvalidDeployment, SERIALIZED_DEPLOYMENT, SERIALIZED_ERAS,
    };
    use crate::config::{
        DeploymentSettings,
        deployment::era::ruleset::{
            EraRuleset,
            v1::{self, cryptarchia::EpochConfig},
        },
    };

    /// The default deployment's genesis block, starting `eras`, each keyed by
    /// its first epoch.
    fn deployment(
        eras: impl IntoIterator<Item = (u32, EraRuleset)>,
    ) -> Result<DeploymentSettings, InvalidDeployment> {
        let EraDefinitions { genesis_block, .. } = DeploymentSettings::default().into();
        let eras = EraDeclarations::try_from(
            eras.into_iter()
                .map(|(first_epoch, ruleset)| (Epoch::new(first_epoch), ruleset))
                .collect::<BTreeMap<_, _>>(),
        )
        .unwrap();
        DeploymentSettings::new(&eras, genesis_block)
    }

    /// The default deployment's genesis era, changed by `change`.
    fn ruleset(change: impl FnOnce(&mut v1::Parameters)) -> EraRuleset {
        let mut parameters = DeploymentSettings::default()
            .genesis_era_parameters()
            .clone();
        change(&mut parameters);
        EraRuleset::V1(parameters)
    }

    /// The default deployment, with a second era from epoch 10 that runs the
    /// genesis era's ruleset.
    fn two_eras() -> DeploymentSettings {
        let genesis = ruleset(|_| ());
        deployment([(0, genesis.clone()), (10, genesis)]).unwrap()
    }

    /// A genesis era at f = 1/20, whose transition period lasts ⌊1/f⌋ = 20 of
    /// its one-second slots, then two eras of 12-slot epochs (3 phases of
    /// ⌊k/f⌋ = 4 slots), from epoch 10 and from `third_era_epoch`.
    fn eras_after_a_transition_period(
        third_era_epoch: u32,
    ) -> Result<DeploymentSettings, InvalidDeployment> {
        let genesis = ruleset(|parameters| {
            parameters.cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(1, NonZero::new(20).unwrap())
                    .try_into()
                    .unwrap();
        });
        let short_epochs = ruleset(|parameters| {
            let cryptarchia = &mut parameters.cryptarchia;
            cryptarchia.security_param = NonZero::new(2).unwrap();
            cryptarchia.slot_activation_coeff =
                NonNegativeU32Ratio::new(1, NonZero::new(2).unwrap())
                    .try_into()
                    .unwrap();
            cryptarchia.uncle_reference_window_in_block = 1;
            cryptarchia.epoch_config = EpochConfig {
                epoch_stake_distribution_stabilization: NonZero::new(1).unwrap(),
                epoch_period_nonce_buffer: NonZero::new(1).unwrap(),
                epoch_period_nonce_stabilization: NonZero::new(1).unwrap(),
            };
        });
        deployment([
            (0, genesis),
            (10, short_epochs.clone()),
            (third_era_epoch, short_epochs),
        ])
    }

    #[test]
    fn default_initialization() {
        drop(DeploymentSettings::default());
    }

    // The block must satisfy the ledger, the supply rule of Mantle Ledger
    // Initialization included, or the node refuses to start.
    #[test]
    fn the_ledger_accepts_the_default_genesis_block() {
        DeploymentSettings::default()
            .genesis_ledger_state()
            .expect("the ledger accepts the default genesis block");
    }

    #[test]
    fn the_default_deployment_includes_each_era_file_by_its_era_number() {
        let main: Value = serde_yaml::from_str(SERIALIZED_DEPLOYMENT).unwrap();
        let mut includes_by_first_epoch: Vec<(u64, &str)> = main["eras"]
            .as_mapping()
            .unwrap()
            .iter()
            .map(|(first_epoch, era)| match era {
                Value::Tagged(include) if include.tag == INCLUDE_TAG => (
                    first_epoch.as_u64().unwrap(),
                    include.value.as_str().unwrap(),
                ),
                other => panic!("each era is included from its own file, not {other:?}"),
            })
            .collect();
        includes_by_first_epoch.sort_unstable();
        let included: Vec<&str> = includes_by_first_epoch
            .into_iter()
            .map(|(_, path)| path)
            .collect();

        // Eras are numbered in the order they start.
        let era_files: Vec<String> = (0..included.len())
            .map(|era_number| format!("era/schedule/{era_number}.yaml"))
            .collect();
        assert_eq!(included, era_files);
        // The build script embeds every era file in the directory.
        let embedded: BTreeSet<&str> = SERIALIZED_ERAS.iter().map(|(path, _)| *path).collect();
        assert_eq!(embedded, included.into_iter().collect());
    }

    #[test]
    fn serialize_deserialize_yaml() {
        let settings = DeploymentSettings::default();
        let as_str = serde_yaml::to_string(&settings).unwrap();
        let _recovered: DeploymentSettings = serde_yaml::from_str(&as_str).unwrap();
    }

    /// Why the default deployment fails to load once the field at `path` of
    /// its genesis era holds `value`.
    fn refusal_with_genesis_field(path: &[&str], value: impl Into<Value>) -> String {
        let mut deployment = serde_yaml::to_value(DeploymentSettings::default()).unwrap();
        let field = path
            .iter()
            .copied()
            .fold(&mut deployment["eras"][0], |field, key| {
                field.get_mut(key).unwrap()
            });
        *field = value.into();
        serde_yaml::from_value::<DeploymentSettings>(deployment)
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_deployment_with_a_blend_base_difficulty_below_2_to_the_16_fails_to_load() {
        let reason = refusal_with_genesis_field(
            &["cryptarchia", "pow_config", "blend", "base_difficulty"],
            238u32,
        );
        assert!(
            reason.contains("The Blend PoW base difficulty `BLEND_DIFFICULTY_BASE`, p/2^238"),
            "{reason}"
        );
    }

    /// At a learning rate of 1, one epoch without blocks takes the estimate of
    /// the total stake to its minimum.
    #[test]
    fn a_deployment_with_a_learning_rate_of_1_fails_to_load() {
        let reason = refusal_with_genesis_field(
            &["cryptarchia", "learning_rate"],
            serde_yaml::to_value(NonNegativeU32Ratio::new(1, NonZero::new(1).unwrap())).unwrap(),
        );
        assert!(
            reason.contains("1/1 must lie strictly between 0 and 1."),
            "{reason}"
        );
    }

    #[test]
    fn a_deployment_with_an_ema_smoothing_factor_at_its_precision_fails_to_load() {
        let reason = refusal_with_genesis_field(
            &[
                "cryptarchia",
                "pow_config",
                "reward",
                "ema_smoothing_factor",
            ],
            10u64,
        );
        assert!(
            reason.contains("EMA smoothing factor (10) must be below EMA smoothing precision (10)"),
            "{reason}"
        );
    }

    #[test]
    fn a_deployment_with_a_reward_target_cap_at_most_its_floor_fails_to_load() {
        // A cap of p/2^251 = 6, below the floor of ⌈9/(10 − 9)⌉ = 9.
        let reason = refusal_with_genesis_field(
            &["cryptarchia", "pow_config", "reward", "minimum_difficulty"],
            251u32,
        );
        assert!(
            reason
                .contains("reward target cap (p/2^251) must be above the reward target floor (9)"),
            "{reason}"
        );
    }

    /// `C · β_max > 0` of the Blend core quota: without cover messages, `C` is
    /// 0.
    #[test]
    fn a_deployment_without_cover_messages_fails_to_load() {
        let reason = refusal_with_genesis_field(
            &[
                "blend",
                "core",
                "scheduler",
                "cover",
                "message_frequency_per_round",
                "numerator",
            ],
            0u32,
        );
        assert!(reason.contains("0/1 must lie above 0."), "{reason}");
    }

    #[test]
    fn a_later_era_with_a_blend_damping_denominator_above_4_is_refused() {
        let later = ruleset(|parameters| {
            let blend = &mut parameters.cryptarchia.pow_config.blend;
            blend.damping_num = NonZero::new(1).unwrap();
            blend.damping_den_offset = 4;
        });
        let reason = deployment([(0, ruleset(|_| ())), (10, later)])
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("Era 1: The Blend PoW damping denominator `BLEND_DAMPING_DEN`, 1 + 4"),
            "{reason}"
        );
    }

    /// With the default supply cap of 10^19, the storage price fits a `u64`
    /// up to `α` = 0.8446…
    #[test]
    fn a_later_era_whose_storage_price_can_pass_a_u64_is_refused() {
        let with_alpha = |numerator| {
            ruleset(|parameters| {
                parameters.cryptarchia.storage_market.max_adjustment_factor =
                    ProperU32Fraction::new(numerator, NonZero::new(100).unwrap()).unwrap();
            })
        };
        assert!(deployment([(0, ruleset(|_| ())), (10, with_alpha(84))]).is_ok());

        let reason = deployment([(0, ruleset(|_| ())), (10, with_alpha(85))])
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("Era 1: its storage price can reach")
                && reason.contains("10000000000000000000")
                && reason.contains("(1 + 85/100)"),
            "{reason}"
        );
    }

    #[test]
    fn every_era_survives_a_round_trip_through_yaml() {
        // Not pinned to values: the default deployment changes at every
        // genesis ceremony. What must hold is that the digests depend only on
        // the settings, not on how they were loaded.
        let settings = two_eras();
        let recovered: DeploymentSettings =
            serde_yaml::from_str(&serde_yaml::to_string(&settings).unwrap()).unwrap();
        let fork_digests = |settings: &DeploymentSettings| {
            settings
                .era_schedule()
                .iter()
                .map(|era| era.parameters.fork_digest)
                .collect::<Vec<_>>()
        };
        assert_eq!(fork_digests(&settings).len(), 2);
        assert_eq!(fork_digests(&recovered), fork_digests(&settings));
    }

    #[test]
    fn each_era_has_the_fork_digest_of_the_eras_up_to_it() {
        let settings = two_eras();
        let schedule = settings.era_schedule();
        let (genesis, second) = (schedule.genesis(), schedule.get(Era::new(1)).unwrap());

        assert_eq!(second.first_epoch, Epoch::new(10));
        // A later era leaves the fork digests of the eras before it unchanged.
        assert_eq!(
            genesis.parameters.fork_digest,
            DeploymentSettings::default()
                .era_schedule()
                .genesis()
                .parameters
                .fork_digest
        );
        assert_eq!(
            second.parameters.fork_digest,
            ForkDigest::compute(
                settings.genesis_id(),
                [genesis.parameters.digest, second.parameters.digest].into_iter()
            )
        );
    }

    #[test]
    fn an_era_that_outlasts_the_transition_period_it_opens_is_accepted() {
        // Era 1 lasts 24 slots.
        drop(eras_after_a_transition_period(12).unwrap());
    }

    #[test]
    fn an_era_that_ends_within_the_transition_period_it_opens_is_refused() {
        let reason = eras_after_a_transition_period(11).unwrap_err().to_string();
        assert!(
            reason.contains("Era 1 lasts 12 slots, not more than the 20 slots"),
            "{reason}"
        );
    }

    #[test]
    fn a_deployment_that_appends_an_era_keeps_the_era_of_the_tip() {
        let default = DeploymentSettings::default();
        let genesis_era = default.era_schedule().genesis();
        // In epoch 5, which both deployments give to the genesis era.
        let tip_era = TipEra {
            slot: Slot::new(5 * genesis_era.parameters.epoch_length().get()),
            fork_digest: genesis_era.parameters.fork_digest,
        };
        two_eras().check_keeps_tip_era(tip_era).unwrap();
    }

    #[test]
    fn a_deployment_that_changes_the_era_of_the_tip_is_refused() {
        let two_eras = two_eras();
        let era_1 = two_eras.era_schedule().get(Era::new(1)).unwrap();
        // A tip in era 1, a slot the default deployment gives to the genesis
        // era.
        let tip_era = TipEra {
            slot: era_1.first_slot,
            fork_digest: era_1.parameters.fork_digest,
        };
        let reason = DeploymentSettings::default()
            .check_keeps_tip_era(tip_era)
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("changes an era the node has already executed"),
            "{reason}"
        );
    }

    #[test]
    fn an_era_accepts_the_fork_digests_of_the_eras_before_it() {
        let two_eras = two_eras();
        let genesis_era = two_eras.era_schedule().genesis().parameters;
        let era_1 = two_eras.era_schedule().get(Era::new(1)).unwrap().parameters;

        assert_eq!(
            genesis_era.accepted_fork_digests,
            AcceptedForkDigests::new(vec![genesis_era.fork_digest])
        );
        assert_eq!(
            era_1.accepted_fork_digests,
            AcceptedForkDigests::new(vec![genesis_era.fork_digest, era_1.fork_digest])
        );
    }

    #[test]
    fn the_fork_digest_commits_to_the_era_parameters() {
        let settings = DeploymentSettings::default();
        let mut changed = settings.clone();
        changed
            .update_genesis_era_parameters(|parameters| {
                parameters.cryptarchia.pow_config.blend.damping_den_offset += 1;
            })
            .unwrap();
        let genesis_fork_digest = |settings: &DeploymentSettings| {
            settings.era_schedule().genesis().parameters.fork_digest
        };
        assert_ne!(
            genesis_fork_digest(&changed),
            genesis_fork_digest(&settings)
        );
    }
}
