pub mod rewards;
#[cfg(test)]
pub(crate) mod test_utils;

use std::{collections::HashMap, ops::RangeInclusive};

use lb_blend_message::crypto::proofs::RealProofsVerifier;
use lb_core::{
    block::BlockNumber,
    events::{HeaderEvent, TxEvent},
    mantle::{
        Value,
        ledger::{
            Declarations, ProviderIndex,
            verification_mode::{GenesisMode, StandardMode},
        },
        note_set::NoteSets,
        notes::Note,
        ops::{
            SignedOperation,
            channel::withdraw::PendingWithdrawals,
            sdp::{
                SDPActiveExecutionContext, SDPActiveOp, SDPDeclareExecutionContext, SDPDeclareOp,
                SDPWithdrawExecutionContext, SDPWithdrawOp, SdpError,
                declare::SDPDeclareGenesisValidationContext,
            },
        },
        transactions::states::{Preverified, Verified},
    },
    sdp::{
        ActivityMetadata, Declaration, DeclarationId, MinStake, ProviderId, ServiceParameters,
        ServiceType,
    },
};
use lb_cryptarchia_engine::{Epoch, Slot};
use lb_log_targets::{diagnostic::BLEND_REACHABILITY, ledger};
use rewards::{Error as RewardsError, Rewards};
use tracing::debug;

use crate::{EpochState, mantle::sdp::rewards::blend};

const LOG_TARGET: &str = ledger::mantle::SDP;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
enum Service {
    BlendNetwork(ServiceState<blend::Rewards<RealProofsVerifier>>),
}

impl Service {
    fn try_apply_header(
        self,
        last_epoch_state: &EpochState,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
        config: ServiceParameters,
        last_rewards_params: &ServiceRewardsParameters,
        rewards_params: &ServiceRewardsParameters,
    ) -> (Self, Vec<Note>, Vec<HeaderEvent>) {
        match self {
            Self::BlendNetwork(state) => {
                let (new_state, reward_notes, events) = state.try_apply_header(
                    last_epoch_state,
                    epoch_state,
                    epoch_slots,
                    config,
                    &last_rewards_params.blend,
                    &rewards_params.blend,
                );
                (Self::BlendNetwork(new_state), reward_notes, events)
            }
        }
    }

    fn pending_income(&self) -> Value {
        match self {
            Self::BlendNetwork(state) => state.rewards.pending_income(),
        }
    }

    fn contains(&self, declaration_id: &DeclarationId) -> bool {
        match self {
            Self::BlendNetwork(state) => state.contains(declaration_id),
        }
    }

    const fn declarations(&self) -> &Declarations {
        match self {
            Self::BlendNetwork(state) => &state.declarations,
        }
    }

    const fn provider_index(&self) -> &ProviderIndex {
        match self {
            Self::BlendNetwork(state) => &state.provider_index,
        }
    }

    fn declarations_clone(&self) -> Declarations {
        match self {
            Self::BlendNetwork(state) => state.declarations.clone(),
        }
    }

    fn update_declarations(&mut self, declarations: Declarations) {
        match self {
            Self::BlendNetwork(state) => state.declarations = declarations,
        }
    }

    fn update_declaration_registry(
        &mut self,
        declarations: Declarations,
        provider_index: ProviderIndex,
    ) {
        match self {
            Self::BlendNetwork(state) => {
                state.declarations = declarations;
                state.provider_index = provider_index;
            }
        }
    }

    fn update_rewards(
        &mut self,
        provider_id: ProviderId,
        metadata: &ActivityMetadata,
    ) -> Result<(), Error> {
        match self {
            Self::BlendNetwork(state) => {
                state.rewards = state.rewards.update_active(provider_id, metadata)?;
                Ok(())
            }
        }
    }

    fn with_genesis_rewards(
        self,
        rewards_params: &ServiceRewardsParameters,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
    ) -> Self {
        match self {
            Self::BlendNetwork(mut state) => {
                state.rewards =
                    blend::Rewards::new(&rewards_params.blend, epoch_state, epoch_slots);
                Self::BlendNetwork(state)
            }
        }
    }

    /// Checks the activity [`Self::update_rewards`] would record, by running
    /// it and dropping the state it moves to.
    fn check_activity(
        &self,
        provider_id: ProviderId,
        metadata: &ActivityMetadata,
    ) -> Result<(), RewardsError> {
        match self {
            Self::BlendNetwork(state) => {
                state.rewards.update_active(provider_id, metadata).map(drop)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Config {
    pub service_params: std::sync::Arc<HashMap<ServiceType, ServiceParameters>>,
    pub service_rewards_params: ServiceRewardsParameters,
    pub min_stake: MinStake,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServiceRewardsParameters {
    pub blend: blend::RewardsParameters,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum Error {
    #[error("Sdp declaration id not found: {0:?}")]
    DeclarationNotFound(DeclarationId),
    #[error("Note is still in use by the service")]
    WithdrawalWhileUsedInService,
    #[error("Service not found: {0:?}")]
    ServiceNotFound(ServiceType),
    #[error("Duplicate sdp declaration id: {0:?}")]
    DuplicateDeclaration(DeclarationId),
    #[error("Epoch parameters for {0:?} not found")]
    EpochParamsNotFound(ServiceType),
    #[error("Service parameters are missing for {0:?}")]
    ServiceParamsNotFound(ServiceType),
    #[error("Can't update genesis state during different block number")]
    NotGenesisBlock,
    #[error("Time travel detected, current: {current:?}, incoming: {incoming:?}")]
    TimeTravel {
        current: BlockNumber,
        incoming: BlockNumber,
    },
    #[error("Invalid signature")]
    InvalidSignature,
    #[error("Invalid proof")]
    InvalidProof,
    #[error("Error while computing rewards: {0:?}")]
    RewardsError(#[from] RewardsError),
    #[error(transparent)]
    SdpOp(#[from] SdpError),
    #[error("Invalid deferral")]
    InvalidDeferral,
}

impl Error {
    #[must_use]
    pub const fn is_store_failure(&self) -> bool {
        match self {
            Self::SdpOp(err) => err.is_store_failure(),
            Self::DeclarationNotFound(_)
            | Self::WithdrawalWhileUsedInService
            | Self::ServiceNotFound(_)
            | Self::DuplicateDeclaration(_)
            | Self::EpochParamsNotFound(_)
            | Self::ServiceParamsNotFound(_)
            | Self::NotGenesisBlock
            | Self::TimeTravel { .. }
            | Self::InvalidSignature
            | Self::InvalidProof
            | Self::RewardsError(_)
            | Self::InvalidDeferral => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ServiceState<R> {
    service_type: ServiceType,
    /// Declarations accumulated until the current block.
    declarations: Declarations,
    /// Per-service index for provider uniqueness checks.
    provider_index: ProviderIndex,
    /// Rewards calculation and tracking for this service
    pub rewards: R,
}

impl<R: Rewards> ServiceState<R> {
    fn try_apply_header(
        mut self,
        last_epoch_state: &EpochState,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
        service_params: ServiceParameters,
        last_rewards_params: &R::Params,
        rewards_params: &R::Params,
    ) -> (Self, Vec<Note>, Vec<HeaderEvent>) {
        let mut reward_notes = Vec::new();
        let mut events = Vec::new();

        if last_epoch_state.epoch() < epoch_state.epoch() {
            // Update and distribute rewards
            (self.rewards, reward_notes) = self.rewards.update_epoch(
                last_epoch_state,
                epoch_state,
                epoch_slots,
                &service_params,
                last_rewards_params,
                rewards_params,
            );
            events.extend(reward_notes.iter().map(|note| {
                debug!(
                    target: LOG_TARGET,
                    service_type = ?self.service_type,
                    ?note,
                    old_epoch = %last_epoch_state.epoch,
                    new_epoch = %epoch_state.epoch,
                    "SDP reward distributed",
                );
                HeaderEvent::SdpRewardDistributed {
                    service_type: self.service_type,
                    note: *note,
                }
            }));

            // Remove the withdrawn declarations; the outputs of their
            // withdrawals are released through the pending
            // withdrawals.
            events.extend(self.remove_withdrawn_declarations(epoch_state.epoch()));
        }

        (self, reward_notes, events)
    }

    /// For every withdrawn declaration whose `withdraw_at + 1` epoch has been
    /// reached, release its index and remove it.
    fn remove_withdrawn_declarations(&mut self, epoch: Epoch) -> Vec<HeaderEvent> {
        let removed: Vec<DeclarationId> = self
            .declarations
            .iter()
            .filter(|(_, declaration)| {
                declaration
                    .withdraw_at
                    .is_some_and(|withdraw_at| withdraw_at < epoch)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &removed {
            let provider_id = self
                .declarations
                .get(id)
                .expect("a released declaration is registered")
                .provider_id;
            self.provider_index.remove_mut(&provider_id);
            self.declarations.remove_mut(id);
        }
        removed
            .into_iter()
            .map(|declaration_id| HeaderEvent::SdpDeclarationRemoved {
                service_type: self.service_type,
                declaration_id,
            })
            .collect()
    }

    fn add_income(&mut self, income: Value) {
        self.rewards = self.rewards.add_income(income);
    }

    fn contains(&self, declaration_id: &DeclarationId) -> bool {
        self.declarations.contains_key(declaration_id)
    }
}

/// Returns true if the declaration is active at `current_epoch`:
/// an activity message has been accepted within `inactivity_period` epochs,
/// and its withdrawal (if any) has not yet taken effect.
fn is_active(declaration: &Declaration, current_epoch: Epoch, config: ServiceParameters) -> bool {
    declaration
        .active
        .strict_add(config.inactivity_period.into_inner())
        >= current_epoch
        && declaration
            .withdraw_at
            .is_none_or(|withdraw_at| withdraw_at > current_epoch)
}

/// A SDP state of the mantle ledger
///
/// NOTE: Most collection fields in this struct should use `rpds`
/// since we keep a copy of this state for each block.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SdpLedger {
    services: rpds::HashTrieMapSync<ServiceType, Service>,
    // The epoch when this ledger was created
    epoch: Epoch,
}

impl SdpLedger {
    // The epoch of the state this ledger was last updated to.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub fn new(epoch: Epoch) -> Self {
        Self {
            services: rpds::HashTrieMapSync::new_sync(),
            epoch,
        }
    }

    pub fn from_genesis(
        config: &Config,
        mut note_sets: NoteSets,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
        declarations: impl IntoIterator<Item = SignedOperation<SDPDeclareOp, Preverified, GenesisMode>>,
    ) -> Result<(Self, NoteSets, Vec<TxEvent>), Error> {
        let mut sdp = Self::new(epoch_state.epoch()).with_blend_service(
            &config.service_rewards_params.blend,
            epoch_state,
            epoch_slots,
        );

        let mut all_events = Vec::new();
        for declaration in declarations {
            let service_state = {
                let operation = declaration.operation();
                sdp.services
                    .get(&operation.service_type)
                    .ok_or(Error::ServiceNotFound(operation.service_type))?
            };

            let verified_declaration = declaration
                .into_verified(&SDPDeclareGenesisValidationContext {
                    declarations: service_state.declarations(),
                    provider_index: service_state.provider_index(),
                    min_stake: &config.min_stake,
                })
                .map_err(|(_signed_operation, error)| error)?;

            let (result, result_note_sets, events) =
                sdp.try_apply_genesis_sdp_declaration(note_sets, verified_declaration, config)?;
            sdp = result;
            note_sets = result_note_sets;
            all_events.extend(events);
        }

        Ok((sdp, note_sets, all_events))
    }

    #[must_use]
    pub fn with_blend_service(
        mut self,
        rewards_settings: &blend::RewardsParameters,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
    ) -> Self {
        assert_eq!(
            epoch_state.epoch, self.epoch,
            "TODO: refactor to remove this assertion"
        );
        let service = Service::BlendNetwork(Self::new_service_state(
            ServiceType::BlendNetwork,
            blend::Rewards::new(rewards_settings, epoch_state, epoch_slots),
        ));
        self.services = self.services.insert(ServiceType::BlendNetwork, service);
        self
    }

    #[must_use]
    pub fn with_genesis_epoch_state(
        mut self,
        rewards_params: &ServiceRewardsParameters,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
    ) -> Self {
        // The declarations run before the genesis epoch state is final; no
        // income exists at genesis, so the reward state is rebuilt from
        // the final one.
        self.services = self
            .services
            .iter()
            .map(|(service_type, service)| {
                (
                    *service_type,
                    service
                        .clone()
                        .with_genesis_rewards(rewards_params, epoch_state, epoch_slots),
                )
            })
            .collect();
        self
    }

    #[must_use]
    fn new_service_state<R>(service_type: ServiceType, rewards: R) -> ServiceState<R> {
        ServiceState {
            service_type,
            declarations: rpds::RedBlackTreeMapSync::new_sync(),
            provider_index: ProviderIndex::new_sync(),
            rewards,
        }
    }

    pub fn try_apply_header(
        &self,
        last_config: &Config,
        config: &Config,
        last_epoch_state: &EpochState,
        epoch_state: &EpochState,
        epoch_slots: &RangeInclusive<Slot>,
    ) -> Result<(Self, HeaderEffect), Error> {
        let mut all_reward_notes = Vec::new();
        let mut all_events = Vec::new();

        // Reward notes are appended in ascending ServiceType order.
        let mut services_in_order: Vec<_> = self.services.iter().collect();
        services_in_order.sort_by_key(|(service, _)| **service);

        let services = services_in_order
            .into_iter()
            .map(|(service, service_state)| {
                let service_params = config
                    .service_params
                    .get(service)
                    .ok_or(Error::EpochParamsNotFound(*service))?;
                let (new_state, reward_notes, events) = service_state.clone().try_apply_header(
                    last_epoch_state,
                    epoch_state,
                    epoch_slots,
                    *service_params,
                    &last_config.service_rewards_params,
                    &config.service_rewards_params,
                );
                all_reward_notes.extend(reward_notes);
                all_events.extend(events);
                Ok::<_, Error>((*service, new_state))
            })
            .collect::<Result<_, _>>()?;

        let ledger = Self {
            epoch: epoch_state.epoch(),
            services,
        };
        Ok((
            ledger,
            HeaderEffect {
                reward_notes: all_reward_notes,
                events: all_events,
            },
        ))
    }

    pub fn try_apply_genesis_sdp_declaration(
        mut self,
        note_sets: NoteSets,
        declaration: SignedOperation<SDPDeclareOp, Verified, GenesisMode>,
        config: &Config,
    ) -> Result<(Self, NoteSets, Vec<TxEvent>), Error> {
        let operation = declaration.operation();
        let operation_id = operation.id();

        let Some(service_state) = self.services.get_mut(&operation.service_type) else {
            return Err(Error::ServiceNotFound(operation.service_type));
        };

        // Execute SDP Declare
        let (result, events) = declaration
            .execute(SDPDeclareExecutionContext {
                note_sets,
                epoch: self.epoch,
                declarations: service_state.declarations_clone(),
                provider_index: service_state.provider_index().clone(),
            })
            .map_err(|(_signed_operation, error)| error)?;

        if let Some(declaration) = result.declarations.get(&operation_id) {
            let inactivity_period = config
                .service_params
                .get(&declaration.service_type)
                .map_or(0, |parameters| {
                    parameters.inactivity_period.into_inner().into_inner()
                });
            tracing::info!(
                target: LOG_TARGET,
                diagnostic = BLEND_REACHABILITY,
                event = "sdp_genesis_declaration_applied",
                canonical = true,
                provider_id = ?declaration.provider_id,
                declaration_id = %operation_id,
                ledger_epoch = u32::from(self.epoch),
                ledger_slot = 0u64,
                initial_active_epoch = u32::from(declaration.active),
                inactivity_period,
                "Applied genesis SDP declaration"
            );
        }

        service_state.update_declaration_registry(result.declarations, result.provider_index);
        Ok((self, result.note_sets, events))
    }

    pub fn try_apply_sdp_declaration(
        mut self,
        note_sets: NoteSets,
        signed_operation: SignedOperation<SDPDeclareOp, Verified, StandardMode>,
        _config: &Config,
    ) -> Result<(Self, NoteSets, Vec<TxEvent>), Error> {
        let operation = signed_operation.operation();
        let operation_service_type = operation.service_type;

        let Some(service_state) = self.services.get(&operation.service_type) else {
            return Err(Error::ServiceNotFound(operation.service_type));
        };

        let (result, events) = signed_operation
            .execute(SDPDeclareExecutionContext {
                note_sets,
                epoch: self.epoch,
                declarations: service_state.declarations_clone(),
                provider_index: service_state.provider_index().clone(),
            })
            .map_err(|(_signed_operation, error)| error)?;

        self.services
            .get_mut(&operation_service_type)
            .expect("service was checked before execution")
            .update_declaration_registry(result.declarations, result.provider_index);
        Ok((self, result.note_sets, events))
    }

    pub fn apply_active_msg(
        mut self,
        signed_operation: SignedOperation<SDPActiveOp, Verified, StandardMode>,
        config: &Config,
    ) -> Result<(Self, Vec<TxEvent>), Error> {
        let operation = signed_operation.operation();
        let operation_declaration_id = operation.declaration_id;
        let operation_metadata = operation.metadata.clone();

        let (service, _) = self.get_service(&operation_declaration_id, config)?;
        let Some(service_state) = self.services.get(&service) else {
            return Err(Error::ServiceNotFound(service));
        };

        let (result, events) = signed_operation
            .execute(SDPActiveExecutionContext {
                epoch: self.epoch,
                declarations: service_state.declarations_clone(),
            })
            .map_err(|(_signed_operation, error)| error)?;

        let provider_id = result
            .declarations
            .get(&operation_declaration_id)
            .expect("the declaration should be in the list after execution")
            .provider_id;

        let service_state = self
            .services
            .get_mut(&service)
            .expect("service was checked before execution");
        service_state.update_declarations(result.declarations);
        service_state.update_rewards(provider_id, &operation_metadata)?;

        Ok((self, events))
    }

    pub fn apply_withdrawn_msg(
        mut self,
        note_sets: NoteSets,
        pending_withdrawals: PendingWithdrawals,
        release_slot: Slot,
        signed_operation: SignedOperation<SDPWithdrawOp, Verified, StandardMode>,
        config: &Config,
    ) -> Result<(Self, NoteSets, PendingWithdrawals, Vec<TxEvent>), Error> {
        let operation = signed_operation.operation();

        let (service, _) = self.get_service(&operation.declaration_id, config)?;
        let Some(service_state) = self.services.get_mut(&service) else {
            return Err(Error::ServiceNotFound(service));
        };

        let (result, events) = signed_operation
            .execute(SDPWithdrawExecutionContext {
                declarations: service_state.declarations_clone(),
                note_sets,
                epoch: self.epoch,
                pending_withdrawals,
                release_slot,
            })
            .map_err(|(_signed_operation, error)| error)?;

        service_state.update_declarations(result.declarations);

        Ok((self, result.note_sets, result.pending_withdrawals, events))
    }

    pub fn add_blend_income(&mut self, income: Value) {
        if let Some(Service::BlendNetwork(state)) =
            self.services.get_mut(&ServiceType::BlendNetwork)
        {
            state.add_income(income);
        }
    }

    #[must_use]
    pub fn pending_rewards_income(&self) -> Value {
        self.services
            .values()
            .map(Service::pending_income)
            .fold(0, |total, income| {
                total
                    .checked_add(income)
                    .expect("the pending service income fits in a Value")
            })
    }

    /// Declarations of all services, which have been accumulated until the
    /// current block, regardless of whether they are active or not.
    #[must_use]
    pub fn declarations(&self) -> lb_core::sdp::Declarations {
        self.services
            .iter()
            .map(|(service_type, service_state)| {
                (
                    *service_type,
                    service_state
                        .declarations()
                        .iter()
                        .map(|(declaration_id, declaration)| (*declaration_id, declaration.clone()))
                        .collect(),
                )
            })
            .collect()
    }

    /// Returns the declarations that are active at `epoch`, grouped by
    /// service type.
    ///
    /// Service entries with no active declarations are omitted.
    /// Services missing from `service_params` are skipped.
    #[must_use]
    pub fn active_declarations(
        &self,
        epoch: Epoch,
        service_params: &HashMap<ServiceType, ServiceParameters>,
    ) -> lb_core::sdp::Declarations {
        self.services
            .iter()
            .filter_map(|(service_type, service)| {
                let params = service_params.get(service_type)?;
                let entries: HashMap<DeclarationId, Declaration> = service
                    .declarations()
                    .iter()
                    .filter(|(_, declaration)| is_active(declaration, epoch, *params))
                    .map(|(declaration_id, declaration)| (*declaration_id, declaration.clone()))
                    .collect();
                if entries.is_empty() {
                    None
                } else {
                    Some((*service_type, entries))
                }
            })
            .collect()
    }

    #[must_use]
    pub fn blend_reward_estimate(&self, provider_id: &ProviderId) -> Option<blend::RewardEstimate> {
        match self.services.get(&ServiceType::BlendNetwork)? {
            Service::BlendNetwork(state) => state.rewards.estimate(provider_id),
        }
    }

    #[must_use]
    pub fn get_declaration(&self, declaration_id: &DeclarationId) -> Option<&Declaration> {
        self.services.iter().find_map(|(_, service)| {
            let declarations = match service {
                Service::BlendNetwork(state) => &state.declarations,
            };
            declarations.get(declaration_id)
        })
    }

    /// Checks the activity an active message from `declaration` reports in
    /// `metadata` against the rewards of the declaration's service, which
    /// record it when the message is executed.
    pub fn check_activity(
        &self,
        declaration: &Declaration,
        metadata: &ActivityMetadata,
    ) -> Result<(), SdpError> {
        self.services
            .get(&declaration.service_type)
            .ok_or(SdpError::ServiceNotFound(declaration.service_type))?
            .check_activity(declaration.provider_id, metadata)
            .map_err(SdpError::RejectedActivity)
    }

    /// Get the declarations for a given service type.
    #[must_use]
    pub fn get_declarations_by_service(&self, service_type: ServiceType) -> Option<&Declarations> {
        self.services.get(&service_type).map(Service::declarations)
    }

    /// Get the per-service provider index used by declaration validation.
    #[must_use]
    pub fn get_provider_index_by_service(
        &self,
        service_type: ServiceType,
    ) -> Option<&ProviderIndex> {
        self.services
            .get(&service_type)
            .map(Service::provider_index)
    }

    /// Get the service type and parameters for a given declaration ID.
    fn get_service<'a>(
        &self,
        declaration_id: &DeclarationId,
        config: &'a Config,
    ) -> Result<(ServiceType, &'a ServiceParameters), Error> {
        let service = self
            .services
            .iter()
            .find_map(|(service_type, service)| {
                service.contains(declaration_id).then_some(*service_type)
            })
            .ok_or(Error::DeclarationNotFound(*declaration_id))?;

        config
            .service_params
            .get(&service)
            .map(|params| (service, params))
            .ok_or(Error::ServiceParamsNotFound(service))
    }
}

pub struct HeaderEffect {
    // per service, ascending zk_id
    pub reward_notes: Vec<Note>,
    pub events: Vec<HeaderEvent>,
}

#[cfg(test)]
mod tests {
    use std::{
        num::{NonZeroU32, NonZeroU64, NonZeroUsize},
        sync::Arc,
    };

    use lb_blend_message::reward::{BlendingToken, BlendingTokenEvaluation};
    use lb_blend_primitives::time::RoundCount;
    use lb_blend_proofs::{quota::VerifiedProofOfQuota, selection::VerifiedProofOfSelection};
    use lb_core::{
        mantle::{
            TxHash,
            ledger::VerifiableOperation as _,
            note_set::{NoteSet, NoteSetError, TxNoteState},
            notes::{NoteCommitment, NoteNullifier, derive_note_nullifier},
            ops::{
                ZkAndEd25519Proof, ZkTransferProof,
                op_proof::samples::SampleProof as _,
                sdp::{SDPDeclareVerificationContext, SDPWithdrawValidationContext},
            },
            transactions::{hash::TxHashView, states::Unverified},
        },
        sdp::{Locator, Nonce, NumberOfEpochs, SNAPSHOT_FINALIZATION_DELAY},
    };
    use lb_groth16::{AdditiveGroup as _, CompressedGroth16Proof, Fr, fr_from_bytes_unchecked};
    use lb_key_management_system_keys::keys::{
        Ed25519Key, Ed25519Signature, ZkKey, ZkPublicKey, kdf_public_key,
    };
    use lb_utils::math::PositiveU32Ratio;
    use num_bigint::BigUint;

    use super::*;
    use crate::{
        config::{Config as LedgerConfig, EraScheduledConfig, config_for_epoch},
        cryptarchia::tests::{GENESIS_POW_REWARD_POOL, config as cryptarchia_config, note_with_sk},
        mantle::{
            LedgerState as MantleLedger,
            sdp::test_utils::{
                epoch_slots, generate_activity_proof, generate_activity_proof_beyond_threshold,
            },
        },
        test_utils::schedule,
    };

    fn setup(service_params: ServiceParameters) -> Config {
        let mut params = HashMap::new();
        params.insert(ServiceType::BlendNetwork, service_params);
        Config {
            service_params: Arc::new(params),
            service_rewards_params: ServiceRewardsParameters {
                blend: blend::RewardsParameters {
                    rounds_per_epoch: RoundCount::new(NonZeroU64::new(10).unwrap()),
                    message_frequency_per_round: PositiveU32Ratio::new(1, NonZeroU32::MIN).unwrap(),
                    cover_replication_factor: 0,
                    num_blend_layers: NonZeroUsize::new(3).unwrap(),
                    minimum_network_size: NonZeroUsize::new(1).unwrap(),
                    data_message_quotas: lb_core::blend::DataMessageQuotas::new(
                        NonZeroUsize::new(3).unwrap(),
                        0,
                    )
                    .unwrap(),
                    activity_threshold_sensitivity: 1,
                },
            },
            min_stake: MinStake { threshold: 1 },
        }
    }

    fn create_zk_key(sk: u64) -> ZkKey {
        ZkKey::from(BigUint::from(sk))
    }

    fn create_signing_key() -> Ed25519Key {
        Ed25519Key::from_bytes(&[0; 32])
    }

    // The zk_id of a quota secret key, which the Proof of Quota proves.
    fn zk_id(zk_key: &ZkKey) -> ZkPublicKey {
        kdf_public_key(zk_key.as_fr())
    }

    fn declare_op(
        zk_key: &ZkKey,
        signing_key: &Ed25519Key,
        (input_sk, input): &(Fr, Note),
    ) -> SDPDeclareOp {
        SDPDeclareOp {
            service_type: ServiceType::BlendNetwork,
            locators: "/ip4/1.1.1.1/udp/3000".parse::<Locator>().unwrap().into(),
            provider_id: ProviderId(signing_key.public_key()),
            zk_id: zk_id(zk_key),
            note_pk: zk_key.to_public_key(),
            note_stake_pk: zk_key.to_public_key(),
            inputs: [derive_note_nullifier(
                &input.commitment(),
                &ZkKey::new(*input_sk).nullifier_key(),
            )]
            .into(),
            commitment_merkle_root: NoteSet::empty().commitment_root(),
            amount: input.value,
        }
    }

    fn withdraw_op(declaration_id: DeclarationId, output: u64) -> SDPWithdrawOp {
        SDPWithdrawOp {
            declaration_id,
            service_note_nullifier: NoteNullifier(fr_from_bytes_unchecked(&declaration_id.0)),
            outputs: [NoteCommitment(Fr::from(output))].into(),
            excess_value: 0,
        }
    }

    // The registry checks run first, so the empty note sets are never reached
    // by a duplicate.
    fn verify_declaration(ledger: &SdpLedger, operation: SDPDeclareOp) -> Result<(), SdpError> {
        let tx_hash_view = TxHashView::from(TxHash::from([98; 32]));
        SignedOperation::<_, Unverified, StandardMode>::new(
            operation,
            ZkAndEd25519Proof {
                zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
                ed25519_sig: Ed25519Signature::zero(),
            },
        )
        .into_state_trusted::<Preverified>()
        .verify(&SDPDeclareVerificationContext {
            note_sets: &NoteSets::new(),
            tx_notes: &TxNoteState::new(),
            block_number: 0,
            tx_hash_view: &tx_hash_view,
            declarations: ledger
                .get_declarations_by_service(ServiceType::BlendNetwork)
                .expect("Blend service is registered"),
            provider_index: ledger
                .get_provider_index_by_service(ServiceType::BlendNetwork)
                .expect("Blend service is registered"),
            min_stake: &MinStake { threshold: 1 },
        })
        .map(|_| ())
    }

    const NONCE: Fr = Fr::ZERO;
    const LOTTERY_0: Fr = Fr::ZERO;
    const LOTTERY_1: Fr = Fr::ZERO;

    fn dummy_epoch_state(epoch: Epoch) -> EpochState {
        EpochState {
            epoch,
            nonce: NONCE,
            blend_pow_difficulty: Fr::ZERO,
            note_sets: NoteSets::new(),
            total_stake: 100,
            lottery_0: LOTTERY_0,
            lottery_1: LOTTERY_1,
            active_declarations: Arc::new(lb_core::sdp::Declarations::default()),
        }
    }

    fn dummy_sdp_ledger(epoch: Epoch, config: &Config) -> SdpLedger {
        SdpLedger::new(epoch).with_blend_service(
            &config.service_rewards_params.blend,
            &dummy_epoch_state(epoch),
            &epoch_slots(epoch),
        )
    }

    /// Build the epoch state for `epoch`, snapshotting `active_declarations`
    /// from `ledger` the same way production does. Using a constant nonce and
    /// lottery values keeps the `LeaderInputs` used by
    /// [`generate_activity_proof`] aligned with what the rewards module
    /// computes on epoch transition.
    fn next_epoch_state(epoch: Epoch, ledger: &SdpLedger, config: &Config) -> EpochState {
        EpochState {
            epoch,
            nonce: NONCE,
            blend_pow_difficulty: Fr::ZERO,
            note_sets: NoteSets::new(),
            total_stake: 100,
            lottery_0: LOTTERY_0,
            lottery_1: LOTTERY_1,
            active_declarations: Arc::new(
                ledger.active_declarations(epoch, &config.service_params),
            ),
        }
    }

    fn epoch_snapshot_contains(
        decl_id: &DeclarationId,
        epoch: Epoch,
        ledger: &SdpLedger,
        config: &Config,
    ) -> bool {
        ledger
            .active_declarations(epoch, &config.service_params)
            .for_service(&ServiceType::BlendNetwork)
            .is_some_and(|m| m.contains_key(decl_id))
    }

    #[test]
    fn failed_activity_does_not_return_partially_updated_ledger() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });
        let epoch0 = dummy_epoch_state(0.into());
        let ledger = dummy_sdp_ledger(0.into(), &config);
        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let sample_proof = ZkAndEd25519Proof::sample();
        let declare_signed_operation =
            SignedOperation::new(declare_op, sample_proof).into_state_trusted();
        let operation_id = declare_signed_operation.operation().id();

        let (ledger, _, _) = ledger
            .try_apply_sdp_declaration(NoteSets::new(), declare_signed_operation, &config)
            .unwrap();
        let original = ledger.clone();
        let active_op = SDPActiveOp {
            declaration_id: operation_id,
            nonce: Nonce::new(Epoch::new(0), 1),
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                &zk_key,
                &epoch0,
                &epoch_slots(epoch0.epoch()),
                &epoch0,
                &config.service_rewards_params.blend,
            ))),
        };
        let placeholder_proof = Ed25519Signature::zero();
        let active_signed_operation =
            SignedOperation::new(active_op, placeholder_proof).into_state_trusted();

        // The freshly-created rewards state has no target epoch yet, so reward
        // calculation fails after operation execution has produced its updated
        // declaration context. The consuming API must not return that partial
        // state to its caller.
        assert_eq!(
            ledger
                .clone()
                .apply_active_msg(active_signed_operation, &config)
                .unwrap_err(),
            Error::RewardsError(RewardsError::TargetEpochNotSet)
        );
        assert_eq!(ledger, original);
    }

    /// `active_declarations` must drop entries that have gone inactive (i.e.,
    /// `active + inactivity_period < snapshot_epoch`).
    #[test]
    fn active_declarations_filters_out_inactive() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });

        let epoch0 = dummy_epoch_state(0.into());
        let mut ledger = dummy_sdp_ledger(0.into(), &config);

        // Advance to epoch 1 and declare. The new declaration's `active`
        // initializes to created + 2 = 3.
        let mut last_epoch_state = epoch0;
        let new_epoch_state = next_epoch_state(1.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &last_epoch_state,
                &new_epoch_state,
                &epoch_slots(new_epoch_state.epoch()),
            )
            .unwrap();
        last_epoch_state = new_epoch_state;

        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation = SignedOperation::new(declare_op, proof).into_state_trusted();

        let ledger = ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // Advance to epoch 6 without an activity message. The declaration is
        // inactive past epoch 5 (active=3, inactivity=2 -> 3+2 < 6).
        let mut ledger = ledger;
        for epoch in 2..=6 {
            let new_epoch_state = next_epoch_state(epoch.into(), &ledger, &config);
            (ledger, _) = ledger
                .try_apply_header(
                    &config,
                    &config,
                    &last_epoch_state,
                    &new_epoch_state,
                    &epoch_slots(new_epoch_state.epoch()),
                )
                .unwrap();
            last_epoch_state = new_epoch_state;
        }

        // The declaration is still present in the live ledger ...
        assert!(ledger.get_declaration(&declaration_id).is_some());
        // ... but active_declarations at epoch 6 must filter it out.
        assert!(
            !epoch_snapshot_contains(&declaration_id, 6.into(), &ledger, &config),
            "inactive declaration must be excluded from the epoch-6 active snapshot"
        );
        // whereas active_declarations at epoch 5 must include it.
        assert!(
            epoch_snapshot_contains(&declaration_id, 5.into(), &ledger, &config),
            "declaration must be included in the epoch-5 active snapshot"
        );
    }

    /// Genesis declarations are initialized with `active = created + 2`, so a
    /// declaration created at epoch 0 must still appear in the active set when
    /// it's consumed at epochs 0 and 1.
    #[test]
    fn active_declarations_includes_genesis_at_epochs_0_and_1() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });

        // Build an SDP ledger with a declaration at epoch 0.
        let ledger = dummy_sdp_ledger(0.into(), &config);
        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation = SignedOperation::new(declare_op, proof).into_state_trusted();

        let ledger = ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // `active` is initialized to created + 2.
        let declaration = ledger.get_declaration(&declaration_id).unwrap();
        assert_eq!(declaration.active, SNAPSHOT_FINALIZATION_DELAY);

        // At epoch 0 and 1, the declaration must be included in the active set.
        for epoch in [0u32, 1] {
            assert!(
                epoch_snapshot_contains(&declaration_id, epoch.into(), &ledger, &config),
                "genesis declaration must be active at epoch {epoch}"
            );
        }
    }

    /// A withdrawn declaration must remain active until its `withdrawn` epoch
    /// is reached, and become inactive from that epoch onward — even while
    /// the declaration is still present in the live SDP ledger.
    #[test]
    fn active_declarations_filters_out_withdrawn_at_effective_epoch() {
        // Long inactivity epoch so the only filter that fires in this test
        // is the withdrawn-effective-epoch check.
        let config = setup(ServiceParameters {
            inactivity_period: 100.try_into().unwrap(),
        });

        let epoch0 = dummy_epoch_state(0.into());
        let mut ledger = dummy_sdp_ledger(0.into(), &config);

        // Advance to epoch 1 and declare. The declaration's `active`
        // initializes to created + 2 = 3.
        let last_epoch_state = epoch0;
        let new_epoch_state = next_epoch_state(1.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &last_epoch_state,
                &new_epoch_state,
                &epoch_slots(new_epoch_state.epoch()),
            )
            .unwrap();

        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation_declare = SignedOperation::new(declare_op, proof).into_state_trusted();

        let ledger = ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // Withdraw at epoch 1: `withdrawn = 1 + SNAPSHOT_FINALIZATION_DELAY =
        // 3`.
        let withdraw_op = withdraw_op(declaration_id, 100);
        let proof = ZkAndEd25519Proof::sample();
        let signed_operation_withdraw =
            SignedOperation::new(withdraw_op, proof).into_state_trusted();

        let ledger = ledger
            .apply_withdrawn_msg(
                NoteSets::new(),
                PendingWithdrawals::new(),
                Slot::from(0u64),
                signed_operation_withdraw,
                &config,
            )
            .map(|(sdp_ledger, _, _, _)| sdp_ledger)
            .unwrap();
        let withdraw_at = ledger
            .get_declaration(&declaration_id)
            .unwrap()
            .withdraw_at
            .expect("withdraw must set the withdraw_at");
        assert_eq!(withdraw_at, Epoch::new(3));

        // The declaration is still in the live SDP ledger — cleanup runs only
        // when the ledger advances past `withdrawn_epoch`.
        assert!(ledger.get_declaration(&declaration_id).is_some());

        // Snapshot at any epoch strictly less than `withdrawn_epoch` must
        // include the declaration.
        for epoch in 0..withdraw_at.into_inner() {
            assert!(
                epoch_snapshot_contains(&declaration_id, epoch.into(), &ledger, &config),
                "withdrawn-but-not-yet-effective declaration must be active at epoch {epoch}"
            );
        }

        // Snapshot at `withdrawn_epoch` (and beyond) must exclude it.
        for epoch in withdraw_at.into_inner()..=withdraw_at.into_inner() + 2 {
            assert!(
                !epoch_snapshot_contains(&declaration_id, epoch.into(), &ledger, &config),
                "withdrawn declaration must be excluded from the snapshot at epoch {epoch}"
            );
        }
    }

    /// A provider's `active` field is refreshed when it submits an activity
    /// message, and the declaration persists across epochs regardless of how
    /// long it has been inactive.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "This test walks a declaration through eight epochs, one header each"
    )]
    fn active_message_refreshes_declaration() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });

        // Init ledger with no declaration
        let epoch0 = dummy_epoch_state(0.into());
        let mut ledger = dummy_sdp_ledger(0.into(), &config);

        // Move forward to the epoch 1
        let epoch1 = next_epoch_state(1.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch0,
                &epoch1,
                &epoch_slots(epoch1.epoch()),
            )
            .unwrap();

        // Add a declaration at epoch 1
        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = &declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation_declare =
            SignedOperation::new(declare_op.clone(), proof).into_state_trusted();

        ledger = ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();
        let declarations = ledger
            .get_declarations_by_service(ServiceType::BlendNetwork)
            .unwrap();
        assert!(declarations.contains_key(&declaration_id));

        // Move forward to epoch 4 where the provider can submit an activity
        // message. (The provider is expected to provide the service
        // from epoch 3)
        let epoch2 = next_epoch_state(2.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch1,
                &epoch2,
                &epoch_slots(epoch2.epoch()),
            )
            .unwrap();
        let epoch3 = next_epoch_state(3.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch2,
                &epoch3,
                &epoch_slots(epoch3.epoch()),
            )
            .unwrap();
        let epoch4 = next_epoch_state(4.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch3,
                &epoch4,
                &epoch_slots(epoch4.epoch()),
            )
            .unwrap();
        // Check that the declaration is still present.
        let declarations = ledger
            .get_declarations_by_service(ServiceType::BlendNetwork)
            .unwrap();
        assert_eq!(
            declarations.get(&declaration_id).unwrap().active,
            Epoch::new(3)
        );

        // Submit an activity message at epoch 4
        let active_op = SDPActiveOp {
            declaration_id,
            nonce: Nonce::new(Epoch::new(0), 1),
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                &zk_key,
                &epoch3, // proving activity from epoch 3
                &epoch_slots(epoch3.epoch()),
                &epoch4,
                &config.service_rewards_params.blend,
            ))),
        };
        let proof = Ed25519Signature::zero();
        let signed_operation_active = SignedOperation::new(active_op, proof).into_state_trusted();

        ledger = ledger
            .apply_active_msg(signed_operation_active, &config)
            .map(|(sdp_ledger, _)| sdp_ledger)
            .unwrap();
        let declarations = ledger
            .get_declarations_by_service(ServiceType::BlendNetwork)
            .unwrap();
        assert_eq!(
            declarations.get(&declaration_id).unwrap().active,
            Epoch::new(4) // epoch when the activity message is submitted/accepted
        );

        // Move forward to epoch 7 where declaration will become inactive
        // (active=4, inactivity=2 -> 4+2 < 7).
        let epoch5 = next_epoch_state(5.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch4,
                &epoch5,
                &epoch_slots(epoch5.epoch()),
            )
            .unwrap();
        let epoch6 = next_epoch_state(6.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch5,
                &epoch6,
                &epoch_slots(epoch6.epoch()),
            )
            .unwrap();
        let epoch7 = next_epoch_state(7.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch6,
                &epoch7,
                &epoch_slots(epoch7.epoch()),
            )
            .unwrap();
        // Nevertheless, the declaration should be still present because no
        // withdrawal message was submitted.
        let declarations = ledger
            .get_declarations_by_service(ServiceType::BlendNetwork)
            .unwrap();
        assert_eq!(
            declarations.get(&declaration_id).unwrap().active,
            Epoch::new(4) // not changed
        );
        // but active_declarations at epoch 7 must filter it out.
        assert!(
            !epoch_snapshot_contains(&declaration_id, 7.into(), &ledger, &config),
            "inactive declaration must be excluded from the epoch-7 active snapshot"
        );
        // whereas active_declarations at epoch 6 must include it.
        assert!(
            epoch_snapshot_contains(&declaration_id, 6.into(), &ledger, &config),
            "declaration must be included in the epoch-6 active snapshot"
        );
    }

    /// An active message whose blending token is beyond the activity
    /// threshold is accepted and refreshes the declaration, but earns no
    /// reward.
    #[test]
    fn active_message_beyond_the_activity_threshold_refreshes_declaration() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });

        // Declare at epoch 1.
        let mut ledger = dummy_sdp_ledger(0.into(), &config);
        let mut last_epoch = dummy_epoch_state(0.into());
        let next_epoch = |ledger: SdpLedger, last_epoch: &mut EpochState, epoch: u32| {
            let epoch = next_epoch_state(epoch.into(), &ledger, &config);
            let (ledger, effect) = ledger
                .try_apply_header(
                    &config,
                    &config,
                    last_epoch,
                    &epoch,
                    &epoch_slots(epoch.epoch()),
                )
                .unwrap();
            *last_epoch = epoch;
            (ledger, effect)
        };
        (ledger, _) = next_epoch(ledger, &mut last_epoch, 1);
        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = &declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        ledger = ledger
            .try_apply_sdp_declaration(
                NoteSets::new(),
                SignedOperation::new(declare_op.clone(), proof).into_state_trusted(),
                &config,
            )
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // Move to epoch 4, where the provider attests to epoch 3.
        (ledger, _) = next_epoch(ledger, &mut last_epoch, 2);
        (ledger, _) = next_epoch(ledger, &mut last_epoch, 3);
        let epoch3 = last_epoch.clone();
        // Income accrued during epoch 3, which a true proof would collect.
        ledger.add_blend_income(1000);
        (ledger, _) = next_epoch(ledger, &mut last_epoch, 4);
        let epoch4 = last_epoch.clone();
        let activity_proof = generate_activity_proof_beyond_threshold(
            &zk_key,
            &epoch3,
            &epoch_slots(epoch3.epoch()),
            &epoch4,
            &config.service_rewards_params.blend,
        );
        let active_op = SDPActiveOp {
            declaration_id,
            nonce: Nonce::new(Epoch::new(0), 1),
            metadata: ActivityMetadata::Blend(Box::new(activity_proof)),
        };
        ledger = ledger
            .apply_active_msg(
                SignedOperation::new(active_op, Ed25519Signature::zero()).into_state_trusted(),
                &config,
            )
            .map(|(sdp_ledger, _)| sdp_ledger)
            .expect("an activity proof beyond the threshold is accepted");
        assert_eq!(
            ledger
                .get_declarations_by_service(ServiceType::BlendNetwork)
                .unwrap()
                .get(&declaration_id)
                .unwrap()
                .active,
            Epoch::new(4)
        );

        // Epoch 3's rewards are distributed at the start of epoch 5: none.
        let (_, effect) = next_epoch(ledger, &mut last_epoch, 5);
        assert_eq!(effect.reward_notes, Vec::<Note>::new());
    }

    /// The activity proof of an epoch is judged under the era of that epoch,
    /// whatever the era of the blocks that carry it and pay its reward. Each
    /// header goes through the Mantle ledger, which picks the era of each
    /// epoch. The two eras differ only in the activity threshold, so one proof
    /// is valid under both, and true only under era 0.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "This test walks a provider from declaration to reward through five epochs, under two era schedules"
    )]
    fn blend_activity_is_judged_under_the_era_of_its_target_epoch_across_an_era_change() {
        let service_config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });
        let era_0 = LedgerConfig {
            sdp_config: service_config.clone(),
            ..cryptarchia_config()
        };
        let mut era_1 = era_0.clone();
        era_1
            .sdp_config
            .service_rewards_params
            .blend
            .activity_threshold_sensitivity = 4;
        let evaluation = |config: &LedgerConfig| {
            let blend = &config.sdp_config.service_rewards_params.blend;
            let quota = lb_core::blend::core_quota(
                blend.rounds_per_epoch,
                blend.message_frequency_per_round,
                blend.num_blend_layers,
                blend.cover_replication_factor,
                NonZeroUsize::MIN,
            )
            .unwrap();
            BlendingTokenEvaluation::new(
                quota,
                NonZeroUsize::MIN,
                blend.activity_threshold_sensitivity,
            )
        };
        let sensitivity = |eras: &EraScheduledConfig, epoch: u32| {
            config_for_epoch(eras, Epoch::new(epoch))
                .sdp_config
                .service_rewards_params
                .blend
                .activity_threshold_sensitivity
        };

        // Declares a provider in epoch 1, and applies its activity message for
        // epoch 3, true under era 0, in a block of epoch 4. Returns the
        // distance of its token, its note key, the epoch it is active in, and
        // the reward notes of epoch 3, paid by the header of epoch 5.
        let run = |eras: &EraScheduledConfig| {
            let next_epoch = |ledger: MantleLedger, last_epoch: &mut EpochState, epoch: u32| {
                let epoch = next_epoch_state(epoch.into(), &ledger.sdp, &service_config);
                let (ledger, effect) = ledger.try_apply_header(last_epoch, &epoch, eras).unwrap();
                *last_epoch = epoch;
                (ledger, effect)
            };
            let mut last_epoch = dummy_epoch_state(0.into());
            let mut ledger = MantleLedger::new(
                config_for_epoch(eras, Epoch::new(0)),
                GENESIS_POW_REWARD_POOL,
                &last_epoch,
                &epoch_slots(last_epoch.epoch()),
            );
            (ledger, _) = next_epoch(ledger, &mut last_epoch, 1);
            let utxo = note_with_sk();
            // Key 1 gives a distance of 0, which no threshold excludes. Key 2
            // gives 3.
            let zk_key = create_zk_key(2);
            let declare_op = declare_op(&zk_key, &create_signing_key(), &utxo);
            let declaration_id = declare_op.id();
            let proof = ZkAndEd25519Proof {
                zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
                ed25519_sig: Ed25519Signature::zero(),
            };
            (ledger, _, _) = ledger
                .try_apply_sdp_declaration(
                    SignedOperation::new(declare_op, proof).into_state_trusted(),
                    NoteSets::new(),
                    config_for_epoch(eras, Epoch::new(1)),
                )
                .unwrap();

            (ledger, _) = next_epoch(ledger, &mut last_epoch, 2);
            (ledger, _) = next_epoch(ledger, &mut last_epoch, 3);
            let epoch3 = last_epoch.clone();
            ledger.sdp.add_blend_income(1000);
            (ledger, _) = next_epoch(ledger, &mut last_epoch, 4);
            let epoch4 = last_epoch.clone();
            let activity_proof = generate_activity_proof(
                &zk_key,
                &epoch3,
                &epoch_slots(epoch3.epoch()),
                &epoch4,
                &era_0.sdp_config.service_rewards_params.blend,
            );
            let token = BlendingToken::new(
                activity_proof.signing_key,
                VerifiedProofOfQuota::from_bytes_unchecked((&activity_proof.proof_of_quota).into()),
                VerifiedProofOfSelection::from_bytes_unchecked(
                    (&activity_proof.proof_of_selection).into(),
                ),
            );
            let distance = evaluation(&era_0).distance(&token, (*epoch4.nonce()).into());
            let active_op = SDPActiveOp {
                declaration_id,
                nonce: Nonce::new(Epoch::new(0), 1),
                metadata: ActivityMetadata::Blend(Box::new(activity_proof)),
            };
            (ledger, _) = ledger
                .try_apply_sdp_active(
                    SignedOperation::new(active_op, Ed25519Signature::zero()).into_state_trusted(),
                    config_for_epoch(eras, epoch4.epoch()),
                )
                .unwrap();
            let active = ledger
                .sdp
                .get_declarations_by_service(ServiceType::BlendNetwork)
                .unwrap()
                .get(&declaration_id)
                .unwrap()
                .active;

            let (_, effect) = next_epoch(ledger, &mut last_epoch, 5);
            (
                distance,
                zk_key.to_public_key(),
                active,
                effect.reward_notes,
            )
        };

        // Era 1 from epoch 4: epoch 3 is in era 0, where the proof is true.
        let eras = schedule(era_0.clone(), [(4, era_1.clone())]);
        assert_eq!(sensitivity(&eras, 3), 1);
        assert_eq!(sensitivity(&eras, 4), 4);
        let (distance, provider_note_pk, active, reward_notes) = run(&eras);
        // The distance hashes only the Proof of Selection, which is derived
        // from the provider's key, the message index and the epoch nonce, all
        // fixed here. So it is the same on every run.
        assert!(
            distance.value() > evaluation(&era_1).activity_threshold().value(),
            "distance {}",
            distance.value()
        );
        assert!(
            distance.value() <= evaluation(&era_0).activity_threshold().value(),
            "distance {}",
            distance.value()
        );
        assert_eq!(active, Epoch::new(4));
        assert_eq!(reward_notes.len(), 1);
        assert_eq!(reward_notes[0].public_key, provider_note_pk);
        assert_eq!(reward_notes[0].value, 1000);

        // Era 1 from epoch 3: epoch 3 is in era 1, where the same proof is
        // false. The message is accepted, and earns nothing.
        let eras = schedule(era_0.clone(), [(3, era_1)]);
        assert_eq!(sensitivity(&eras, 3), 4);
        let (_, _, active, reward_notes) = run(&eras);
        assert_eq!(active, Epoch::new(4));
        assert_eq!(reward_notes, Vec::<Note>::new());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "This test walks a provider from declaration to reward through six epochs, one header each"
    )]
    fn rewards_distributed_to_active_provider() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });

        // Init ledger with no declaration.
        let epoch0 = dummy_epoch_state(0.into());
        let mut ledger = dummy_sdp_ledger(0.into(), &config);

        // Move forward to epoch 1 and declare.
        let epoch1 = next_epoch_state(1.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch0,
                &epoch1,
                &epoch_slots(epoch1.epoch()),
            )
            .unwrap();

        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation_declare = SignedOperation::new(declare_op, proof).into_state_trusted();

        ledger = ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // Advance to epoch 3.
        let epoch2 = next_epoch_state(2.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch1,
                &epoch2,
                &epoch_slots(epoch2.epoch()),
            )
            .unwrap();
        let epoch3 = next_epoch_state(3.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch2,
                &epoch3,
                &epoch_slots(epoch3.epoch()),
            )
            .unwrap();

        // Simulate block-reward income accrued during epoch 3.
        let income: Value = 1000;
        ledger.add_blend_income(income);

        // Advance to epoch 4: The declaration becomes active.
        let epoch4 = next_epoch_state(4.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch3,
                &epoch4,
                &epoch_slots(epoch4.epoch()),
            )
            .unwrap();

        // Submit an activity proof at epoch 4
        let active_op = SDPActiveOp {
            declaration_id,
            nonce: Nonce::new(Epoch::new(0), 1),
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                &zk_key,
                &epoch3,
                &epoch_slots(epoch3.epoch()),
                &epoch4,
                &config.service_rewards_params.blend,
            ))),
        };
        let proof = Ed25519Signature::zero();
        let signed_operation_active = SignedOperation::new(active_op, proof).into_state_trusted();

        let ledger = ledger
            .apply_active_msg(signed_operation_active, &config)
            .map(|(sdp_ledger, _)| sdp_ledger)
            .unwrap();

        // Advance to epoch 5: SDP rewards are distributed
        assert_eq!(ledger.pending_rewards_income(), 0);
        let epoch5 = next_epoch_state(5.into(), &ledger, &config);
        let (_, effect) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch4,
                &epoch5,
                &epoch_slots(epoch5.epoch()),
            )
            .unwrap();

        // The single provider is both the only submitter and the premium
        // provider (min hamming distance), so they collect the full `income`.
        // The reward goes to the keys of the service note.
        let provider_note_pk = zk_key.to_public_key();
        let received: Vec<&Note> = effect
            .reward_notes
            .iter()
            .filter(|note| note.public_key == provider_note_pk)
            .collect();
        assert_eq!(
            received.len(),
            1,
            "the active provider must receive exactly one reward note",
        );
        assert_eq!(
            received[0].value, income,
            "single-provider reward must equal the full accrued income",
        );

        // `SdpRewardDistributed` events must mirror the reward notes one-to-one
        // so wallets can credit provider keys off the header events alone.
        let reward_events: Vec<(ServiceType, Note)> = effect
            .events
            .iter()
            .filter_map(|event| match event {
                HeaderEvent::SdpRewardDistributed { service_type, note } => {
                    Some((*service_type, *note))
                }
                HeaderEvent::SdpDeclarationRemoved { .. }
                | HeaderEvent::WithdrawalReleased { .. } => None,
            })
            .collect();
        assert_eq!(reward_events.len(), effect.reward_notes.len());
        for (service_type, note) in &reward_events {
            assert_eq!(*service_type, ServiceType::BlendNetwork);
            assert!(effect.reward_notes.contains(note));
        }
    }

    /// Provider and note bindings remain reserved through the
    /// pending-withdrawal epoch and become reusable after removal.
    /// Re-declaring the same service and `zk_id` preserves the stable
    /// declaration ID and starts a new nonce lifecycle at sequence zero.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "This regression walks pending withdrawal, final removal, redeclaration, and nonce replay"
    )]
    fn accepts_reused_ids_after_withdrawn_epoch() {
        let config = setup(ServiceParameters {
            inactivity_period: 20.try_into().unwrap(),
        });

        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let utxo_a = note_with_sk();
        let utxo_b = note_with_sk();

        let declare_a = declare_op(&zk_key, &signing_key, &utxo_a);
        let declaration_id_a = declare_a.id();
        let proof_a = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation_declare_a =
            SignedOperation::new(declare_a.clone(), proof_a).into_state_trusted();

        let epoch0 = dummy_epoch_state(0.into());
        let sdp_ledger = dummy_sdp_ledger(0.into(), &config);

        let sdp_ledger = sdp_ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare_a, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();
        assert_eq!(
            sdp_ledger
                .get_provider_index_by_service(ServiceType::BlendNetwork)
                .unwrap()
                .get(&ProviderId(signing_key.public_key())),
            Some(&declaration_id_a)
        );

        // Withdraw A.
        let accepted_withdraw = withdraw_op(declaration_id_a, 100);
        let proof_withdraw = ZkAndEd25519Proof::sample();
        let signed_operation_withdraw =
            SignedOperation::new(accepted_withdraw.clone(), proof_withdraw).into_state_trusted();

        let (sdp_ledger, _note_sets, _pending, _events) = sdp_ledger
            .apply_withdrawn_msg(
                NoteSets::new(),
                PendingWithdrawals::new(),
                Slot::from(0u64),
                signed_operation_withdraw,
                &config,
            )
            .unwrap();

        let withdraw_epoch = sdp_ledger
            .get_declaration(&declaration_id_a)
            .expect("declaration must still exist until the withdrawn epoch is reached")
            .withdraw_at
            .expect("withdraw_at must be set after withdraw tx is accepted");
        assert!(
            sdp_ledger
                .get_provider_index_by_service(ServiceType::BlendNetwork)
                .unwrap()
                .contains_key(&ProviderId(signing_key.public_key())),
            "the provider remains reserved while withdrawal is pending"
        );

        let mut duplicate_zk_id = declare_a.clone();
        duplicate_zk_id.provider_id = ProviderId(Ed25519Key::from_bytes(&[1; 32]).public_key());
        assert_eq!(
            verify_declaration(&sdp_ledger, duplicate_zk_id),
            Err(SdpError::DuplicateDeclaration(declaration_id_a)),
            "the same service/zk_id remains reserved while withdrawal is pending"
        );

        let mut duplicate_provider = declare_a;
        duplicate_provider.zk_id = create_zk_key(2).to_public_key();
        assert!(
            matches!(
                verify_declaration(&sdp_ledger, duplicate_provider),
                Err(SdpError::DuplicateProviderId { .. })
            ),
            "provider_id remains reserved while withdrawal is pending"
        );

        // Advance epochs until A is removed at `withdraw_epoch + 1`.
        let mut sdp_ledger = sdp_ledger;
        let mut last_epoch_state = epoch0;
        let removal_epoch = withdraw_epoch.into_inner() + 1;
        for epoch in 1..=removal_epoch {
            let new_epoch_state = next_epoch_state(epoch.into(), &sdp_ledger, &config);
            let previous_state = sdp_ledger.clone();
            let (next_sdp_ledger, _) = sdp_ledger
                .try_apply_header(
                    &config,
                    &config,
                    &last_epoch_state,
                    &new_epoch_state,
                    &epoch_slots(new_epoch_state.epoch()),
                )
                .unwrap();
            if epoch == removal_epoch {
                assert_eq!(sdp_ledger, previous_state);
                assert!(sdp_ledger.get_declaration(&declaration_id_a).is_some());
            }
            sdp_ledger = next_sdp_ledger;
            last_epoch_state = new_epoch_state;
        }
        assert!(
            sdp_ledger.get_declaration(&declaration_id_a).is_none(),
            "declaration A must be removed at the `withdraw_at + 1` epoch"
        );
        assert!(
            !sdp_ledger
                .get_provider_index_by_service(ServiceType::BlendNetwork)
                .unwrap()
                .contains_key(&ProviderId(signing_key.public_key())),
            "provider binding is released with final declaration removal"
        );

        // Re-declare the same `(service, zk_id)` with new locators, reusing the
        // former provider. The stable ID persists, but the lifecycle nonce
        // starts at sequence zero.
        let declare_b = SDPDeclareOp {
            locators: "/ip4/2.2.2.2/udp/3000".parse::<Locator>().unwrap().into(),
            ..declare_op(&zk_key, &signing_key, &utxo_b)
        };
        let proof_b = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        assert_eq!(declare_b.id(), declaration_id_a);
        let signed_operation_declare_b =
            SignedOperation::new(declare_b, proof_b).into_state_trusted();

        let (sdp_ledger, _, _) = sdp_ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare_b, &config)
            .expect("the declaration may be recreated after final removal");
        let redeclared = sdp_ledger
            .get_declaration(&declaration_id_a)
            .expect("the stable declaration ID is registered again");
        assert!(redeclared.created > Epoch::new(0));
        assert_eq!(redeclared.nonce.lifecycle_epoch(), redeclared.created);
        assert_eq!(redeclared.nonce.sequence(), 0);
        assert_eq!(
            sdp_ledger
                .get_provider_index_by_service(ServiceType::BlendNetwork)
                .unwrap()
                .get(&ProviderId(signing_key.public_key())),
            Some(&declaration_id_a)
        );

        // A withdrawal of the previous lifecycle cannot replay against this
        // one: it carries no nonce, but the nullifier it consumed is
        // spent.
        let tx_hash_view = TxHashView::from(TxHash::from([99; 32]));
        let spent = NoteSets::new().update_sdp(
            NoteSets::new()
                .sdp()
                .clone()
                .execute_spending(&[accepted_withdraw.service_note_nullifier])
                .unwrap(),
        );
        assert_eq!(
            SignedOperation::<_, Unverified, StandardMode>::new(
                accepted_withdraw.clone(),
                ZkAndEd25519Proof::new(
                    ZkTransferProof::sample(),
                    signing_key.sign_payload(tx_hash_view.as_bytes().as_ref()),
                ),
            )
            .into_preverified(&())
            .expect("withdraw preverification is context-free")
            .verify(&SDPWithdrawValidationContext {
                declaration: redeclared,
                epoch: sdp_ledger.epoch,
                note_sets: &spent,
                tx_hash_view: &tx_hash_view,
            })
            .unwrap_err(),
            SdpError::NoteSet(NoteSetError::AlreadySpent(
                accepted_withdraw.service_note_nullifier
            )),
            "a previously accepted withdraw cannot replay after redeclaration"
        );
    }

    #[test]
    fn test_withdraw_provider() {
        let config = setup(ServiceParameters {
            inactivity_period: 20.try_into().unwrap(),
        });

        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);

        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation_declare = SignedOperation::new(declare_op, proof).into_state_trusted();

        // Initialize ledger with service config and declare
        let epoch0 = dummy_epoch_state(0.into());
        let sdp_ledger = dummy_sdp_ledger(0.into(), &config);

        let sdp_ledger = sdp_ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // Verify declaration is present
        assert!(sdp_ledger.get_declaration(&declaration_id).is_some());

        // Withdraw the declaration
        let withdraw_op = withdraw_op(declaration_id, 100);
        let proof_withdraw = ZkAndEd25519Proof::sample();
        let signed_operation_withdraw =
            SignedOperation::new(withdraw_op, proof_withdraw).into_state_trusted();

        let sdp_ledger = sdp_ledger
            .apply_withdrawn_msg(
                NoteSets::new(),
                PendingWithdrawals::new(),
                Slot::from(0u64),
                signed_operation_withdraw,
                &config,
            )
            .map(|(sdp_ledger, _, _, _)| sdp_ledger)
            .unwrap();

        let withdraw_epoch = sdp_ledger
            .get_declaration(&declaration_id)
            .expect("declaration must still exist until the withdrawn epoch is reached")
            .withdraw_at
            .expect("withdraw_at must be set after withdraw tx is accepted");

        // Move forward up to and including `withdraw_at`.
        // The declaration must still be present and the note still in service.
        let mut sdp_ledger = sdp_ledger;
        let mut last_epoch_state = epoch0;
        for epoch in 1..=withdraw_epoch.into_inner() {
            let new_epoch_state = next_epoch_state(epoch.into(), &sdp_ledger, &config);
            let events;
            (sdp_ledger, HeaderEffect { events, .. }) = sdp_ledger
                .try_apply_header(
                    &config,
                    &config,
                    &last_epoch_state,
                    &new_epoch_state,
                    &epoch_slots(new_epoch_state.epoch()),
                )
                .unwrap();
            assert_eq!(count_removal_events(events, declaration_id), 0);
            last_epoch_state = new_epoch_state;
        }
        assert!(
            sdp_ledger.get_declaration(&declaration_id).is_some(),
            "declaration must still exist at `withdraw_at`"
        );

        // Move forward to the `withdraw_at + 1` epoch. The declaration must
        // be removed and the note must be unlocked.
        let new_epoch_state = next_epoch_state(
            withdraw_epoch.strict_add(NumberOfEpochs::new(1)),
            &sdp_ledger,
            &config,
        );
        let events;
        (sdp_ledger, HeaderEffect { events, .. }) = sdp_ledger
            .try_apply_header(
                &config,
                &config,
                &last_epoch_state,
                &new_epoch_state,
                &epoch_slots(new_epoch_state.epoch()),
            )
            .unwrap();
        assert_eq!(count_removal_events(events, declaration_id), 1);
        assert!(
            sdp_ledger.get_declaration(&declaration_id).is_none(),
            "declaration must be removed the epoch after `withdraw_at`"
        );
    }

    /// A withdrawal included in epoch `e` sets `withdraw_at = e + 2`. The node
    /// still serves epoch `e + 1`, its report attesting `e + 1` is accepted
    /// during `e + 2`, and the epoch-`e + 1` reward is distributed in the first
    /// block of `e + 3`, right before the declaration is removed.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "This test walks the full withdraw timeline epoch by epoch, and splitting it would not improve readability"
    )]
    fn last_served_epoch_is_rewarded_before_removal() {
        let config = setup(ServiceParameters {
            inactivity_period: 2.try_into().unwrap(),
        });

        let epoch0 = dummy_epoch_state(0.into());
        let mut ledger = dummy_sdp_ledger(0.into(), &config);

        // Declare at epoch 1.
        let epoch1 = next_epoch_state(1.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch0,
                &epoch1,
                &epoch_slots(epoch1.epoch()),
            )
            .unwrap();

        let utxo = note_with_sk();
        let signing_key = create_signing_key();
        let zk_key = create_zk_key(1);
        let declare_op = declare_op(&zk_key, &signing_key, &utxo);
        let declaration_id = declare_op.id();
        let proof = ZkAndEd25519Proof {
            zk_proof: ZkTransferProof::new(CompressedGroth16Proof::from_bytes(&[0u8; 128])),
            ed25519_sig: Ed25519Signature::zero(),
        };
        let signed_operation_declare = SignedOperation::new(declare_op, proof).into_state_trusted();
        ledger = ledger
            .try_apply_sdp_declaration(NoteSets::new(), signed_operation_declare, &config)
            .map(|(sdp_ledger, _, _)| sdp_ledger)
            .unwrap();

        // Withdraw at epoch 2 (`e`): `withdraw_at = 4`.
        let epoch2 = next_epoch_state(2.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch1,
                &epoch2,
                &epoch_slots(epoch2.epoch()),
            )
            .unwrap();
        let withdraw_op = withdraw_op(declaration_id, 100);
        let proof_withdraw = ZkAndEd25519Proof::sample();
        let signed_operation_withdraw =
            SignedOperation::new(withdraw_op, proof_withdraw).into_state_trusted();
        ledger = ledger
            .apply_withdrawn_msg(
                NoteSets::new(),
                PendingWithdrawals::new(),
                Slot::from(0u64),
                signed_operation_withdraw,
                &config,
            )
            .map(|(sdp_ledger, _, _, _)| sdp_ledger)
            .unwrap();
        let withdraw_at = ledger
            .get_declaration(&declaration_id)
            .unwrap()
            .withdraw_at
            .expect("withdraw must set the withdraw_at");
        assert_eq!(withdraw_at, Epoch::new(4));

        // Epoch 3 (`e + 1`) is the last served epoch: the node is still in the
        // snapshot and block-reward income accrues.
        let epoch3 = next_epoch_state(3.into(), &ledger, &config);
        (ledger, _) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch2,
                &epoch3,
                &epoch_slots(epoch3.epoch()),
            )
            .unwrap();
        assert!(
            epoch_snapshot_contains(&declaration_id, 3.into(), &ledger, &config),
            "the node must still serve the epoch before `withdraw_at`"
        );
        let income: Value = 1000;
        ledger.add_blend_income(income);

        // Epoch 4 (`withdraw_at`): the node leaves the snapshot but is not
        // removed yet, and its report attesting epoch 3 is accepted.
        let epoch4 = next_epoch_state(4.into(), &ledger, &config);
        let events;
        (ledger, HeaderEffect { events, .. }) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch3,
                &epoch4,
                &epoch_slots(epoch4.epoch()),
            )
            .unwrap();
        assert!(!epoch_snapshot_contains(
            &declaration_id,
            4.into(),
            &ledger,
            &config
        ));
        assert_eq!(
            count_removal_events(events, declaration_id),
            0,
            "the declaration must not be removed at `withdraw_at`"
        );
        assert!(ledger.get_declaration(&declaration_id).is_some());

        let active_op = SDPActiveOp {
            declaration_id,
            nonce: Nonce::new(Epoch::new(0), 2),
            metadata: ActivityMetadata::Blend(Box::new(generate_activity_proof(
                &zk_key,
                &epoch3,
                &epoch_slots(epoch3.epoch()),
                &epoch4,
                &config.service_rewards_params.blend,
            ))),
        };
        let proof_active = Ed25519Signature::zero();
        let signed_operation_active =
            SignedOperation::new(active_op, proof_active).into_state_trusted();
        ledger = ledger
            .apply_active_msg(signed_operation_active, &config)
            .map(|(sdp_ledger, _)| sdp_ledger)
            .expect("the report attesting `withdraw_at - 1` must be accepted at `withdraw_at`");

        // Epoch 5 (`withdraw_at + 1`): the epoch-3 reward is distributed and
        // the declaration removed in the same header, in that order.
        let epoch5 = next_epoch_state(5.into(), &ledger, &config);
        let (ledger, effect) = ledger
            .try_apply_header(
                &config,
                &config,
                &epoch4,
                &epoch5,
                &epoch_slots(epoch5.epoch()),
            )
            .unwrap();
        let received: Vec<&Note> = effect
            .reward_notes
            .iter()
            .filter(|note| note.public_key == zk_key.to_public_key())
            .collect();
        assert_eq!(
            received.len(),
            1,
            "the withdrawing provider must be paid for its last served epoch"
        );
        assert_eq!(received[0].value, income);
        assert!(matches!(
            effect.events.first(),
            Some(HeaderEvent::SdpRewardDistributed { .. })
        ));
        assert!(matches!(
            effect.events.last(),
            Some(HeaderEvent::SdpDeclarationRemoved { .. })
        ));
        assert_eq!(count_removal_events(effect.events, declaration_id), 1);
        assert!(
            ledger.get_declaration(&declaration_id).is_none(),
            "declaration must be removed the epoch after `withdraw_at`"
        );
    }

    fn count_removal_events(events: Vec<HeaderEvent>, declaration_id: DeclarationId) -> usize {
        events
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    HeaderEvent::SdpDeclarationRemoved { declaration_id: d, .. } if *d == declaration_id
                )
            })
            .count()
    }
}
