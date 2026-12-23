use std::{
    collections::{BTreeMap, HashSet},
    hash::BuildHasher,
    time::Duration,
};

use lb_core::mantle::notes::NoteNullifier;
use lb_key_management_system_service::keys::UnsecuredZkKey;
use lb_wallet::OwnedNote;
use lb_zktransfer::MAX_INPUTS;
use tokio::time::sleep;
use tracing::{info, warn};

use crate::{
    common::wallet::{
        TrackedWalletKeysBySource, WalletBalance, WalletId, WalletOutputState, WalletUtxos,
        scanner::accounting::ScannerAccounting,
    },
    cucumber::{
        error::StepError,
        fee_reserve::{SCENARIO_FEE_ACCOUNT_NAME, ScenarioFeeState},
        wallet::{
            TARGET, WalletStateView,
            best_node::{BestNodeInfo, get_best_node_info},
        },
        world::{CucumberWorld, WalletInfo, WalletType},
    },
};

/// We need to allow sufficient time for wallet scanner catch up, as node sync
/// may be in turmpoil and the wallet scsanner will only go ahead if the
/// majority nodes are synced. This is prevelant in large local-run or
/// devent-linked scenarios and will not impact CI.
const CURRENT_WALLET_STATE_CATCH_UP_TIMEOUT: Duration = Duration::from_mins(5);

/// Return currently available UTXOs for all user wallets.
///
/// The result comes from TF wallet tracking, not directly from the node wallet
/// API. Before reading it, this waits for wallet-feed sources to reach the
/// minimum heights required by the wallets' connected nodes.
pub async fn current_available_utxos_for_user_wallets(
    world: &mut CucumberWorld,
    step: &str,
) -> Result<WalletUtxos, StepError> {
    let wallets = world.all_user_wallets();
    let mut wallet_keys = build_tracked_wallet_keys(world, step, &wallets)?;
    add_scenario_fee_wallet_keys(world, &mut wallet_keys);

    current_available_utxos_for_wallet_keys_with_requirements(world, &wallet_keys).await
}

/// Return the UTXOs of all user wallets at the genesis block, their paths
/// leading to the genesis note set roots.
pub fn genesis_utxos_for_user_wallets(
    world: &CucumberWorld,
    step: &str,
) -> Result<WalletUtxos, StepError> {
    let wallets = world.all_user_wallets();
    let mut wallet_keys = build_tracked_wallet_keys(world, step, &wallets)?;
    add_scenario_fee_wallet_keys(world, &mut wallet_keys);

    // One accounting per source, as the scanner does: the scenario fee key is
    // tracked once per source under distinct wallet ids.
    wallet_keys
        .batches()
        .try_fold(WalletUtxos::new(), |mut utxos, batch| {
            let accounting = ScannerAccounting::new(
                batch.wallet_keys().to_vec(),
                &world.chain.genesis_block_utxos,
            )
            .map_err(|error| StepError::LogicalError {
                message: format!("Step `{step}` error: genesis wallet accounting failed: {error}"),
            })?;
            utxos.extend(accounting.wallet_utxos());
            Ok(utxos)
        })
}

/// Return currently available UTXOs for one named wallet.
pub async fn current_available_utxos_for_wallet(
    world: &mut CucumberWorld,
    step: &str,
    wallet_name: &str,
) -> Result<Vec<OwnedNote>, StepError> {
    Ok(current_wallet_state(world, step, wallet_name)
        .await?
        .into_available_utxos())
}

/// Return one balance view for a resolved wallet.
pub async fn current_wallet_output_balance(
    world: &mut CucumberWorld,
    _step: &str,
    wallet: &WalletInfo,
    wallet_state_type: WalletOutputState,
) -> Result<WalletBalance, StepError> {
    // The change of a PoW claim is a note only the claiming node's wallet
    // knows the opening of, so a mining wallet is read from its node too.
    let is_mining_wallet = world
        .mining_claim_addresses
        .values()
        .any(|claim_address| wallet.public_key().ok() == Some(*claim_address));
    if wallet.is_node_wallet() || is_mining_wallet {
        let node =
            world
                .nodes_info
                .get(&wallet.node_name)
                .ok_or_else(|| StepError::LogicalError {
                    message: format!(
                        "Node '{}' for wallet '{}' not found",
                        wallet.node_name, wallet.wallet_name
                    ),
                })?;
        let client = node.client.clone();
        let balance_response = client.wallet_balance(wallet.public_key()?, None).await;

        return Ok(match balance_response {
            Ok(balance) if wallet_state_type == WalletOutputState::OnChain => WalletBalance {
                output_count: balance.notes.len(),
                value: balance.balance,
            },
            Ok(_) | Err(_) => WalletBalance::default(),
        });
    }

    current_wallet_state_for_wallet(world, wallet)
        .await
        .map(|observation| observation.balance(wallet_state_type))
}

/// Return one balance view for a wallet name.
pub async fn current_wallet_balance(
    world: &mut CucumberWorld,
    step: &str,
    wallet_name: &str,
    wallet_state_type: WalletOutputState,
) -> Result<WalletBalance, StepError> {
    Ok(current_wallet_state(world, step, wallet_name)
        .await?
        .balance(wallet_state_type))
}

/// Return wallet-state views for the provided wallets.
///
/// This waits only for the feed sources needed by these wallets, then reads the
/// tracked state for their keys.
pub async fn current_wallet_states_for_wallets(
    world: &mut CucumberWorld,
    step: &str,
    wallets: &[WalletInfo],
) -> Result<BTreeMap<WalletId, WalletStateView>, StepError> {
    let wallet_keys = build_tracked_wallet_keys(world, step, wallets)?;

    current_wallet_state_views(world, &wallet_keys).await
}

/// Return the current tracked state for one wallet, including reserved outputs.
pub async fn current_wallet_available_state(
    world: &mut CucumberWorld,
    wallet_name: &str,
) -> Result<WalletStateView, StepError> {
    let wallet = world.resolve_wallet(wallet_name)?;
    current_wallet_state_for_wallet(world, &wallet).await
}

async fn current_available_utxos_for_wallet_keys_with_requirements(
    world: &mut CucumberWorld,
    wallet_keys: &TrackedWalletKeysBySource,
) -> Result<WalletUtxos, StepError> {
    let observations = current_wallet_state_views(world, wallet_keys).await?;

    Ok(observations
        .into_iter()
        .map(|(wallet_name, observation)| (wallet_name, observation.into_available_utxos()))
        .collect())
}

pub async fn current_wallet_state(
    world: &mut CucumberWorld,
    step: &str,
    wallet_name: &str,
) -> Result<WalletStateView, StepError> {
    let wallet = world.resolve_wallet(wallet_name).inspect_err(|e| {
        warn!(target: TARGET, "Step `{}` error: {e}", step);
    })?;

    current_wallet_state_for_wallet(world, &wallet).await
}

async fn current_wallet_state_for_wallet(
    world: &mut CucumberWorld,
    wallet: &WalletInfo,
) -> Result<WalletStateView, StepError> {
    let wallet_keys = build_tracked_wallet_keys(world, "", std::slice::from_ref(wallet))?;

    current_wallet_state_for_keys(world, wallet.wallet_name.as_str(), &wallet_keys).await
}

pub async fn current_wallet_state_for_key(
    world: &mut CucumberWorld,
    wallet_name: &str,
    wallet_key: UnsecuredZkKey,
) -> Result<WalletStateView, StepError> {
    let wallet_keys = tracked_wallet_keys_for_all_active_sources(world, wallet_name, &wallet_key);

    current_wallet_state_for_keys(world, wallet_name, &wallet_keys).await
}

async fn current_wallet_state_for_keys(
    world: &mut CucumberWorld,
    wallet_name: &str,
    wallet_keys: &TrackedWalletKeysBySource,
) -> Result<WalletStateView, StepError> {
    let observations = current_wallet_state_views(world, wallet_keys).await?;

    observations
        .into_values()
        .next()
        .ok_or_else(|| StepError::LogicalError {
            message: format!("Wallet state for `{wallet_name}` is not tracked"),
        })
}

async fn current_wallet_state_views(
    world: &mut CucumberWorld,
    wallet_keys: &TrackedWalletKeysBySource,
) -> Result<BTreeMap<WalletId, WalletStateView>, StepError> {
    world
        .wait_for_wallet_scanner_catch_up(CURRENT_WALLET_STATE_CATCH_UP_TIMEOUT)
        .await?;

    let mut observations = world.with_wallets(|wallets| {
        wallets.current_wallet_states(wallet_keys.wallet_keys().cloned())
    })?;

    apply_scenario_fee_observations(world, &mut observations);

    Ok(observations)
}

fn build_tracked_wallet_keys(
    world: &CucumberWorld,
    step: &str,
    wallets: &[WalletInfo],
) -> Result<TrackedWalletKeysBySource, StepError> {
    let mut wallet_keys = TrackedWalletKeysBySource::new();

    for wallet in wallets {
        let group_key = world
            .fork_groups
            .mapping()
            .get(&wallet.node_name)
            .cloned()
            .unwrap_or_default();
        let wallet_pk = wallet.public_key().inspect_err(|e| {
            warn!(target: TARGET, "Step `{}` error: {e}", step);
        })?;

        // The scanner derives nullifiers and proves with the secret key, so
        // node funding wallets are not tracked.
        let WalletType::User { wallet_account } = &wallet.wallet_type else {
            warn!(
                target: TARGET,
                "Step `{}`: node wallet `{}` ({wallet_pk:?}) is not tracked by the scanner",
                step,
                wallet.wallet_name
            );
            continue;
        };

        wallet_keys.add_wallet(
            group_key,
            wallet.wallet_name.clone(),
            UnsecuredZkKey::new(*wallet_account.secret_key.as_fr()),
        );
    }

    Ok(wallet_keys)
}

fn tracked_wallet_keys_for_all_active_sources(
    world: &CucumberWorld,
    wallet_name: &str,
    wallet_key: &UnsecuredZkKey,
) -> TrackedWalletKeysBySource {
    let mut wallet_keys = TrackedWalletKeysBySource::new();

    for source_id in active_wallet_feed_source_ids(world) {
        wallet_keys.add_wallet(source_id, wallet_name, wallet_key.clone());
    }

    if wallet_keys.batches().next().is_none() {
        wallet_keys.add_wallet("", wallet_name, wallet_key.clone());
    }

    wallet_keys
}

fn active_wallet_feed_source_ids(world: &CucumberWorld) -> Vec<String> {
    world
        .nodes_info
        .keys()
        .map(|node_name| wallet_feed_source_id(world, node_name).to_owned())
        .collect()
}

fn wallet_feed_source_id<'a>(world: &'a CucumberWorld, node_name: &str) -> &'a str {
    world
        .fork_groups
        .mapping()
        .get(node_name)
        .map_or("", String::as_str)
}

fn add_scenario_fee_wallet_keys(
    world: &CucumberWorld,
    wallet_keys: &mut TrackedWalletKeysBySource,
) {
    let Some(fee_wallet_account) = world.wallet_registry.fee_state.wallet_account.clone() else {
        return;
    };

    wallet_keys.add_wallet_for_each_source(
        SCENARIO_FEE_ACCOUNT_NAME,
        &UnsecuredZkKey::new(*fee_wallet_account.secret_key.as_fr()),
    );
}

fn apply_scenario_fee_observations(
    world: &CucumberWorld,
    observations: &mut BTreeMap<WalletId, WalletStateView>,
) {
    for (wallet_id, observation) in observations.iter_mut() {
        if ScenarioFeeState::owns_wallet_name(wallet_id.as_str()) {
            *observation = world
                .wallet_registry
                .fee_state
                .state_observation_for(wallet_id.clone(), observation.clone());
        }
    }
}

/// Wait until a wallet can safely produce a transaction with the requested
/// value/output shape.
///
/// The check combines majority-tip selection, tracked-wallet state, already
/// reserved inputs, and optional per-transaction UTXO size requirements.
#[expect(clippy::too_many_arguments, reason = "Need all args")]
pub async fn wait_wallet_send_ready<S: BuildHasher + Sync>(
    world: &mut CucumberWorld,
    step: &str,
    wallet_name: &str,
    timeout_seconds: u64,
    required_available: u64,
    readiness: WalletSendReadiness,
    available_utxos: &mut WalletUtxos,
    used_input_note_ids: &HashSet<NoteNullifier, S>,
) -> Result<BestNodeInfo, StepError> {
    wait_wallet_send_ready_with_callback(
        world,
        step,
        wallet_name,
        timeout_seconds,
        required_available,
        readiness,
        available_utxos,
        used_input_note_ids,
        |_| Ok(()),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "Wallet readiness preserves the existing selection context and adds a per-poll maintenance hook"
)]
pub(crate) async fn wait_wallet_send_ready_with_callback<S, F>(
    world: &mut CucumberWorld,
    step: &str,
    wallet_name: &str,
    timeout_seconds: u64,
    required_available: u64,
    readiness: WalletSendReadiness,
    available_utxos: &mut WalletUtxos,
    used_input_note_ids: &HashSet<NoteNullifier, S>,
    mut before_poll: F,
) -> Result<BestNodeInfo, StepError>
where
    S: BuildHasher + Sync,
    F: FnMut(&mut CucumberWorld) -> Result<(), StepError>,
{
    let start = tokio::time::Instant::now();

    let (min_required_outputs, min_value_per_transaction) = readiness.get_minimums();
    let mut last_msg = String::new();

    // A node wallet is not scanned: its node selects the inputs, so readiness
    // is its node's balance.
    let wallet = world.resolve_wallet(wallet_name)?;

    if wallet.is_node_wallet() {
        let mut last_available_value = 0u64;

        while start.elapsed() < Duration::from_secs(timeout_seconds) {
            let best_node_info =
                get_best_node_info(world, wallet_name, Some(&mut last_msg)).await?;

            last_available_value =
                current_wallet_output_balance(world, step, &wallet, WalletOutputState::OnChain)
                    .await?
                    .value;

            if last_available_value >= required_available {
                return Ok(best_node_info);
            }

            sleep(Duration::from_millis(300)).await;
        }

        return Err(StepError::StepFail {
            message: format!(
                "Timed out waiting for node wallet '{wallet_name}' to hold {required_available}, \
                last observed: {last_available_value}"
            ),
        });
    }

    // Observe the sender and its fee sponsor at the same scanner height.
    let mut wallet_keys = build_tracked_wallet_keys(world, step, std::slice::from_ref(&wallet))?;
    add_scenario_fee_wallet_keys(world, &mut wallet_keys);

    let source = wallet_feed_source_id(world, &wallet.node_name);
    let fee_wallet_name = world
        .wallet_registry
        .fee_state
        .wallet_account
        .as_ref()
        .map(|_| ScenarioFeeState::wallet_name_for_group(source));

    let mut available = WalletBalance::default();
    let mut eligible = WalletBalance::default();
    let mut sponsor_outputs = None;

    while start.elapsed() < Duration::from_secs(timeout_seconds) {
        before_poll(world)?;

        let best_node_info = get_best_node_info(world, wallet_name, Some(&mut last_msg)).await?;
        let mut fresh =
            current_available_utxos_for_wallet_keys_with_requirements(world, &wallet_keys).await?;

        if let Some(name) = &fee_wallet_name {
            let fee_notes = fresh
                .get(name.as_str())
                .ok_or_else(|| StepError::LogicalError {
                    message: format!("Scenario fee account `{name}` missing from wallet scan"),
                })?;

            sponsor_outputs = Some(fee_notes.len());
        }

        let notes = fresh.get_mut(wallet_name).ok_or(StepError::MissingWallet)?;
        let available_count = notes.len();

        notes.retain(|utxo| !used_input_note_ids.contains(&utxo.nullifier));
        let filtered_count = available_count - notes.len();

        if filtered_count > 0 {
            warn!(
                target: TARGET,
                "Wallet '{wallet_name}' readiness filtered {filtered_count} previously used UTXO(s) \
                from {available_count} available candidate(s)"
            );
        }

        notes.sort_by_key(|utxo| utxo.note.value);

        available = WalletBalance::from_utxos(notes);
        eligible = readiness.eligible_balance(notes.iter().map(|utxo| utxo.note.value));

        if readiness.is_ready(eligible, required_available, sponsor_outputs) {
            log_available_utxos(&fresh);
            available_utxos.extend(fresh);

            return Ok(best_node_info);
        }

        sleep(Duration::from_millis(300)).await;
    }

    let sponsor =
        sponsor_outputs.map_or_else(String::new, |count| format!(", sponsor outputs={count}"));

    Err(StepError::StepFail {
        message: format!(
            "Timed out waiting for wallet '{wallet_name}' send readiness: \
            required {min_required_outputs} eligible UTXO(s) with value >= \
            {min_value_per_transaction} and eligible value >= {required_available}; \
            last observed: available={}/{}, eligible={}/{}{sponsor}",
            available.output_count, available.value, eligible.output_count, eligible.value
        ),
    })
}

fn log_available_utxos(available_utxos: &WalletUtxos) {
    for (name, utxos) in available_utxos {
        let balance = WalletBalance::from_utxos(utxos);

        info!(
            target: TARGET,
            "Wallet `{}` has {} available UTXOs with total value of {} units",
            name.as_str(), balance.output_count, balance.value
        );
    }
}

/// Indicates the readiness of a wallet to send transactions, either by having a
/// sufficient batch of eligible UTXOs or by having a total value available.
#[derive(Clone, Copy, Debug)]
pub enum WalletSendReadiness {
    EligibleUtxoBatch {
        min_required_outputs: usize,
        min_value_per_transaction: u64,
    },
    TotalValueOnly,
    /// The value available to a single transaction: what the largest
    /// `MAX_INPUTS` notes hold, as a `ZkTransfer` spends no more notes than
    /// that. The total value of the wallet can cover a transaction its notes
    /// cannot fund, while change it is waiting for is not spendable yet.
    SingleTransaction,
}

impl WalletSendReadiness {
    /// A single transfer may combine notes. A batch spends from one snapshot,
    /// so the next transaction cannot use the previous transaction's change.
    pub(crate) const fn for_transactions(count: usize, value: u64) -> Self {
        if count > 1 {
            Self::EligibleUtxoBatch {
                min_required_outputs: count,
                min_value_per_transaction: value,
            }
        } else {
            Self::SingleTransaction
        }
    }

    fn eligible_balance(
        &self,
        sorted_values: impl DoubleEndedIterator<Item = u64>,
    ) -> WalletBalance {
        let (_, minimum) = self.get_minimums();
        let mut balance = WalletBalance::default();

        // Count the largest inputs first, as for a single transaction.
        for value in sorted_values
            .rev()
            .take_while(|value| *value >= minimum)
            .take(self.max_inputs())
        {
            balance.output_count += 1;
            balance.value += value;
        }

        balance
    }

    fn is_ready(
        &self,
        eligible: WalletBalance,
        required: u64,
        sponsor_outputs: Option<usize>,
    ) -> bool {
        let (count, _) = self.get_minimums();

        // A sponsored batch also consumes a separate fee input per transaction.
        // The builder still checks the actual fees.
        eligible.output_count >= count
            && eligible.value >= required
            && sponsor_outputs.is_none_or(|outputs| outputs >= count)
    }

    /// Helper function to destructure minimum readiness requirements
    #[must_use]
    pub const fn get_minimums(&self) -> (usize, u64) {
        match self {
            Self::EligibleUtxoBatch {
                min_required_outputs,
                min_value_per_transaction,
            } => (*min_required_outputs, *min_value_per_transaction),
            Self::TotalValueOnly | Self::SingleTransaction => (1, 1),
        }
    }

    /// How many of the eligible notes, the largest first, count towards the
    /// required value.
    #[must_use]
    pub const fn max_inputs(&self) -> usize {
        match self {
            Self::EligibleUtxoBatch { .. } | Self::TotalValueOnly => usize::MAX,
            Self::SingleTransaction => MAX_INPUTS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WalletSendReadiness;

    fn ready(count: usize, value: u64, available: &[u64], sponsor_outputs: Option<usize>) -> bool {
        let readiness = WalletSendReadiness::for_transactions(count, value);
        let eligible = readiness.eligible_balance(available.iter().copied());

        readiness.is_ready(eligible, count as u64 * value, sponsor_outputs)
    }

    #[test]
    fn batch_waits_for_the_second_spendable_note() {
        // The change from the first send is still pending.
        assert!(!ready(2, 250, &[500], Some(2)));
        assert!(!ready(2, 250, &[249, 500], Some(2)));

        assert!(ready(2, 250, &[250, 500], Some(2)));
    }

    #[test]
    fn sponsored_batch_needs_a_fee_note_per_send() {
        assert!(!ready(2, 250, &[500, 500], Some(1)));
        assert!(ready(2, 250, &[500, 500], Some(2)));

        assert!(ready(2, 250, &[500, 500], None));
    }

    #[test]
    fn single_payment_can_join_smaller_notes() {
        assert!(ready(1, 3000, &[1000, 1000, 1000], Some(1)));
    }
}
