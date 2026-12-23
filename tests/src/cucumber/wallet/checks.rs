use std::{collections::HashSet, fmt::Display, time::Duration};

use lb_core::mantle::transactions::hash::TxHash;
use lb_key_management_system_service::keys::UnsecuredZkKey;
use thiserror::Error;
use tokio::{
    sync::watch,
    time::{Instant, sleep},
};
use tracing::{info, warn};

use crate::{
    common::wallet::{TrackedWallets, WalletBalance, WalletOutputState},
    cucumber::{
        error::{StepError, StepResult},
        fee_reserve::SCENARIO_FEE_ACCOUNT_NAME,
        wallet::{
            TARGET,
            best_node::{display_group_key, get_best_node_info},
            sync::{current_wallet_output_balance, current_wallet_state_for_key},
            wallet_output_state_label,
        },
        world::CucumberWorld,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WalletBalanceBounds {
    min_output_count: Option<usize>,
    max_output_count: Option<usize>,
    min_value: Option<u64>,
    max_value: Option<u64>,
}

impl WalletBalanceBounds {
    #[must_use]
    const fn new(
        min_output_count: Option<usize>,
        max_output_count: Option<usize>,
        min_value: Option<u64>,
        max_value: Option<u64>,
    ) -> Self {
        Self {
            min_output_count,
            max_output_count,
            min_value,
            max_value,
        }
    }

    fn validate(&self) -> Result<(), WalletBalanceBoundsError> {
        if self.min_output_count.is_none()
            && self.min_value.is_none()
            && self.max_output_count.is_none()
            && self.max_value.is_none()
        {
            return Err(WalletBalanceBoundsError::NoBounds);
        }

        if [
            self.min_output_count.is_some(),
            self.max_output_count.is_some(),
            self.min_value.is_some(),
            self.max_value.is_some(),
        ]
        .into_iter()
        .filter(|is_set| *is_set)
        .count()
            == 3
        {
            return Err(WalletBalanceBoundsError::MissingBound);
        }

        Ok(())
    }

    #[must_use]
    fn matches(&self, balance: WalletBalance) -> bool {
        bounds_match(
            balance.output_count,
            self.min_output_count,
            self.max_output_count,
        ) && bounds_match(balance.value, self.min_value, self.max_value)
    }

    #[must_use]
    fn exact_output_count(&self) -> bool {
        self.min_output_count
            .zip(self.max_output_count)
            .is_some_and(|(min, max)| min == max)
    }

    #[must_use]
    fn exact_value(&self) -> bool {
        self.min_value
            .zip(self.max_value)
            .is_some_and(|(min, max)| min == max)
    }

    #[must_use]
    const fn min_output_count(&self) -> Option<usize> {
        self.min_output_count
    }

    #[must_use]
    const fn max_output_count(&self) -> Option<usize> {
        self.max_output_count
    }

    #[must_use]
    const fn min_value(&self) -> Option<u64> {
        self.min_value
    }

    #[must_use]
    const fn max_value(&self) -> Option<u64> {
        self.max_value
    }
}

#[derive(Debug, Clone, Copy, Eq, Error, PartialEq)]
enum WalletBalanceBoundsError {
    #[error("at least one balance bound must be provided")]
    NoBounds,
    #[error("balance output-count and value bounds must be complete")]
    MissingBound,
}

/// Assert that TF's tracked wallet fees match the on-chain spend from the
/// sponsored fee account.
///
/// This catches accounting drift between locally reserved/submitted wallet fees
/// and the fee account balance observed from chain state.
pub async fn assert_tracked_wallet_fees_equal_sponsored_fee_account_spend(
    world: &mut CucumberWorld,
    step_value: &str,
) -> StepResult {
    let submitted_tx_hashes = world.with_wallets(TrackedWallets::submitted_tx_hashes)?;
    wait_for_observed_transaction_hashes(
        world,
        step_value,
        &submitted_tx_hashes,
        Duration::from_mins(2),
    )
    .await?;

    let sponsored_genesis_account = world
        .wallet_registry
        .fee_state
        .sponsored_genesis_account
        .ok_or_else(|| StepError::LogicalError {
            message: format!(
                "Step `{step_value}` error: no sponsored genesis fee account configured"
            ),
        })?;

    let fee_wallet_account = world
        .wallet_registry
        .fee_state
        .wallet_account
        .clone()
        .ok_or_else(|| StepError::LogicalError {
            message: format!(
                "Step `{step_value}` error: sponsored fee wallet account not initialized"
            ),
        })?;

    let initial_sponsored_balance = (sponsored_genesis_account.token_count.get() as u64)
        .strict_mul(sponsored_genesis_account.token_value.get());

    let fee_state = current_wallet_state_for_key(
        world,
        SCENARIO_FEE_ACCOUNT_NAME,
        UnsecuredZkKey::new(*fee_wallet_account.secret_key.as_fr()),
    )
    .await
    .inspect_err(|e| {
        warn!(target: TARGET, "Step `{}` error: {e}", step_value);
    })?;

    let current_sponsored_balance = fee_state.balance(WalletOutputState::OnChain).value;
    let sponsored_fee_account_spent = initial_sponsored_balance.checked_sub(current_sponsored_balance).ok_or_else(|| {
        StepError::LogicalError {
            message: format!(
                "Step `{step_value}` error: sponsored fee account balance increased from {initial_sponsored_balance} to {current_sponsored_balance}"
            ),
        }
    })?;

    let tracked_wallet_fees = world.with_wallets(TrackedWallets::total_tracked_spent_fees)?;

    if tracked_wallet_fees != sponsored_fee_account_spent {
        return Err(StepError::StepFail {
            message: format!(
                "Step `{step_value}` error: tracked wallet fees {tracked_wallet_fees} do not equal sponsored fee account spent {sponsored_fee_account_spent}"
            ),
        });
    }

    Ok(())
}

/// Wait until the wallet scanner has observed all expected transaction
/// hashes in blocks.
///
/// This checks inclusion through TF's observed-chain feed, not just successful
/// transaction submission to a node.
pub async fn wait_for_observed_transaction_hashes<S: Sync>(
    world: &mut CucumberWorld,
    step: &str,
    expected_hashes: &HashSet<TxHash, S>,
    timeout: Duration,
) -> Result<(), StepError> {
    wait_for_observed_transaction_hashes_inner(world, step, expected_hashes, timeout, None).await
}

/// Wait for transaction inclusion while also stopping when the owning
/// background task is cancelled.
pub async fn wait_for_observed_transaction_hashes_cancellable<S: Sync>(
    world: &mut CucumberWorld,
    step: &str,
    expected_hashes: &HashSet<TxHash, S>,
    timeout: Duration,
    cancellation: &mut watch::Receiver<bool>,
) -> Result<(), StepError> {
    wait_for_observed_transaction_hashes_inner(
        world,
        step,
        expected_hashes,
        timeout,
        Some(cancellation),
    )
    .await
}

async fn wait_for_observed_transaction_hashes_inner<S: Sync>(
    world: &CucumberWorld,
    step: &str,
    expected_hashes: &HashSet<TxHash, S>,
    timeout: Duration,
    mut cancellation: Option<&mut watch::Receiver<bool>>,
) -> Result<(), StepError> {
    let start = Instant::now();

    loop {
        let missing = world.missing_observed_transaction_hashes(expected_hashes);
        let observed = expected_hashes.len().saturating_sub(missing.len());

        if missing.is_empty() {
            info!(
                target: TARGET,
                "Step `{}` observed {}/{} submitted transaction hash(es) in chain blocks",
                step,
                observed,
                expected_hashes.len(),
            );

            return Ok(());
        }

        if cancellation
            .as_ref()
            .is_some_and(|receiver| *receiver.borrow())
        {
            return Err(StepError::BackgroundTaskCancelled);
        }

        if start.elapsed() >= timeout {
            let missing_set = missing.into_iter().collect::<HashSet<_>>();
            let scanner_status = world
                .scanner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .groups
                .values()
                .map(|group| {
                    format!(
                        "{}: source={:?} applied={} target={:?} status={:?} last_error={:?}",
                        display_group_key(&group.group_id),
                        group.source_node,
                        group.applied_height,
                        group.target_height,
                        group.status,
                        group.last_error
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ");

            let msg = format!(
                "Step `{step}` transaction inclusion timeout: submitted={} \
                chain_observed={observed} missing={} scanner={scanner_status}",
                expected_hashes.len(),
                missing_set.len(),
            );
            warn!(target: TARGET, "{msg}");

            return Err(StepError::Timeout { message: msg });
        }

        if let Some(receiver) = cancellation.as_deref_mut() {
            tokio::select! {
                changed = receiver.changed() => {
                    if changed.is_err() || *receiver.borrow() {
                        return Err(StepError::BackgroundTaskCancelled);
                    }
                }
                () = sleep(Duration::from_millis(250)) => {}
            }
        } else {
            sleep(Duration::from_millis(250)).await;
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "This function is more readable with explicit arguments rather than packing them into structs or tuples."
)]
/// Wait until a wallet balance matches the requested output-count/value bounds.
///
/// The balance is read from tracked wallet state at the selected best node, so
/// the assertion follows the same fork-group logic used by transaction steps.
pub async fn wait_for_wallet_output_state(
    world: &mut CucumberWorld,
    step: &str,
    wallet_name: String,
    min_coin_count: Option<&usize>,
    max_coin_count: Option<&usize>,
    min_token_value: Option<&u64>,
    max_token_value: Option<&u64>,
    time_out_seconds: u64,
    wallet_state_type: WalletOutputState,
) -> StepResult {
    let expected_bounds = wallet_balance_bounds(
        step,
        min_coin_count,
        max_coin_count,
        min_token_value,
        max_token_value,
    )
    .inspect_err(|error| {
        warn!(target: TARGET, "Step `{}` error: {error}", step);
    })?;

    let wallet = world
        .wallet_registry
        .wallet_info
        .get(&wallet_name)
        .ok_or(StepError::LogicalError {
            message: format!("wallet '{wallet_name}' not found in world state"),
        })?
        .clone();

    let start = Instant::now();
    let time_out = Duration::from_secs(time_out_seconds);
    let mut poll_count = 0usize;
    let wallet_state_label = wallet_output_state_label(wallet_state_type);
    let mut last_msg = String::new();

    loop {
        // Ensure we have a converged majority before proceeding
        let _best_node_info = get_best_node_info(world, &wallet_name, Some(&mut last_msg)).await?;
        let balance =
            current_wallet_output_balance(world, step, &wallet, wallet_state_type).await?;

        if conditions_met(
            &wallet_name,
            &wallet.node_name,
            balance,
            expected_bounds,
            wallet_state_type,
        ) {
            return Ok(());
        }

        if start.elapsed() >= time_out {
            let msg = format!(
                "Step `{step}` error: wallet '{wallet_name}/{}' has `outputs/units` = `{coin_count}/ \
                {value}`, expected `outputs/units` >= `{min_coin_count:?}/{min_token_value:?}` \
                or `outputs/units` <=`{max_coin_count:?}/{max_token_value:?}`",
                wallet.node_name,
                coin_count = balance.output_count,
                value = balance.value,
            );
            warn!(target: TARGET, "{msg}");
            return Err(StepError::StepFail { message: msg });
        }

        if poll_count.is_multiple_of(25) {
            info!(
                target: TARGET,
                "Waiting for wallet '{wallet_name}/{}' to have required '{wallet_state_label}' \
                coins, current count: {coin_count}, value: {value}",
                wallet.node_name,
                coin_count = balance.output_count,
                value = balance.value,
            );
        }
        poll_count = poll_count.strict_add(1);
        sleep(Duration::from_millis(200)).await;
    }
}

fn bounds_match<T: Copy + Ord>(actual: T, min: Option<T>, max: Option<T>) -> bool {
    min.is_none_or(|min| actual >= min) && max.is_none_or(|max| actual <= max)
}

fn bound_message<T: Display>(actual: T, min: Option<T>, max: Option<T>) -> Option<String> {
    match (min, max) {
        (Some(min), Some(max)) => Some(format!("{actual} >= {min} and <= {max}")),
        (Some(min), None) => Some(format!("{actual} >= {min}")),
        (None, Some(max)) => Some(format!("{actual} <= {max}")),
        (None, None) => None,
    }
}

fn wallet_balance_bounds(
    step: &str,
    min_coin_count: Option<&usize>,
    max_coin_count: Option<&usize>,
    min_token_value: Option<&u64>,
    max_token_value: Option<&u64>,
) -> Result<WalletBalanceBounds, StepError> {
    let bounds = WalletBalanceBounds::new(
        min_coin_count.copied(),
        max_coin_count.copied(),
        min_token_value.copied(),
        max_token_value.copied(),
    );

    bounds.validate().map_err(|error| StepError::LogicalError {
        message: match error {
            WalletBalanceBoundsError::NoBounds => {
                format!(
                    "Step `{step}` error: at least one of 'min_coin_count', 'max_coin_count', \
                    'min_token_value' or 'max_token_value' must be provided"
                )
            }
            WalletBalanceBoundsError::MissingBound => {
                format!(
                    "Step `{step}` error: missing one of 'min_coin_count', 'max_coin_count', \
                    'min_token_value' or 'max_token_value'"
                )
            }
        },
    })?;

    Ok(bounds)
}

fn conditions_met(
    wallet_name: &str,
    wallet_node_name: &str,
    observed_state: WalletBalance,
    expected_bounds: WalletBalanceBounds,
    wallet_state_type: WalletOutputState,
) -> bool {
    if !expected_bounds.matches(observed_state) {
        return false;
    }

    log_condition_match(
        wallet_name,
        wallet_node_name,
        observed_state,
        expected_bounds,
        wallet_state_type,
    );

    true
}

fn log_condition_match(
    wallet_name: &str,
    wallet_node_name: &str,
    observed_state: WalletBalance,
    expected_bounds: WalletBalanceBounds,
    wallet_state_type: WalletOutputState,
) {
    let exact_coin_count = expected_bounds.exact_output_count();
    let exact_value = expected_bounds.exact_value();

    if exact_coin_count || exact_value {
        log_exact_condition_match(
            wallet_name,
            wallet_node_name,
            observed_state,
            wallet_state_type,
            exact_coin_count,
            exact_value,
        );
    } else {
        log_ranged_condition_match(
            wallet_name,
            wallet_node_name,
            observed_state,
            expected_bounds,
            wallet_state_type,
        );
    }
}

fn log_exact_condition_match(
    wallet_name: &str,
    wallet_node_name: &str,
    observed_state: WalletBalance,
    wallet_state_type: WalletOutputState,
    exact_coin_count: bool,
    exact_value: bool,
) {
    let wallet_state_label = wallet_output_state_label(wallet_state_type);

    match (exact_coin_count, exact_value) {
        (true, true) => info!(
            target: TARGET,
            "Wallet '{wallet_name}/{wallet_node_name}' has required '{wallet_state_label}' coin count: \
            {} and token value: {}",
            observed_state.output_count,
            observed_state.value,
        ),
        (true, false) => info!(
            target: TARGET,
            "Wallet '{wallet_name}/{wallet_node_name}' has required '{wallet_state_label}' coin count: \
            {}",
            observed_state.output_count,
        ),
        (false, true) => info!(
            target: TARGET,
            "Wallet '{wallet_name}/{wallet_node_name}' has required '{wallet_state_label}' token value: \
            {}",
            observed_state.value,
        ),
        (false, false) => unreachable!(),
    }
}

fn log_ranged_condition_match(
    wallet_name: &str,
    wallet_node_name: &str,
    observed_state: WalletBalance,
    expected_bounds: WalletBalanceBounds,
    wallet_state_type: WalletOutputState,
) {
    let coin_count_message = bound_message(
        observed_state.output_count,
        expected_bounds.min_output_count(),
        expected_bounds.max_output_count(),
    );
    let value_message = bound_message(
        observed_state.value,
        expected_bounds.min_value(),
        expected_bounds.max_value(),
    );
    let wallet_state_label = wallet_output_state_label(wallet_state_type);

    match (coin_count_message, value_message) {
        (Some(coin_count_message), Some(value_message)) => info!(
            target: TARGET,
            "Wallet '{wallet_name}/{wallet_node_name}' has required '{wallet_state_label}' coin count: \
            {coin_count_message}, token value: {value_message}",
        ),
        (Some(coin_count_message), None) => info!(
            target: TARGET,
            "Wallet '{wallet_name}/{wallet_node_name}' has required '{wallet_state_label}' coin count: \
            {coin_count_message}",
        ),
        (None, Some(value_message)) => info!(
            target: TARGET,
            "Wallet '{wallet_name}/{wallet_node_name}' has required '{wallet_state_label}' token value: \
            {value_message}",
        ),
        (None, None) => unreachable!(),
    }
}

#[cfg(test)]
mod observed_transaction_hash_tests {
    use std::{collections::HashSet, time::Duration};

    use lb_core::mantle::transactions::hash::TxHash;
    use tokio::{sync::watch, task::yield_now, time::timeout};

    use super::{
        wait_for_observed_transaction_hashes, wait_for_observed_transaction_hashes_cancellable,
    };
    use crate::cucumber::{error::StepError, world::CucumberWorld};

    #[tokio::test]
    async fn cancellable_transaction_inclusion_wait_stops_promptly() {
        let mut world = CucumberWorld::default();
        let expected_hashes = HashSet::from([TxHash::default()]);
        let (cancellation_sender, mut cancellation_receiver) = watch::channel(false);

        let result = timeout(Duration::from_secs(1), async {
            let wait = wait_for_observed_transaction_hashes_cancellable(
                &mut world,
                "cancellation regression",
                &expected_hashes,
                Duration::from_secs(600),
                &mut cancellation_receiver,
            );
            tokio::pin!(wait);

            tokio::select! {
                biased;
                result = &mut wait => panic!("inclusion wait returned before cancellation: {result:?}"),
                () = yield_now() => {}
            }

            cancellation_sender
                .send(true)
                .expect("the inclusion wait should still hold the receiver");
            wait.await
        })
        .await
        .expect("cancelled inclusion wait should return promptly");

        assert!(matches!(result, Err(StepError::BackgroundTaskCancelled)));
    }

    #[tokio::test]
    async fn ordinary_transaction_inclusion_wait_keeps_timeout_diagnostics() {
        let mut world = CucumberWorld::default();
        let expected_hashes = HashSet::from([TxHash::default()]);

        let error = wait_for_observed_transaction_hashes(
            &mut world,
            "foreground timeout regression",
            &expected_hashes,
            Duration::ZERO,
        )
        .await
        .expect_err("unobserved transaction should time out");

        assert!(matches!(
            error,
            StepError::Timeout { message }
                if message.contains("transaction inclusion timeout: submitted=1 chain_observed=0 missing=1")
        ));
    }
}
