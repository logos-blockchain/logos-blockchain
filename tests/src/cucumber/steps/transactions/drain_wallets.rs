use std::{
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    time::Duration,
};

use lb_config::deployment::GAS_PROFILE;
use lb_core::mantle::{
    Note,
    gas::GasCost,
    note_set::NoteSetIndex,
    notes::NoteNullifier,
    transactions::{
        GasPrices, MantleTxBuilder, OpProofs,
        tx_list::ops::{OpsContext, OpsGasContext},
    },
};
use lb_groth16::Fr;
use lb_key_management_system_service::keys::ZkPublicKey;
use lb_mmr::MerklePath;
use lb_wallet::{DEFAULT_FEE_MARGIN_PERCENT, OwnedNote};
use lb_zktransfer::MAX_INPUTS;
use tracing::{info, warn};

use crate::{
    common::wallet::{
        WalletId, WalletInputSelectionStrategy, WalletTransactionIntent,
        extend_wallet_funding_inputs,
    },
    cucumber::{
        error::{StepError, StepResult},
        steps::TARGET,
        utils::{pk_to_hex, tx_hash_to_hex},
        wallet::{
            checks::wait_for_observed_transaction_hashes,
            submissions::{
                prepare_user_wallet_transaction_submission_with_change_and_strategy,
                submit_node_wallet_transfer, submit_prepared_user_wallet_transaction,
                wait_for_transactions_inclusion,
            },
            sync::current_available_utxos_for_user_wallets,
        },
        world::{CucumberWorld, WalletInfo},
    },
};

const DRAIN_MAX_INPUTS_PER_TRANSACTION: usize = MAX_INPUTS;
const DRAIN_TRANSACTION_TIMEOUT: Duration = Duration::from_mins(3);

// Select the smallest low-value-first tranche that can pay its own fee,
// otherwise best effort.
fn select_tranche_utxos(
    utxos: &[OwnedNote],
    gas_prices: &GasPrices,
) -> Result<(Vec<OwnedNote>, u64, u64), StepError> {
    let mut fee_estimate;
    if utxos.len() <= DRAIN_MAX_INPUTS_PER_TRANSACTION {
        fee_estimate = estimate_drain_fee_with_inputs(utxos, gas_prices)?;
        return Ok((
            utxos.to_vec(),
            utxos.iter().map(|utxo| utxo.note.value).sum::<u64>(),
            fee_estimate,
        ));
    }

    let mut sorted_utxos = utxos.to_vec();
    sorted_utxos.sort_by_key(|utxo| utxo.note.value);

    let split_index = DRAIN_MAX_INPUTS_PER_TRANSACTION;

    let mut selected_set = sorted_utxos[..split_index].to_vec();
    let unselected_set = &sorted_utxos[split_index..];

    let mut selected_value = selected_set
        .iter()
        .fold(0u64, |total, utxo| total.saturating_add(utxo.note.value));

    fee_estimate = estimate_drain_fee_with_inputs(&selected_set, gas_prices)?;
    if selected_value > fee_estimate {
        return Ok((selected_set, selected_value, fee_estimate));
    }

    // Replace selected UTXOs progressively with every unselected UTXO.
    for (swap_offset, replacement) in unselected_set.iter().enumerate() {
        let selected_index = selected_set
            .len()
            .strict_sub(1)
            .strict_sub(swap_offset.strict_rem(selected_set.len()));

        selected_value = selected_value
            .saturating_sub(selected_set[selected_index].note.value)
            .saturating_add(replacement.note.value);

        selected_set[selected_index] = replacement.clone();

        fee_estimate = estimate_drain_fee_with_inputs(&selected_set, gas_prices)?;
        if selected_value > fee_estimate {
            return Ok((selected_set, selected_value, fee_estimate));
        }
    }

    Ok((selected_set, selected_value, fee_estimate))
}

#[expect(
    clippy::cognitive_complexity,
    reason = "Singular fn with multiple branches to handle drain logic."
)]
#[expect(clippy::too_many_lines, reason = "Test function.")]
pub async fn drain_user_wallet(
    world: &mut CucumberWorld,
    step: &str,
    sender: &WalletInfo,
    receiver_pk: ZkPublicKey,
) -> StepResult {
    let mut available = current_available_utxos_for_user_wallets(world, step).await?;
    let mut submitted = 0usize;
    let mut tx_hashes = HashSet::new();

    'drain: loop {
        let sender_utxos = available
            .get(sender.wallet_name.as_str())
            .cloned()
            .ok_or_else(|| StepError::LogicalError {
                message: format!("Wallet '{}' has no tracked UTXO state", sender.wallet_name),
            })?;
        if sender_utxos.is_empty() {
            info!(target: TARGET, "Drain wallet: `{}` has no outputs to drain", sender.wallet_name);
            break 'drain;
        }

        let mut fee_estimation_deficit = 0;
        'fee_retry: loop {
            let gas_prices = live_gas_prices(world, &sender.node_name, step).await?;
            let (tranche_utxos, tranche_total, fee_estimate) =
                select_tranche_utxos(&sender_utxos, &gas_prices)?;

            let fee = fee_estimate.saturating_add(fee_estimation_deficit);
            if fee >= tranche_total {
                info!(
                    target: TARGET,
                    "Drain wallet: `{}` has insufficient funds to cover fees, {fee}>={tranche_total}, {}",
                    sender.wallet_name,
                    sender.public_key_hex(),
                );
                break 'drain;
            }
            let amount = tranche_total.strict_sub(fee);
            info!(
                target: TARGET,
                "Drain wallet: `{}`, selected count: {}, amount: {amount}, estimated fee: {fee}",
                sender.wallet_name,
                tranche_utxos.len(),
            );

            let intent =
                WalletTransactionIntent::transfer(&[(receiver_pk, amount)]).map_err(|error| {
                    StepError::LogicalError {
                        message: error.to_string(),
                    }
                })?;
            let mut tranche_available = HashMap::new();
            tranche_available.insert(WalletId::new(sender.wallet_name.clone()), tranche_utxos);

            let prepared_response =
                prepare_user_wallet_transaction_submission_with_change_and_strategy(
                    world,
                    step,
                    &sender.wallet_name,
                    intent,
                    Some(&tranche_available),
                    Some(receiver_pk),
                    Some(gas_prices.clone()),
                    WalletInputSelectionStrategy::AllProvided,
                )
                .await;

            let prepared = match prepared_response {
                Ok(prepared) => prepared,
                Err(error) if is_wallet_funds_deficit(&error) => {
                    fee_estimation_deficit = fee_estimation_deficit.saturating_add(1);
                    info!(
                        target: TARGET,
                        "Drain wallet: `{}` fee estimate was too low during preparation; \
                         retrying with fee estimation deficit {}",
                        sender.wallet_name,
                        fee_estimation_deficit,
                    );
                    continue 'fee_retry;
                }
                Err(error) => return Err(error),
            };

            let submit_response = submit_prepared_user_wallet_transaction(
                world,
                step,
                prepared,
                OpProofs::empty(),
                None,
                Some(&mut available),
            )
            .await;
            match submit_response {
                Ok(tx_hash) => {
                    submitted = submitted.strict_add(1);
                    if !tx_hashes.insert(tx_hash) {
                        return Err(StepError::LogicalError {
                            message: format!(
                                "Drain wallet '{}' produced duplicate transaction {}",
                                sender.wallet_name,
                                tx_hash_to_hex(&tx_hash),
                            ),
                        });
                    }
                    info!(
                        target: TARGET,
                        "Drain wallet: Submitted tranche {submitted} from `{}` to `{}`: \
                        amount={amount}, fee={fee}, {}tx={}",
                        sender.wallet_name,
                        pk_to_hex(&receiver_pk),
                        if fee_estimation_deficit > 0 {
                            format!("fee_estimation_deficit={fee_estimation_deficit}, ")
                        } else {
                            String::new()
                        },
                        tx_hash_to_hex(&tx_hash),
                    );
                    break 'fee_retry;
                }
                Err(error) if is_wallet_funds_deficit(&error) => {
                    fee_estimation_deficit = fee_estimation_deficit.saturating_add(1);
                    info!(
                        target: TARGET,
                        "Drain wallet: `{}` fee estimate was too low during submission; \
                         retrying with fee estimation deficit {}",
                        sender.wallet_name,
                        fee_estimation_deficit,
                    );
                }
                Err(error) => return Err(error),
            }
        }
    }

    wait_for_observed_transaction_hashes(world, step, &tx_hashes, Duration::from_mins(10)).await
}

fn is_wallet_funds_deficit(error: &StepError) -> bool {
    let is_deficit = match error {
        StepError::WalletError(lb_wallet::WalletError::InsufficientFunds { .. })
        | StepError::FundsDeficit { .. } => true,

        StepError::CommonHttpError(lb_common_http_client::Error::Server(message))
        | StepError::WalletTransfer {
            source: lb_common_http_client::Error::Server(message),
            ..
        } => message.contains("Wallet does not have enough funds"),

        _ => false,
    };

    if !is_deficit {
        warn!(target: TARGET, "Drain wallet: submission is not retryable: {error}");
    }
    is_deficit
}

#[expect(
    clippy::cognitive_complexity,
    reason = "The drain flow keeps balance, fee, submission, and confirmation handling together"
)]
#[expect(clippy::too_many_lines, reason = "Test function.")]
pub async fn drain_node_wallet(
    world: &CucumberWorld,
    sender: &WalletInfo,
    receiver_pk: ZkPublicKey,
) -> StepResult {
    let node = world
        .nodes_info
        .get(&sender.node_name)
        .ok_or_else(|| StepError::LogicalError {
            message: format!(
                "Node '{}' for wallet '{}' not found",
                sender.node_name, sender.wallet_name
            ),
        })?;
    let balance_response = node.client.wallet_balance(sender.public_key()?, None).await;
    let Ok(mut balance) = balance_response else {
        info!(
            target: TARGET,
            "Drain wallet: `{}` has no funds yet, {}",
            sender.wallet_name,
            sender.public_key_hex(),
        );
        return Ok(());
    };
    info!(
        target: TARGET, "Drain wallet: `{}`, has {}/{} units",
        sender.wallet_name, balance.notes.len(), balance.balance
    );
    let mut remaining_tranches = balance
        .notes
        .len()
        .div_ceil(DRAIN_MAX_INPUTS_PER_TRANSACTION);
    let mut submitted = 0usize;

    while remaining_tranches > 0 {
        let input_count = balance.notes.len().min(DRAIN_MAX_INPUTS_PER_TRANSACTION);
        if input_count == 0 {
            break;
        }
        let input_count = NonZeroUsize::new(input_count).expect("may not be zero");
        let gas_prices = live_gas_prices(world, &sender.node_name, "drain node wallet").await?;
        let mut fee = estimate_drain_fee_with_values(input_count, balance.balance, &gas_prices)?;
        if fee >= balance.balance {
            info!(
                target: TARGET,
                "Drain wallet: `{}` has insufficient funds to cover fees, {fee}>={}, {}",
                sender.wallet_name,
                balance.balance,
                sender.public_key_hex(),
            );
            break;
        }
        let (tx_hash, amount) = loop {
            let amount = drain_amount(balance.balance, remaining_tranches, fee)?;
            info!(
                target: TARGET, "Drain wallet: `{}`, amount: {amount}, estimated fee: {fee}",
                sender.wallet_name,
            );
            // The node keeps its change, the scanner of the receiver could
            // never learn its opening.
            let submit_response = submit_node_wallet_transfer(
                world,
                &sender.wallet_name,
                receiver_pk,
                amount,
                sender.public_key()?,
            )
            .await;
            match submit_response {
                Ok(hash) => break (hash, amount),
                Err(e) => {
                    if is_wallet_funds_deficit(&e) {
                        let refreshed_gas_prices =
                            live_gas_prices(world, &sender.node_name, "drain node wallet").await?;
                        let refreshed_fee = estimate_drain_fee_with_values(
                            input_count,
                            balance.balance,
                            &refreshed_gas_prices,
                        )?;
                        let next_fee = refreshed_fee.max(fee.saturating_add(1));
                        info!(
                            target: TARGET,
                            "Drain wallet: `{}` fee estimate {fee} was too low during transfer; \
                             retrying with fee {next_fee} at refreshed gas prices",
                            sender.wallet_name,
                        );
                        fee = next_fee;
                    } else {
                        return Err(e);
                    }
                }
            }
        };
        wait_for_transactions_inclusion(&node.client, &[tx_hash], DRAIN_TRANSACTION_TIMEOUT)
            .await?;

        submitted = submitted.strict_add(1);
        remaining_tranches = remaining_tranches.saturating_sub(1);
        let balance_response = node.client.wallet_balance(sender.public_key()?, None).await;
        let Ok(refreshed_balance) = balance_response else {
            info!(
                target: TARGET,
                "Drain wallet: `{}` has no funds remaining, {}",
                sender.wallet_name,
                sender.public_key_hex(),
            );
            break;
        };
        balance = refreshed_balance;
        info!(
            target: TARGET,
            "Drain wallet: Drained tranche {submitted} from `{}` to `{}`: amount={amount}, tx={}",
            sender.wallet_name,
            pk_to_hex(&receiver_pk),
            tx_hash_to_hex(&tx_hash),
        );
    }

    Ok(())
}

pub async fn drain_all_node_wallets(
    world: &CucumberWorld,
    node_name: &str,
    receiver_wallet_name: &str,
) -> StepResult {
    if world
        .wallet_registry
        .fee_state
        .sponsored_genesis_account
        .is_some()
    {
        return Err(StepError::LogicalError {
            message: "Draining user wallets with sponsored fee accounts not supported".to_owned(),
        });
    }

    let receiver_pk = world.resolve_recipient(receiver_wallet_name)?.public_key;
    let node_wallets = world
        .all_node_wallets()
        .into_iter()
        .filter(|wallet| {
            wallet.node_name == node_name && wallet.wallet_name != receiver_wallet_name
        })
        .collect::<Vec<_>>();

    if node_wallets.is_empty() {
        return Err(StepError::LogicalError {
            message: format!("No wallets found for node `{node_name}`"),
        });
    }

    info!(target: TARGET, "Drain node wallets...");
    for wallet in node_wallets {
        drain_node_wallet(world, &wallet, receiver_pk).await?;
    }

    Ok(())
}

fn drain_amount(total: u64, tranches: usize, fee: u64) -> Result<u64, StepError> {
    let fee_total = fee
        .checked_mul(tranches as u64)
        .ok_or_else(|| StepError::LogicalError {
            message: "Drain fee total overflowed".to_owned(),
        })?;
    let distributable = total.checked_sub(fee_total).ok_or_else(|| {
        StepError::WalletError(lb_wallet::WalletError::InsufficientFunds { available: total })
    })?;
    let amount = distributable.strict_div(tranches as u64);
    if amount == 0 {
        return Err(StepError::LogicalError {
            message: "Drain amount after fees is zero".to_owned(),
        });
    }
    Ok(amount)
}

fn estimate_drain_fee_with_values(
    input_count: NonZeroUsize,
    value: u64,
    gas_prices: &GasPrices,
) -> Result<u64, StepError> {
    let input_value = value.strict_div(input_count.get() as u64);
    let input_utxos = (0..input_count.get())
        .map(|index| OwnedNote {
            note: Note::new(input_value, Fr::from(index as u64), ZkPublicKey::zero()),
            note_set: NoteSetIndex::Ledger,
            nullifier: NoteNullifier(Fr::from(index as u64)),
            path: MerklePath::try_new(index, Vec::new()).expect("an empty path is bounded"),
        })
        .collect::<Vec<_>>();

    let mandatory_fee = estimate_drain_fee_with_inputs(&input_utxos, gas_prices)?;
    add_priority_fee_reserve(mandatory_fee, DEFAULT_FEE_MARGIN_PERCENT)
}

fn add_priority_fee_reserve(
    mandatory_fee: u64,
    priority_fee_percent: u64,
) -> Result<u64, StepError> {
    let mandatory_fee = u128::from(mandatory_fee);
    let priority_fee = mandatory_fee
        .checked_mul(u128::from(priority_fee_percent))
        .and_then(|fee| fee.checked_add(99))
        .ok_or_else(|| StepError::LogicalError {
            message: "Drain priority fee estimate overflowed".to_owned(),
        })?
        / 100;
    u64::try_from(mandatory_fee.strict_add(priority_fee)).map_err(|_| StepError::LogicalError {
        message: "Drain fee estimate overflowed".to_owned(),
    })
}

fn estimate_drain_fee_with_inputs(
    input_utxos: &[OwnedNote],
    gas_prices: &GasPrices,
) -> Result<u64, StepError> {
    let builder = fee_estimate_builder()?;
    let builder = extend_wallet_funding_inputs(&builder, input_utxos).map_err(|error| {
        StepError::LogicalError {
            message: error.to_string(),
        }
    })?;
    finalize_fee(&builder, gas_prices)
}

fn fee_estimate_builder() -> Result<MantleTxBuilder, StepError> {
    MantleTxBuilder::new()
        // Simulate the receiver output. A correctly estimated drain consumes
        // the remaining input value as its fee and therefore has no change.
        .add_ledger_output(Note::new(0, Fr::from(0u64), ZkPublicKey::zero()))
        .map_err(|error| StepError::LogicalError {
            message: error.to_string(),
        })
}

fn finalize_fee(builder: &MantleTxBuilder, gas_prices: &GasPrices) -> Result<u64, StepError> {
    let context = OpsContext {
        gas_context: OpsGasContext::new(HashMap::new(), gas_prices.clone(), GAS_PROFILE),
    };
    builder
        .minimum_gas_cost(&context)
        .map(GasCost::into_inner)
        .map_err(|error| StepError::LogicalError {
            message: error.to_string(),
        })
}

async fn live_gas_prices(
    world: &CucumberWorld,
    node_name: &str,
    step: &str,
) -> Result<GasPrices, StepError> {
    let client = world.resolve_node_http_client(node_name)?;
    let prices = client
        .gas_prices(None)
        .await
        .map_err(|source| StepError::StepFail {
            message: format!(
                "Step `{step}` error: gas prices request failed for node `{node_name}`: {source}"
            ),
        })?;

    Ok(GasPrices {
        execution_base_gas_price: prices.execution_base_gas_price,
        storage_gas_price: prices.storage_gas_price,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wallet_transfer_error(message: &str) -> StepError {
        StepError::WalletTransfer {
            wallet_name: "WALLET".to_owned(),
            node_name: "NODE".to_owned(),
            source: lb_common_http_client::Error::Server(message.to_owned()),
        }
    }

    #[test]
    fn wallet_transfer_without_enough_funds_is_a_funds_deficit() {
        let error = wallet_transfer_error("Wallet does not have enough funds, available=0");

        assert!(is_wallet_funds_deficit(&error));
    }

    #[test]
    fn wallet_transfer_timeout_is_not_a_funds_deficit() {
        let error = wallet_transfer_error("Prepare transfer funds request timed out after 60s");

        assert!(!is_wallet_funds_deficit(&error));
    }

    #[test]
    fn drain_fee_estimate_uses_the_supplied_live_gas_prices() {
        let input_count = NonZeroUsize::new(2).expect("two is nonzero");
        let value = 10_000;
        let genesis_prices = GasPrices::new(0, 0);
        let increased_prices = GasPrices::new(2_000_000_000, 2_000_000_000);

        let genesis_fee =
            estimate_drain_fee_with_values(input_count, value, &genesis_prices).unwrap();
        let increased_fee =
            estimate_drain_fee_with_values(input_count, value, &increased_prices).unwrap();

        assert!(increased_fee > genesis_fee);
    }

    #[test]
    fn node_wallet_drain_estimate_includes_the_default_priority_fee_reserve() {
        let input_count = NonZeroUsize::new(1).expect("one is nonzero");
        let gas_prices = GasPrices::new(0, 0);

        let mandatory_fee = estimate_drain_fee_with_inputs(
            &[OwnedNote {
                note: Note::new(10_000, Fr::from(0u64), ZkPublicKey::zero()),
                note_set: NoteSetIndex::Ledger,
                nullifier: NoteNullifier(Fr::from(0u64)),
                path: MerklePath::try_new(0, Vec::new()).expect("an empty path is bounded"),
            }],
            &gas_prices,
        )
        .unwrap();
        let node_wallet_fee =
            estimate_drain_fee_with_values(input_count, 10_000, &gas_prices).unwrap();

        assert_eq!(
            node_wallet_fee,
            add_priority_fee_reserve(mandatory_fee, DEFAULT_FEE_MARGIN_PERCENT).unwrap()
        );
    }
}
