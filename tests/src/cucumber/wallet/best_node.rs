use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use hex::ToHex as _;
use lb_chain_service::CryptarchiaInfo;
use lb_testing_framework::{NodeHttpClient, is_truthy_env};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tracing::{info, warn};

use crate::cucumber::{
    defaults::CUCUMBER_VERBOSE_CONSOLE, error::StepError,
    steps::nodes::diagnostics::BlendDiagnosticEventLogger, wallet::TARGET, world::CucumberWorld,
};

const BEST_NODE_SELECTION_TIMEOUT: Duration = Duration::from_mins(3);
const BEST_NODE_SELECTION_POLL_INTERVAL: Duration = Duration::from_millis(200);
const BEST_NODE_SELECTION_LOG_INTERVAL: Duration = Duration::from_secs(5);
const BEST_NODE_SELECTION_TIMELINE_INTERVAL: Duration = Duration::from_mins(2);
const BEST_NODE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct BestNodeSelectionOptions<'a> {
    timeout: Option<Duration>,
    cancellation: Option<&'a watch::Receiver<bool>>,
    timeline_logger: Option<&'a BlendDiagnosticEventLogger>,
}

/// Best-node selection result, keyed by group name.
/// When no groups are configured the single key is the empty string "".
#[derive(Clone, Debug)]
pub struct BestNodeInfo {
    /// `group_name` -> best node in that group.
    pub best_nodes: HashMap<String, BestGroupNode>,
}

/// The winning node for one fork group.
#[derive(Clone, Debug)]
pub struct BestGroupNode {
    /// Logical node name (e.g. `NODE_1`).
    pub node_name: String,
    /// Chain tip header id at selection time (hex string, "0x...").
    pub tip: String,
    /// Chain height at selection time.
    pub height: u64,
    /// Consensus slot at selection time. Used by background scanners to avoid
    /// replaying the whole stream while preserving the existing best-node
    /// selection.
    pub slot: u64,
    /// All nodes in the selected group that shared this winning tip at
    /// resolution time. Includes `node_name`, sorted lexicographically, and
    /// deduplicated for stable fanout.
    pub same_tip_nodes: Vec<String>,
}

impl BestNodeInfo {
    /// Return the best node for the group that owns `wallet_node`,
    /// given the reverse-lookup map.
    #[must_use]
    pub fn for_wallet_node<'a>(
        &'a self,
        wallet_node: &str,
        node_to_group: &HashMap<String, String>,
    ) -> Option<&'a BestGroupNode> {
        node_to_group
            .get(wallet_node)
            .and_then(|group| self.best_nodes.get(group.as_str()))
            .or_else(|| self.best_nodes.get(""))
    }

    /// Return the best node for the group in which `wallet_name` resides.
    pub fn best_node_for_wallet<'a>(
        &'a self,
        world: &'a CucumberWorld,
        wallet_name: &str,
    ) -> Result<String, StepError> {
        let wallet_node_name = world.resolve_wallet_node_name(wallet_name)?;
        let Some(node) = self.for_wallet_node(&wallet_node_name, world.fork_groups.mapping())
        else {
            return Err(StepError::LogicalError {
                message: format!("Best node for '{wallet_name}' not found in world state"),
            });
        };
        let Some(node_info) = world.nodes_info.get(&node.node_name) else {
            return Err(StepError::LogicalError {
                message: format!("Best node '{}' not found in world state", node.node_name),
            });
        };
        Ok(node_info.name.clone())
    }

    pub fn best_node_for_group(&self, group_id: &str) -> Result<&BestGroupNode, StepError> {
        self.best_nodes
            .get(group_id)
            .or_else(|| self.best_nodes.get(""))
            .ok_or_else(|| StepError::LogicalError {
                message: format!(
                    "could not select a best node for group '{}'",
                    display_group_key(group_id)
                ),
            })
    }
}

/// Determine the best node to use for all block queries, with an optional hint
/// from a previous selection.
pub async fn sanitize_best_node_info<'a>(
    world: &'a CucumberWorld,
    wallet_name: &str,
    best_node_info: Option<&BestNodeInfo>,
) -> Result<(String, &'a NodeHttpClient, CryptarchiaInfo), StepError> {
    let wallet_node_name = world.resolve_wallet_node_name(wallet_name)?;

    let mut last_msg = String::new();
    if let Some(best_info) = best_node_info
        && let Some(node) =
            best_info.for_wallet_node(&wallet_node_name, world.fork_groups.mapping())
    {
        if let Some(selection) = resolve_cached_best_node(world, node).await? {
            return Ok(selection);
        }

        let refreshed = determine_best_node(world, &wallet_node_name, Some(&mut last_msg)).await?;
        return resolve_selected_best_node(world, &wallet_node_name, &refreshed).await;
    }

    let refreshed = determine_best_node(world, &wallet_node_name, Some(&mut last_msg)).await?;
    resolve_selected_best_node(world, &wallet_node_name, &refreshed).await
}

/// Determine the best node to query, scoped to the fork group that contains
/// `wallet_node_name`.
///
/// Falls back to all nodes when no groups are configured.
/// Nodes that do not respond within 2 seconds are excluded from the majority
/// denominator.
pub async fn determine_best_node(
    world: &CucumberWorld,
    wallet_node_name: &str,
    last_verbose_msg: Option<&mut String>,
) -> Result<BestNodeInfo, StepError> {
    let (group_key, mut candidates) = resolve_candidate_nodes(world, wallet_node_name)?;
    candidates.sort();

    if candidates.is_empty() {
        return Err(StepError::LogicalError {
            message: "No available nodes to query for UTXOs".to_owned(),
        });
    }

    let mut node_to_group = BTreeMap::new();
    if world.fork_groups.groups().is_empty() {
        for node_name in &candidates {
            node_to_group.insert(node_name.clone(), String::new());
        }
    } else {
        for node_name in &candidates {
            let group = world
                .fork_groups
                .mapping()
                .get(node_name)
                .ok_or(StepError::LogicalError {
                    message: format!("Node '{node_name}' is not in any configured node group"),
                })?
                .clone();
            node_to_group.insert(node_name.clone(), group);
        }
    }

    if !node_to_group.contains_key(wallet_node_name) {
        node_to_group.insert(wallet_node_name.to_owned(), group_key.clone());
    }

    let node_clients = candidates
        .iter()
        .filter_map(|node_name| {
            world
                .nodes_info
                .get(node_name)
                .map(|node| (node_name.clone(), node.client.clone()))
        })
        .collect::<BTreeMap<_, _>>();

    determine_best_node_from_clients(
        wallet_node_name,
        &node_to_group,
        &candidates,
        &node_clients,
        last_verbose_msg,
        None,
        BestNodeSelectionOptions {
            timeout: world.background_best_node_selection.timeout_override,
            cancellation: world.background_best_node_selection.cancellation.as_ref(),
            timeline_logger: world
                .background_best_node_selection
                .timeline_logger
                .as_ref(),
        },
    )
    .await
}

/// Get best-node info for the wallet's fork group.
/// Wait for and return the best-node selection for `wallet_name`.
///
/// The selected node is chosen from the wallet's fork group. The optional log
/// string suppresses repeated verbose messages while polling.
pub async fn get_best_node_info(
    world: &CucumberWorld,
    wallet_name: &str,
    last_verbose_msg: Option<&mut String>,
) -> Result<BestNodeInfo, StepError> {
    let wallet = world.resolve_wallet(wallet_name)?;
    determine_best_node(world, &wallet.node_name, last_verbose_msg).await
}

pub async fn get_best_node_info_from_clients(
    representative_wallet_name: &str,
    wallet_to_node: &BTreeMap<String, String>,
    node_to_group: &BTreeMap<String, String>,
    group_nodes: &[String],
    node_clients: &BTreeMap<String, NodeHttpClient>,
    last_verbose_msg: Option<&mut String>,
) -> Result<BestNodeInfo, StepError> {
    let wallet_node_name = wallet_to_node
        .get(representative_wallet_name)
        .ok_or_else(|| StepError::LogicalError {
            message: format!(
                "Representative wallet '{representative_wallet_name}' does not map to a node"
            ),
        })?;

    determine_best_node_from_clients(
        wallet_node_name,
        node_to_group,
        group_nodes,
        node_clients,
        last_verbose_msg,
        Some("scanner"),
        BestNodeSelectionOptions::default(),
    )
    .await
}

#[derive(Debug)]
struct NodeConsensusSnapshot {
    node_name: String,
    consensus: CryptarchiaInfo,
}

async fn resolve_selected_best_node<'a>(
    world: &'a CucumberWorld,
    wallet_node_name: &str,
    best_info: &BestNodeInfo,
) -> Result<(String, &'a NodeHttpClient, CryptarchiaInfo), StepError> {
    let selected = best_info
        .for_wallet_node(wallet_node_name, world.fork_groups.mapping())
        .ok_or(StepError::LogicalError {
            message: format!("No best-node entry found for wallet node '{wallet_node_name}'"),
        })?;

    let node_info = world
        .nodes_info
        .get(&selected.node_name)
        .ok_or(StepError::LogicalError {
            message: format!(
                "Best node '{}' not found in world state",
                selected.node_name
            ),
        })?;

    let consensus =
        node_info
            .client
            .consensus_info()
            .await
            .map_err(|_| StepError::LogicalError {
                message: "No available nodes to query for UTXOs".to_owned(),
            })?;

    Ok((
        selected.node_name.clone(),
        &node_info.client,
        consensus.cryptarchia_info,
    ))
}

async fn resolve_cached_best_node<'a>(
    world: &'a CucumberWorld,
    selected: &BestGroupNode,
) -> Result<Option<(String, &'a NodeHttpClient, CryptarchiaInfo)>, StepError> {
    let Some(node_info) = world.nodes_info.get(&selected.node_name) else {
        return Err(StepError::LogicalError {
            message: format!(
                "Best node '{}' not found in world state",
                selected.node_name
            ),
        });
    };

    let consensus =
        node_info
            .client
            .consensus_info()
            .await
            .map_err(|_| StepError::LogicalError {
                message: "No available nodes to query for UTXOs".to_owned(),
            })?;

    let selected_tip = normalize_header_id_str(&selected.tip);
    let live_tip = consensus.cryptarchia_info.tip.encode_hex::<String>();
    let tip_or_height_changed =
        selected_tip != live_tip || consensus.cryptarchia_info.height != selected.height;

    if tip_or_height_changed {
        return Ok(None);
    }

    Ok(Some((
        selected.node_name.clone(),
        &node_info.client,
        consensus.cryptarchia_info,
    )))
}

/// Group key display helper
#[must_use]
pub const fn display_group_key(group_key: &str) -> &str {
    if group_key.is_empty() {
        "<ungrouped>"
    } else {
        group_key
    }
}

fn resolve_candidate_nodes(
    world: &CucumberWorld,
    wallet_node_name: &str,
) -> Result<(String, Vec<String>), StepError> {
    if world.fork_groups.groups().is_empty() {
        let mut candidates = world.all_node_names();
        candidates.sort();
        return Ok((String::new(), candidates));
    }

    let group_name =
        world
            .fork_groups
            .mapping()
            .get(wallet_node_name)
            .ok_or(StepError::LogicalError {
                message: format!("Node '{wallet_node_name}' is not in any configured node group"),
            })?;

    let mut candidates = world
        .fork_groups
        .groups()
        .get(group_name)
        .ok_or(StepError::LogicalError {
            message: format!("Node group '{group_name}' was not found in scenario state"),
        })?
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    candidates.sort();

    Ok((group_name.clone(), candidates))
}

#[expect(
    clippy::cognitive_complexity,
    reason = "The owned-client adapter intentionally mirrors the existing best-node polling logic."
)]
#[expect(
    clippy::too_many_lines,
    reason = "The owned-client adapter intentionally mirrors the existing best-node polling logic."
)]
async fn determine_best_node_from_clients(
    wallet_node_name: &str,
    node_to_group: &BTreeMap<String, String>,
    group_nodes: &[String],
    node_clients: &BTreeMap<String, NodeHttpClient>,
    mut last_verbose_msg: Option<&mut String>,
    tag: Option<&str>,
    options: BestNodeSelectionOptions<'_>,
) -> Result<BestNodeInfo, StepError> {
    let tag = tag.map_or(String::new(), |tag| format!("[{tag}]: "));
    let group_key = node_to_group
        .get(wallet_node_name)
        .cloned()
        .unwrap_or_default();
    let mut candidates = if group_nodes.is_empty() {
        node_clients.keys().cloned().collect::<Vec<_>>()
    } else {
        group_nodes.to_vec()
    };
    candidates.sort();

    if candidates.is_empty() {
        return Err(StepError::LogicalError {
            message: format!("{tag}No available nodes to query for UTXOs"),
        });
    }

    let start = Instant::now();
    let selection_timeout = options.timeout.unwrap_or(BEST_NODE_SELECTION_TIMEOUT);
    let mut last_log_at: Option<Instant> = None;
    let mut last_timeline_event_at = start;
    let mut last_group_summary = None;

    loop {
        if options
            .cancellation
            .is_some_and(|receiver| *receiver.borrow())
        {
            return Err(StepError::BackgroundTaskCancelled);
        }

        let (mut ordered_snapshots, mut unreachable) =
            collect_ordered_group_snapshots_from_clients(&candidates, node_clients).await;
        unreachable.sort();
        if !unreachable.is_empty() {
            warn!(
                target: TARGET,
                "{tag}Best-node selection unreachable nodes in group '{}': {}",
                display_group_key(&group_key),
                unreachable.join(", ")
            );
        }

        let responsive_count = ordered_snapshots.len();

        if responsive_count > 0 {
            last_group_summary = Some(summarize_tip_groups(&ordered_snapshots));

            if let Some(majority_group) = select_majority_tip_group(&ordered_snapshots)
                && let Some(best_idx) =
                    select_best_snapshot_index(&ordered_snapshots, &majority_group)
            {
                let same_tip_nodes = stable_unique_node_names(
                    majority_group
                        .iter()
                        .map(|idx| ordered_snapshots[*idx].node_name.clone()),
                );
                let best_snapshot = ordered_snapshots.swap_remove(best_idx);
                let best_node_name = best_snapshot.node_name;
                let best_consensus = best_snapshot.consensus;
                let majority_size = majority_group.len();

                if is_truthy_env(CUCUMBER_VERBOSE_CONSOLE) {
                    let this_msg = format!(
                        "{tag}Chosen best node {best_node_name} in group '{}', block height: '{}', \
                        header id: '{}', (majority {}/{})",
                        display_group_key(&group_key),
                        best_consensus.height,
                        best_consensus.tip,
                        majority_size,
                        responsive_count
                    );
                    if let Some(last) = last_verbose_msg.as_deref_mut() {
                        if last != &this_msg {
                            last.clone_from(&this_msg);
                            info!(target: TARGET, "{this_msg}");
                        }
                    } else {
                        info!(target: TARGET, "{this_msg}");
                    }
                }

                return Ok(BestNodeInfo {
                    best_nodes: HashMap::from([(
                        group_key.clone(),
                        BestGroupNode {
                            node_name: best_node_name,
                            tip: best_consensus.tip.encode_hex::<String>(),
                            height: best_consensus.height,
                            slot: u64::from(best_consensus.slot),
                            same_tip_nodes,
                        },
                    )]),
                });
            }
        }

        let last_group_summary = last_group_summary
            .clone()
            .unwrap_or_else(|| format!("no responsive nodes [{}]", unreachable.join(", ")));

        let elapsed = start.elapsed();
        if let Some(logger) = options.timeline_logger
            && last_timeline_event_at.elapsed() >= BEST_NODE_SELECTION_TIMELINE_INTERVAL
        {
            let elapsed_seconds = elapsed.as_secs();
            let group_name = display_group_key(&group_key);
            info!(
                target: TARGET,
                event = "continuous_transaction_load_waiting_for_majority_tip",
                reference_node = wallet_node_name,
                fork_group = group_name,
                elapsed_seconds,
                reachable_nodes = responsive_count,
                total_nodes = candidates.len(),
                tip_groups = %last_group_summary,
                "Continuous transaction load is waiting for a majority tip"
            );
            logger.append_named_timeline_record(
                "continuous_transaction_load_waiting_for_majority_tip",
                &serde_json::json!({
                    "reference_node": wallet_node_name,
                    "fork_group": group_name,
                    "elapsed_seconds": elapsed_seconds,
                    "wait_interval_seconds": BEST_NODE_SELECTION_TIMELINE_INTERVAL.as_secs(),
                    "reachable_nodes": responsive_count,
                    "total_nodes": candidates.len(),
                    "tip_groups": &last_group_summary,
                }),
            );
            last_timeline_event_at = Instant::now();
        }

        if elapsed >= selection_timeout {
            return Err(StepError::LogicalError {
                message: format!(
                    "{tag}No stable majority tip for group '{}' after {:.2?}, reachable nodes: \
                    {}/{}, tip groups: {}",
                    display_group_key(&group_key),
                    elapsed,
                    responsive_count,
                    candidates.len(),
                    last_group_summary,
                ),
            });
        }

        if last_log_at.is_none_or(|last| last.elapsed() >= BEST_NODE_SELECTION_LOG_INTERVAL) {
            info!(
                target: TARGET,
                "{tag}Waiting for consensus majority tip for group '{}' - elapsed: {:.2?}, \
                reachable: {}/{}, tips: {}",
                display_group_key(&group_key),
                elapsed,
                responsive_count,
                candidates.len(),
                last_group_summary,
            );
            last_log_at = Some(Instant::now());
        }

        if options
            .cancellation
            .is_some_and(|receiver| *receiver.borrow())
        {
            return Err(StepError::BackgroundTaskCancelled);
        }
        sleep(BEST_NODE_SELECTION_POLL_INTERVAL).await;
    }
}

async fn collect_ordered_group_snapshots_from_clients(
    candidates: &[String],
    node_clients: &BTreeMap<String, NodeHttpClient>,
) -> (Vec<NodeConsensusSnapshot>, Vec<String>) {
    let mut snapshots = Vec::with_capacity(candidates.len());
    let mut unreachable = Vec::new();
    let mut jobs = JoinSet::new();

    for node_name in candidates {
        let Some(client) = node_clients.get(node_name) else {
            unreachable.push(node_name.clone());
            continue;
        };

        let node_name = node_name.clone();
        let client = client.clone();
        jobs.spawn(async move {
            match timeout(BEST_NODE_QUERY_TIMEOUT, client.consensus_info()).await {
                Ok(Ok(consensus)) => Some(NodeConsensusSnapshot {
                    node_name,
                    consensus: consensus.cryptarchia_info,
                }),
                Ok(Err(_)) | Err(_) => None,
            }
        });
    }

    while let Some(result) = jobs.join_next().await {
        if let Ok(Some(snapshot)) = result {
            snapshots.push(snapshot);
        }
    }
    snapshots.sort_by(|a, b| a.node_name.cmp(&b.node_name));

    let responsive_names = snapshots
        .iter()
        .map(|snapshot| snapshot.node_name.as_str())
        .collect::<std::collections::HashSet<_>>();
    for candidate in candidates {
        if !responsive_names.contains(candidate.as_str()) && !unreachable.contains(candidate) {
            unreachable.push(candidate.clone());
        }
    }

    (snapshots, unreachable)
}

fn tip_key(consensus: &CryptarchiaInfo) -> String {
    consensus.tip.encode_hex::<String>()
}

fn summarize_tip_groups(snapshots: &[NodeConsensusSnapshot]) -> String {
    let mut grouped: HashMap<String, (usize, u64)> = HashMap::new();
    for snapshot in snapshots {
        let entry = grouped
            .entry(tip_key(&snapshot.consensus))
            .or_insert((0, 0));
        entry.0 = entry.0.strict_add(1);
        entry.1 = entry.1.max(snapshot.consensus.height);
    }

    let mut groups = grouped.into_iter().collect::<Vec<_>>();
    groups.sort_by(
        |(left_tip, (left_count, left_max_height)),
         (right_tip, (right_count, right_max_height))| {
            right_count
                .cmp(left_count)
                .then_with(|| right_max_height.cmp(left_max_height))
                .then_with(|| right_tip.cmp(left_tip))
        },
    );

    groups
        .into_iter()
        .map(|(tip, (count, max_height))| {
            let tip_prefix: String = tip.chars().take(16).collect();
            format!("{tip_prefix}..({count},h={max_height})")
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn select_majority_tip_group(snapshots: &[NodeConsensusSnapshot]) -> Option<Vec<usize>> {
    let mut grouped: HashMap<String, Vec<usize>> = HashMap::new();
    let responsive_nodes = snapshots.len();
    for (idx, snapshot) in snapshots.iter().enumerate() {
        grouped
            .entry(tip_key(&snapshot.consensus))
            .or_default()
            .push(idx);
    }

    grouped
        .into_values()
        .filter(|idxs| idxs.len().strict_mul(2) > responsive_nodes)
        .max_by(|left, right| {
            let left_best_height = left
                .iter()
                .map(|idx| snapshots[*idx].consensus.height)
                .max()
                .unwrap_or_default();
            let right_best_height = right
                .iter()
                .map(|idx| snapshots[*idx].consensus.height)
                .max()
                .unwrap_or_default();

            left.len()
                .cmp(&right.len())
                .then_with(|| left_best_height.cmp(&right_best_height))
        })
}

/// Returns the index of the best snapshot in the majority group, or None if the
/// group is empty. If `ordered_snapshots` did not change between calls, it will
/// always return the same best node index.
fn select_best_snapshot_index(
    ordered_snapshots: &[NodeConsensusSnapshot],
    majority_group: &[usize],
) -> Option<usize> {
    let best_height = majority_group
        .iter()
        .map(|idx| ordered_snapshots[*idx].consensus.height)
        .max()?;

    let best_candidates = majority_group
        .iter()
        .copied()
        .filter(|idx| ordered_snapshots[*idx].consensus.height == best_height)
        .collect::<Vec<_>>();

    best_candidates.first().copied()
}

fn normalize_header_id_str(header_id: &str) -> String {
    header_id
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase()
}

fn stable_unique_node_names(node_names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut node_names = node_names.into_iter().collect::<Vec<_>>();
    node_names.sort();
    node_names.dedup();
    node_names
}

#[cfg(test)]
mod tests {
    use super::stable_unique_node_names;

    #[test]
    fn stable_unique_node_names_sorts_and_deduplicates() {
        let node_names = vec![
            "NODE_3".to_owned(),
            "NODE_1".to_owned(),
            "NODE_2".to_owned(),
            "NODE_1".to_owned(),
        ];

        assert_eq!(
            stable_unique_node_names(node_names),
            vec![
                "NODE_1".to_owned(),
                "NODE_2".to_owned(),
                "NODE_3".to_owned(),
            ]
        );
    }
}
