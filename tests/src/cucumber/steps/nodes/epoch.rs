//! The epoch API reports the epoch of the node's tip and that epoch's total
//! active stake.

use cucumber::then;

use crate::cucumber::{
    error::{StepError, StepResult},
    world::CucumberWorld,
};

fn failure(message: impl Into<String>) -> StepError {
    StepError::StepFail {
        message: message.into(),
    }
}

/// Every running node answers a nonzero total stake: the leader lottery cannot
/// run without one.
#[then("all nodes report a nonzero total stake for the epoch of their tip")]
#[expect(
    clippy::needless_pass_by_ref_mut,
    reason = "Cucumber step functions require `&mut World` as the first parameter"
)]
async fn step_all_nodes_report_total_stake(world: &mut CucumberWorld) -> StepResult {
    let mut names = world.nodes_info.keys().cloned().collect::<Vec<_>>();
    names.sort();
    if names.is_empty() {
        return Err(failure("No running nodes"));
    }
    for name in &names {
        let client = world.resolve_node_http_client(name)?;
        let epoch = client
            .cryptarchia_epoch()
            .await
            .map_err(|error| failure(format!("Node `{name}` epoch query failed: {error}")))?;
        if epoch.total_stake == 0 {
            return Err(failure(format!(
                "Node `{name}` reports a total stake of 0 for epoch {}",
                epoch.epoch
            )));
        }
    }
    Ok(())
}
