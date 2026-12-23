use std::path::Path;

use anyhow::{Result, anyhow};
use libp2p::PeerId;

use super::GetPeerIdArgs;
use crate::UserConfig;

/// Derives the libp2p `PeerId` from the node key in the user config at
/// `config_path`.
pub fn peer_id_from_config(config_path: &Path) -> Result<PeerId> {
    let user_config = UserConfig::load(config_path)?;

    user_config
        .network
        .backend
        .swarm
        .peer_id()
        .map_err(|e| anyhow!(e))
}

pub fn run(args: &GetPeerIdArgs) -> Result<()> {
    let peer_id = peer_id_from_config(&args.config)?;

    println!("{peer_id}");

    Ok(())
}
