pub mod config;
pub mod local_tips;
pub mod orphan_handler;
pub mod rejected_blocks;
pub mod tip_poll;
pub mod uncle_downloader;
pub mod uncle_schedule;
pub mod unmarked_broadcasts;

use lb_log_targets::chain;

const LOG_TARGET: &str = chain::network::SYNC;
