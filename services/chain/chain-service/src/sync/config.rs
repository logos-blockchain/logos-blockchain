use std::num::NonZeroUsize;

#[derive(Debug, Clone)]
pub struct SyncConfig {
    pub block_provider: BlockProviderConfig,
}

#[derive(Debug, Clone)]
pub struct BlockProviderConfig {
    /// Upper bound on blocks returned per blocks request handled by
    /// the `BlockProvider`.
    pub batch_size: NonZeroUsize,
}
