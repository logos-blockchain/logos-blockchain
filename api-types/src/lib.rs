use core::num::NonZero;

pub mod paths;
pub mod queries;

/// This maximum blocks stream chunk size is a happy medium between performance
/// and memory use
pub const MAX_BLOCKS_STREAM_CHUNK_SIZE: NonZero<usize> = NonZero::new(1_000).unwrap();
/// This is a safe default chunk size for streaming blocks, allowing for
/// efficient delivery without overburdening the server or client.
pub const DEFAULT_BLOCKS_STREAM_CHUNK_SIZE: NonZero<usize> = NonZero::new(100).unwrap();
/// 200 years worth of blocks if 1 is produced every 10s
pub const MAX_BLOCKS_STREAM_BLOCKS: NonZero<usize> = NonZero::new(630_720_000).unwrap();
/// This is a safe default number of blocks to present the canonical chain
/// at the tip but not too much to overburden a client.
pub const DEFAULT_NUMBER_OF_BLOCKS_TO_STREAM: NonZero<usize> = NonZero::new(100).unwrap();
