use serde::{Deserialize, Serialize};

pub mod blend;
pub mod chain;
pub mod channel;
pub mod mantle;
pub mod pow;
pub mod wallet;
pub mod zk_channel;

/// A no-operation body for endpoints that do not require a request or response
/// body.
///
/// This is a workaround used to satisfy the type system in niche cases that
/// should be addressed in the future. E.g.: A `get` requiring a request body.
#[derive(Serialize, Deserialize)]
pub struct NoopBody;
