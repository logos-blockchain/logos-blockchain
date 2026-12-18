use std::sync::Arc;

use futures::{FutureExt as _, future::BoxFuture};
use lb_chain_service::api::{CryptarchiaServiceApi, CryptarchiaServiceData};
use lb_core::header::HeaderId;
use overwatch::DynError;

/// The known blocks of the local tree that every request for blocks sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownTips {
    /// `best_tip()`.
    pub best_tip: HeaderId,
    /// The latest immutable block.
    pub lib: HeaderId,
}

type Read = dyn Fn() -> BoxFuture<'static, Result<KnownTips, DynError>> + Send + Sync;

/// Reads the [`KnownTips`] of the local tree where each request for blocks is
/// built.
#[derive(Clone)]
pub struct LocalTips(Arc<Read>);

impl LocalTips {
    pub fn new<F, Fut>(read: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<KnownTips, DynError>> + Send + 'static,
    {
        Self(Arc::new(move || read().boxed()))
    }

    /// The known blocks of the chain service's tree.
    pub fn of<Cryptarchia>(cryptarchia: CryptarchiaServiceApi<Cryptarchia>) -> Self
    where
        Cryptarchia: CryptarchiaServiceData<Tx: Send> + 'static,
    {
        Self::new(move || {
            let cryptarchia = cryptarchia.clone();
            async move {
                let lib = cryptarchia.info().await?.cryptarchia_info.lib;
                let best_tip = cryptarchia.best_tip().await?;
                Ok(KnownTips { best_tip, lib })
            }
        })
    }

    /// Known blocks that never change.
    #[cfg(test)]
    pub fn fixed(best_tip: HeaderId, lib: HeaderId) -> Self {
        Self::new(move || core::future::ready(Ok(KnownTips { best_tip, lib })))
    }

    pub async fn read(&self) -> Result<KnownTips, DynError> {
        (self.0)().await
    }
}
