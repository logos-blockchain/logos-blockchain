//! The end of an era's transition period, for the requests sent over the
//! era's protocol: those not yet answered, and the responses handed over and
//! still being read. A request that ends unanswered during the period, or
//! after it, ended with its era as well: the peer's period may end first.

use core::future::pending;

use futures::stream;
use lb_log_targets::cryptarchia;
use libp2p::PeerId;
use tokio::sync::{oneshot, watch};
use tracing::debug;

use crate::{
    TipResponse,
    libp2p::{
        behaviour::BoxedStream,
        errors::{ChainSyncError, ChainSyncErrorKind},
        packing::PackingError,
    },
    messages::SerialisedBlock,
};

const LOG_TARGET: &str = cryptarchia::sync::libp2p::REQUESTS;

/// Where an era stands for the requests sent over its protocol.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    InForce,
    Transition,
    Ended,
}

/// Ends the requests sent over an era's protocol. Dropped without
/// [`Self::end`], as at a shutdown, it ends none of them.
pub struct EraEnding(watch::Sender<Phase>);

impl EraEnding {
    pub fn new() -> Self {
        Self(watch::Sender::new(Phase::InForce))
    }

    /// What a request sent over the era's protocol watches.
    pub fn signal(&self) -> EraEnd {
        EraEnd(self.0.subscribe())
    }

    /// Starts the era's transition period.
    pub fn start_transition(&self) {
        self.0.send_replace(Phase::Transition);
    }

    /// Ends the era's transition period.
    pub fn end(&self) {
        self.0.send_replace(Phase::Ended);
    }
}

/// The transition period of the era a request was sent in.
#[derive(Clone)]
pub struct EraEnd(watch::Receiver<Phase>);

impl EraEnd {
    /// Whether the era's transition period has ended.
    pub fn has_come(&self) -> bool {
        *self.0.borrow() == Phase::Ended
    }

    /// Whether the era's transition period has started.
    fn transition_started(&self) -> bool {
        *self.0.borrow() >= Phase::Transition
    }

    /// Resolves once the era's transition period ends, and never if the era
    /// is dropped without ending.
    pub async fn wait(&mut self) {
        if self
            .0
            .wait_for(|phase| *phase == Phase::Ended)
            .await
            .is_err()
        {
            pending::<()>().await;
        }
    }

    /// `error`, or [`ChainSyncErrorKind::EraEnded`] if `error` ends the request
    /// unanswered once the era's transition period has started.
    pub fn settle(&self, error: ChainSyncError) -> ChainSyncError {
        if self.ends_with_its_era(&error) {
            ChainSyncError::new(error.peer, ChainSyncErrorKind::EraEnded)
        } else {
            error
        }
    }

    fn ends_with_its_era(&self, error: &ChainSyncError) -> bool {
        self.transition_started() && ends_unanswered(&error.kind)
    }
}

/// Whether a request that failed with `kind` ended without the peer's answer:
/// its stream could not be opened, failed or closed before the answer, or the
/// answer did not come in time.
const fn ends_unanswered(kind: &ChainSyncErrorKind) -> bool {
    matches!(
        kind,
        ChainSyncErrorKind::IoError(_)
            | ChainSyncErrorKind::OpenStreamError(_)
            | ChainSyncErrorKind::PackingError(PackingError::Io(_))
            | ChainSyncErrorKind::Timeout(_)
    )
}

/// The reply that tells a requester its request was dropped at the end of the
/// era it was sent in.
pub trait EraEndedReply {
    fn era_ended(peer: PeerId) -> Self;
}

impl EraEndedReply for Result<TipResponse, ChainSyncError> {
    fn era_ended(peer: PeerId) -> Self {
        Err(ChainSyncError::new(peer, ChainSyncErrorKind::EraEnded))
    }
}

impl EraEndedReply for BoxedStream<Result<SerialisedBlock, ChainSyncError>> {
    fn era_ended(peer: PeerId) -> Self {
        Box::new(stream::iter([Err(ChainSyncError::new(
            peer,
            ChainSyncErrorKind::EraEnded,
        ))]))
    }
}

/// The channel that answers a request sent to `peer` in an era. Dropped
/// unanswered once the era's transition period has ended, it answers that the
/// era ended. Dropped before, it closes as a plain channel does, unless
/// [`Self::fail`] drops it.
pub struct Reply<T: EraEndedReply> {
    sender: Option<oneshot::Sender<T>>,
    peer: PeerId,
    era_end: EraEnd,
}

impl<T: EraEndedReply> Reply<T> {
    pub const fn new(sender: oneshot::Sender<T>, peer: PeerId, era_end: EraEnd) -> Self {
        Self {
            sender: Some(sender),
            peer,
            era_end,
        }
    }

    pub fn send(mut self, value: T) -> Result<(), T> {
        self.sender
            .take()
            .expect("a reply is sent once, and only dropped after")
            .send(value)
    }

    pub fn era_end(&self) -> EraEnd {
        self.era_end.clone()
    }

    /// Drops the request after `error`, before any answer. It answers that the
    /// era ended if `error` ends the request unanswered once the era's
    /// transition period has started.
    pub fn fail(mut self, error: &ChainSyncError) {
        if self.era_end.ends_with_its_era(error)
            && let Some(sender) = self.sender.take()
            && sender.send(T::era_ended(self.peer)).is_err()
        {
            debug!(target: LOG_TARGET, peer = %self.peer, "the requester was gone at the end of the era");
        }
    }
}

impl<T: EraEndedReply> Drop for Reply<T> {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take()
            && self.era_end.has_come()
            && sender.send(T::era_ended(self.peer)).is_err()
        {
            debug!(target: LOG_TARGET, peer = %self.peer, "the requester was gone at the end of the era");
        }
    }
}
