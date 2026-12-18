use std::task::{Context, Poll};

use super::{OngoingRequests, SyncProtocolState, ToSwarmEvent};
use crate::libp2p::era_end::EraEnding;

/// The chain sync over the protocol of the era before the one in force, until
/// the end of the era's transition period: the requests and responses under
/// way on that protocol, which run to completion. Streams opened over the
/// protocol are refused, and no request is started on it.
pub(super) struct OldEra {
    ongoing_requests: OngoingRequests,
    ending: EraEnding,
}

impl OldEra {
    /// What is left of the chain sync over a protocol once its era is over.
    /// The handle to the protocol's incoming streams is dropped, which refuses
    /// every stream opened over it from now on. The era's transition period
    /// starts.
    pub(super) fn new(sync_protocol_state: SyncProtocolState) -> Self {
        sync_protocol_state.ending.start_transition();
        Self {
            ongoing_requests: sync_protocol_state.ongoing_requests,
            ending: sync_protocol_state.ending,
        }
    }

    /// Ends the era's transition period, then drops the requests and
    /// responses still under way on its protocol.
    pub(super) fn end(self) {
        self.ending.end();
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarmEvent> {
        self.ongoing_requests.poll(cx)
    }
}
