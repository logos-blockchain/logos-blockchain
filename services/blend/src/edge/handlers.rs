use std::{hash::Hash, marker::PhantomData, sync::Arc};

use lb_blend::{
    message::{
        Error as MessageError, crypto::proofs::PoQVerificationInputsMinusSigningKey,
        encap::validated::EncapsulatedMessageWithVerifiedPublicHeader,
    },
    scheduling::{
        membership::Membership,
        message_blend::{
            crypto::leader::send::EpochCryptographicProcessor,
            provers::{WinningPolInfoStream, leader_and_pow::LeaderAndPowProofsGenerator},
        },
    },
};
use lb_chain_service::Epoch;
use overwatch::overwatch::OverwatchHandle;
use rand::{SeedableRng as _, rand_core::UnwrapErr, rngs::SysRng};
use rand_chacha::ChaCha20Rng;

use crate::{
    edge::{backends::BlendBackend, settings::EdgeServiceEraSettings},
    settings::RuntimeComponents,
};

pub struct MessageHandler<Backend, NodeId, ProofsGenerator, RuntimeServiceId> {
    cryptographic_processor: EpochCryptographicProcessor<NodeId, ProofsGenerator>,
    backend: Backend,
    _phantom: PhantomData<RuntimeServiceId>,
}

impl<Backend, NodeId, ProofsGenerator, RuntimeServiceId>
    MessageHandler<Backend, NodeId, ProofsGenerator, RuntimeServiceId>
where
    Backend: BlendBackend<NodeId, RuntimeServiceId>,
    NodeId: Clone,
    ProofsGenerator: LeaderAndPowProofsGenerator,
{
}

impl<Backend, NodeId, ProofsGenerator, RuntimeServiceId>
    MessageHandler<Backend, NodeId, ProofsGenerator, RuntimeServiceId>
where
    Backend: BlendBackend<NodeId, RuntimeServiceId>,
    NodeId: Clone + Send + 'static,
    ProofsGenerator: LeaderAndPowProofsGenerator,
{
    /// Creates a [`MessageHandler`] with the given membership.
    ///
    /// It returns [`Error`] if the membership does not satisfy the following
    /// edge node condition:
    /// 1. The membership size is at least `settings.minimum_network_size`.
    /// 2. The local node is not a core node.
    #[expect(clippy::too_many_arguments, reason = "categorize args")]
    pub(super) fn new(
        settings: &EdgeServiceEraSettings<Backend::EraSettings>,
        backend_settings: Backend::Settings,
        runtime_components: &RuntimeComponents,
        membership: Membership<NodeId>,
        public_info: PoQVerificationInputsMinusSigningKey,
        winning_pol_info_stream: WinningPolInfoStream,
        overwatch_handle: OverwatchHandle<RuntimeServiceId>,
        epoch: Epoch,
    ) -> Self {
        let pow_mining_pool = Arc::clone(&runtime_components.pow_mining_pool);
        let cryptographic_processor = EpochCryptographicProcessor::new(
            settings.message_layout(),
            membership.clone(),
            public_info,
            winning_pol_info_stream,
            epoch,
            pow_mining_pool,
        );
        let backend = Backend::new(
            backend_settings,
            settings.backend.clone(),
            overwatch_handle,
            membership,
            ChaCha20Rng::from_rng(&mut UnwrapErr(SysRng)),
            runtime_components.non_ephemeral_signing_key.clone(),
        );
        Self {
            cryptographic_processor,
            backend,
            _phantom: PhantomData,
        }
    }
}

impl<Backend, NodeId, ProofsGenerator, RuntimeServiceId>
    MessageHandler<Backend, NodeId, ProofsGenerator, RuntimeServiceId>
where
    NodeId: Eq + Hash + Clone + Send + 'static,
    Backend: BlendBackend<NodeId, RuntimeServiceId> + Sync,
    ProofsGenerator: LeaderAndPowProofsGenerator,
{
    /// Encapsulate a block proposal, spending leadership quota on its layer
    /// proofs.
    ///
    /// A failure is handed back raw for
    /// [`resolve_encapsulation`](crate::pending::resolve_encapsulation) to
    /// judge, since only it knows whether the message stays queued. Leadership
    /// proofs are not simply there for the asking: they need this epoch's
    /// secret `PoL` info, which can land after the first proposal does.
    pub async fn encapsulate_block_proposal(
        &mut self,
        proposal: &[u8],
    ) -> Result<EncapsulatedMessageWithVerifiedPublicHeader, MessageError> {
        self.cryptographic_processor
            .encapsulate_block_proposal_payload(proposal)
            .await
    }

    /// Encapsulate a transaction, whose layer proofs are backed by a proof of
    /// work.
    ///
    /// Those proofs come from a puzzle search, so the caller has to be
    /// somewhere it can afford to wait. A failure is handed back raw, as above.
    pub async fn encapsulate_transaction(
        &mut self,
        transaction: &[u8],
    ) -> Result<EncapsulatedMessageWithVerifiedPublicHeader, MessageError> {
        self.cryptographic_processor
            .encapsulate_transaction_payload(transaction)
            .await
    }

    /// Hand a finished message to the backend.
    ///
    /// Kept apart from the encapsulation that produced it so the caller can put
    /// this where cancellation cannot reach it — see
    /// [`send_local_encapsulated_message`](super::send_local_encapsulated_message).
    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "The exclusive borrow is what keeps this future `Send` without a `Sync` bound."
    )]
    pub async fn send(&mut self, message: EncapsulatedMessageWithVerifiedPublicHeader) {
        self.backend.send(message).await;
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Network is too small: {0}")]
    NetworkIsTooSmall(usize),
    #[error("Local node is a core node")]
    LocalIsCoreNode,
}
