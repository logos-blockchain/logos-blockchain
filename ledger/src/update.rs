use lb_core::{
    events::Events,
    mantle::batch::{self, DeferredProofs},
};

use crate::LedgerState;

pub struct PreparedUpdate<Id> {
    id: Id,
    state: LedgerState,
    events: Events,
    deferred_proofs: DeferredProofs,
}

impl<Id> PreparedUpdate<Id> {
    #[must_use]
    pub const fn new(
        id: Id,
        state: LedgerState,
        events: Events,
        deferred_proofs: DeferredProofs,
    ) -> Self {
        Self {
            id,
            state,
            events,
            deferred_proofs,
        }
    }

    pub fn verify_batch_proofs(self) -> Result<VerifiedUpdate<Id>, batch::Error> {
        let (update, deferred_proofs) = self.into_parts();
        deferred_proofs.verify()?;
        Ok(update)
    }

    /// Creates a [`VerifiedUpdate`] by skipping batch proof verification.
    /// This must be used only in trusted paths.
    // TODO: Restrict this to trusted callers.
    #[must_use]
    pub fn trust_batch_proofs(self) -> VerifiedUpdate<Id> {
        let (update, _deferred_proofs) = self.into_parts();
        update
    }

    fn into_parts(self) -> (VerifiedUpdate<Id>, DeferredProofs) {
        let Self {
            id,
            state,
            events,
            deferred_proofs,
        } = self;
        (VerifiedUpdate { id, state, events }, deferred_proofs)
    }
}

/// An update whose deferred proofs were either verified by
/// [`PreparedUpdate::verify_batch_proofs`] or trusted by
/// [`PreparedUpdate::trust_batch_proofs`], so it can be committed.
pub struct VerifiedUpdate<Id> {
    pub id: Id,
    pub state: LedgerState,
    pub events: Events,
}

#[cfg(test)]
mod tests {
    use lb_core::{
        events::{Event, HeaderEvent},
        mantle::batch::DeferredZkTransfer,
        sdp::{DeclarationId, ServiceType},
    };
    use lb_groth16::{Field as _, Fr};
    use lb_zktransfer::ZkTransferVerifierInput;

    use super::*;
    use crate::cryptarchia::tests::{config, genesis_parameters, note};

    const ID: [u8; 32] = [1; 32];

    #[test]
    fn verify_batch_proofs_carries_the_update_through() {
        let state = LedgerState::from_notes([note()], &config(), &genesis_parameters());
        let utxos_root = state.latest_note_sets().eligible_root();
        let update = PreparedUpdate::new(
            ID,
            state,
            Events::from(header_event()),
            std::iter::once(valid_zk_transfer()).collect(),
        );

        let update = update.verify_batch_proofs().expect("must succeed");
        assert_eq!(update.id, ID);
        assert_eq!(update.state.latest_note_sets().eligible_root(), utxos_root);
        assert_eq!(update.events.len(), 1);
    }

    #[test]
    fn verify_batch_proofs_rejects_invalid_deferred_proof() {
        let update = PreparedUpdate::new(
            ID,
            LedgerState::from_notes([note()], &config(), &genesis_parameters()),
            Events::new(),
            std::iter::once(invalid_zk_transfer()).collect(),
        );
        assert!(matches!(
            update.verify_batch_proofs(),
            Err(batch::Error::InvalidZkTransfers)
        ));
    }

    #[test]
    fn trust_batch_proofs_skips_the_deferred_proofs() {
        let state = LedgerState::from_notes([note()], &config(), &genesis_parameters());
        let utxos_root = state.latest_note_sets().eligible_root();
        let update = PreparedUpdate::new(
            ID,
            state,
            Events::from(header_event()),
            std::iter::once(invalid_zk_transfer()).collect(),
        );

        // The invalid proof is not verified, so the update is carried through.
        let update = update.trust_batch_proofs();
        assert_eq!(update.id, ID);
        assert_eq!(update.state.latest_note_sets().eligible_root(), utxos_root);
        assert_eq!(update.events.len(), 1);
    }

    fn header_event() -> Event {
        HeaderEvent::SdpDeclarationRemoved {
            service_type: ServiceType::BlendNetwork,
            declaration_id: DeclarationId([2; 32]),
        }
        .into()
    }

    fn zk_transfer(msg: Fr) -> DeferredZkTransfer {
        let mut data = lb_zktransfer::test_utils::sample_witness_data();
        data.chain.msg = msg;
        let (proof, inputs) = lb_zktransfer::prove(data.into()).expect("the sample witness proves");
        DeferredZkTransfer::new(proof, inputs)
    }

    fn valid_zk_transfer() -> DeferredZkTransfer {
        zk_transfer(Fr::ONE)
    }

    // A proof of `msg = 1` checked against `msg = 2`.
    fn invalid_zk_transfer() -> DeferredZkTransfer {
        let (proof, inputs) = zk_transfer(Fr::ONE).into_parts();
        DeferredZkTransfer::new(
            proof,
            ZkTransferVerifierInput {
                msg: Fr::from(2u64).into(),
                ..inputs
            },
        )
    }
}
