use std::{collections::HashSet, sync::Arc};

use ark_ff::PrimeField as _;
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use lb_cryptarchia_engine::Slot;
use lb_groth16::{COMPRESSED_PROOF_SIZE, Fr, serde::serde_fr};
use lb_key_management_system_keys::keys::{PK0, ZkPublicKey};
use lb_utils::bounded::UpperBoundedVec;
use serde::{Deserialize, Serialize};

use crate::{
    crypto::Hash,
    events::TxEvent,
    mantle::{
        Note,
        batch::{DeferredStfProof, StfProofInput, ZoneProveDeferredProofs},
        channel::{ChannelsAndZones, Error, L2State},
        gas::{
            Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext, ZONE_KEY_GAS,
            ZONE_PROOF_GAS,
        },
        ledger::{
            ExecutableOperation, PreverifiableOperation, ProvableOperation, Value,
            VerifiableOperation,
            verification_mode::{StandardMode, VerificationMode},
        },
        note_set::{NoteSetError, NoteSetIndex, NoteSets, TxNoteState},
        notes::{InputNullifiers, NoteCommitment, OutputCommitments, derive_note_nonce},
        ops::{
            OpId, SignedOperation, ZkTransferProof,
            channel::{L2Id, UnverifiedChannelKeys},
            zk_transfer::{defer_zk_transfer, preverify_zk_transfer},
        },
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
        zone::{STF_PUBLIC_INPUTS, ZoneConfig, ZoneKey, ZoneState},
    },
};

/// `DepositIds = UINT16 *Hash32` and `ZoneTransfers = UINT16 *ZoneTransfer`.
pub const MAX_ZONE_LIST_LEN: usize = u16::MAX as usize;
pub type DepositIds = UpperBoundedVec<Hash, MAX_ZONE_LIST_LEN>;
pub type ZoneTransfers = UpperBoundedVec<ZoneTransfer, MAX_ZONE_LIST_LEN>;

/// A transfer of a step: a `ZkTransfer` whose outputs are its `outputs`, notes
/// of the zone note set, followed by its `payouts`, notes of the ledger note
/// set. It balances exactly.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ZoneTransfer {
    pub inputs: InputNullifiers,
    pub outputs: OutputCommitments,
    pub payouts: OutputCommitments,
}

impl ZoneTransfer {
    fn created(&self) -> impl Iterator<Item = &NoteCommitment> {
        self.outputs.iter().chain(self.payouts.iter())
    }

    /// Whether the transfer spends from or adds to the zone note set.
    #[must_use]
    pub const fn moves_zone_notes(&self) -> bool {
        !self.inputs.is_empty() || !self.outputs.is_empty()
    }
}

/// `ZONE_PROVE`: applies the oldest unproven inscription of a zone with a step.
/// Anyone posts it.
///
/// The step mints the pending deposits it lists into one note of the zone, the
/// deposit note, applies its transfers to the notes of the zone and pays their
/// payouts to the ledger note set, and sets the next state root of the zone
/// and, when it carries one, its next configuration. Its STF proof covers all
/// of it through the hash of its transaction.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode)]
pub struct ZoneProveOp {
    pub zone: L2Id,
    /// The `op_id` of the inscription the step proves.
    pub inscription_id: Hash,
    /// The `op_id` of each pending deposit the step mints.
    pub deposits: DepositIds,
    /// The transfers of the step, in the order they apply.
    pub transfers: ZoneTransfers,
    /// The next state root of the zone.
    #[serde(with = "serde_fr")]
    pub state_root: Fr,
    /// A slot the STF reads, no later than the block of the step.
    pub stf_slot: Slot,
    /// The next configuration of the zone, `None` to keep the current one.
    pub next_config: Option<ZoneConfig>,
}

impl BinaryDecode for ZoneProveOp {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, zone) = L2Id::decode(input, &())?;
        let (rest, inscription_id) = Hash::decode(rest, &())?;
        let (rest, deposits) = DepositIds::decode(rest, &())?;
        let (rest, transfers) = ZoneTransfers::decode(rest, &())?;
        let (rest, state_root) = Fr::decode(rest, &())?;
        let (rest, stf_slot) = Slot::decode(rest, &())?;
        // `OptionalConfig = %x00 / (%x01 ZoneConfig)`
        let (rest, tag) = u8::decode(rest, &())?;
        let (rest, next_config) = match tag {
            0 => (rest, None),
            1 => {
                let (rest, config) = ZoneConfig::decode(rest, &())?;
                (rest, Some(config))
            }
            _ => {
                return Err(DecodeError::invalid_value::<Self>(
                    "the optional configuration of a step is tagged 0 or 1",
                ));
            }
        };
        Ok((
            rest,
            Self {
                zone,
                inscription_id,
                deposits,
                transfers,
                state_root,
                stf_slot,
                next_config,
            },
        ))
    }
}

impl ZoneProveOp {
    /// The `msg` of the `ZkTransfers` of the step and the fifth public input of
    /// its STF proof: the `op_id` of the inscription, reduced modulo `p`.
    #[must_use]
    pub fn msg(&self) -> Fr {
        Fr::from_le_bytes_mod_order(&self.inscription_id)
    }

    /// The deposit note of the step, minting `total`, when it mints any value.
    /// It is held by `PK0`, so any prover can spend it, and stakes with the key
    /// `0`, so no one leads with it.
    #[must_use]
    pub fn deposit_note(&self, total: Value) -> Option<NoteCommitment> {
        (total > 0).then(|| {
            Note {
                value: total,
                nonce: derive_note_nonce(&self.inscription_id, 0, total, &PK0),
                public_key: *PK0,
                stake_public_key: ZkPublicKey::zero(),
            }
            .commitment()
        })
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn sample() -> Self {
        use crate::mantle::fixtures::ops::op_values::ZONE_PROVE;

        ZONE_PROVE.clone()
    }
}

impl OpId for ZoneProveOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

/// The proof of a step: one `ZkTransfer` per transfer, in their order, and the
/// STF proof under the current key of the zone (`ZoneProveOpProof`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZoneProveProof {
    pub transfer_proofs: Vec<ZkTransferProof>,
    /// A compressed Groth16 proof, encoded as a `ZkTransfer` is.
    pub stf_proof: ZkTransferProof,
}

impl ZoneProveProof {
    /// The number of transfers of `operation`, the context its proof decodes
    /// with.
    #[must_use]
    pub const fn decode_context(operation: &ZoneProveOp) -> usize {
        operation.transfers.len()
    }

    /// The size of the encoded proof of `operation`.
    #[must_use]
    pub const fn encoded_length_for(operation: &ZoneProveOp) -> usize {
        (operation.transfers.len() + 1) * COMPRESSED_PROOF_SIZE
    }
}

impl BinaryEncode for ZoneProveProof {
    fn encoded_length(&self) -> usize {
        (self.transfer_proofs.len() + 1) * COMPRESSED_PROOF_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        for proof in &self.transfer_proofs {
            proof.encode_into(out);
        }
        self.stf_proof.encode_into(out);
    }
}

impl BinaryDecode for ZoneProveProof {
    // The number of transfers of the step.
    type Context = usize;

    fn decode<'input>(
        input: &'input [u8],
        transfers: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let mut rest = input;
        let mut transfer_proofs = Vec::with_capacity((*transfers).min(MAX_ZONE_LIST_LEN));
        for _ in 0..*transfers {
            let (next, proof) = ZkTransferProof::decode(rest, &())?;
            transfer_proofs.push(proof);
            rest = next;
        }
        let (rest, stf_proof) = ZkTransferProof::decode(rest, &())?;
        Ok((
            rest,
            Self {
                transfer_proofs,
                stf_proof,
            },
        ))
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl crate::mantle::ops::op_proof::samples::SampleProof for ZoneProveProof {
    fn sample() -> Self {
        Self {
            transfer_proofs: Vec::new(),
            stf_proof: ZkTransferProof::sample(),
        }
    }
}

impl ProvableOperation for ZoneProveOp {
    type Proof = ZoneProveProof;
    const CODE: u8 = 0x43;
}

impl OpGasCalculator for ZoneProveOp {
    // Each transfer as a Transfer of its notes, the STF proof, and the key of a
    // next configuration.
    fn execution_gas(
        &self,
        profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        let mut gas = ZONE_PROOF_GAS;
        for transfer in self.transfers.iter() {
            let transfer_gas = profile.transfer.checked_add(profile.spend_gas(
                transfer.inputs.len(),
                transfer.outputs.len() + transfer.payouts.len(),
            )?)?;
            gas = gas.checked_add(transfer_gas)?;
        }
        if self.next_config.is_some() {
            gas = gas.checked_add(ZONE_KEY_GAS)?;
        }
        Ok(gas)
    }
}

pub struct ZoneProveValidationContext<'a> {
    pub channels: &'a ChannelsAndZones,
    pub note_sets: &'a NoteSets,
    pub block_slot: Slot,
    pub tx_hash_view: &'a TxHashView,
}

pub struct ZoneProveExecutionContext<'a> {
    pub channels: ChannelsAndZones,
    pub note_sets: NoteSets,
    pub tx_notes: &'a mut TxNoteState,
    pub block_slot: Slot,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZoneProveOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    // One proof per transfer, each transfer fitting the `ZkTransfer` circuit,
    // distinct deposits, and the points of a next key valid.
    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        let operation = self.operation();
        let proofs = self.proof().transfer_proofs.len();
        if proofs != operation.transfers.len() {
            return Err(Error::ZoneTransferProofCount {
                transfers: operation.transfers.len(),
                proofs,
            });
        }
        for transfer in operation.transfers.iter() {
            preverify_zk_transfer::<Error>(
                &transfer.inputs,
                transfer.outputs.len() + transfer.payouts.len(),
            )?;
        }
        let mut deposits = HashSet::new();
        for deposit_id in operation.deposits.iter() {
            if !deposits.insert(deposit_id) {
                return Err(Error::DuplicateDeposit(*deposit_id));
            }
        }
        if let Some(config) = &operation.next_config {
            config.verification_key.to_groth16()?;
        }
        Ok(())
    }
}

impl VerifiableOperation<StandardMode> for SignedOperation<ZoneProveOp, Preverified, StandardMode> {
    type DeferredProof = ZoneProveDeferredProofs;
    type Context<'a> = ZoneProveValidationContext<'a>;
    type Error = Error;

    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        let (_, zone) = context.channels.zone(operation.zone)?;
        let slot_k = oldest_inscription(operation, zone)?;
        let total = minted_value(operation, zone)?;
        let msg = operation.msg();

        // The transfers are verified against the live MMR of the zone note
        // set, extended with the deposit note, then with the outputs of each
        // earlier transfer.
        let note_set = context
            .note_sets
            .channel(&operation.zone)
            .expect("a zone holds a note set");
        let mut mmr = note_set.commitments().clone();
        if let Some(deposit_note) = operation.deposit_note(total) {
            mmr = mmr.push(deposit_note).map_err(|_| mmr_full())?;
        }
        let mut step_nullifiers = HashSet::new();
        let mut zk_transfers = Vec::with_capacity(operation.transfers.len());
        for (transfer, proof) in operation
            .transfers
            .iter()
            .zip(&self.proof().transfer_proofs)
        {
            note_set.assert_spendable(transfer.inputs.as_slice())?;
            for note_nullifier in transfer.inputs.iter() {
                if !step_nullifiers.insert(*note_nullifier) {
                    return Err(Error::ZoneDoubleSpend(*note_nullifier));
                }
            }
            zk_transfers.push(defer_zk_transfer(
                proof,
                &transfer.inputs,
                transfer.created(),
                0,
                mmr.frontier_root(),
                msg,
            )?);
            for note_commitment in transfer.outputs.iter() {
                mmr = mmr.push(*note_commitment).map_err(|_| mmr_full())?;
            }
        }

        let next_config_root = operation
            .next_config
            .as_ref()
            .map_or(zone.config_root, ZoneConfig::root);

        if context.block_slot < operation.stf_slot {
            return Err(Error::StfSlotAhead {
                stf_slot: operation.stf_slot,
                block_slot: context.block_slot,
            });
        }

        let public: [Fr; STF_PUBLIC_INPUTS] = [
            zone.state_root,
            operation.state_root,
            zone.config_root,
            next_config_root,
            msg,
            Fr::from(slot_k.into_inner()),
            Fr::from(operation.stf_slot.into_inner()),
            *context.tx_hash_view.as_fr(),
        ];
        Ok(ZoneProveDeferredProofs {
            zk_transfers,
            stf_proof: DeferredStfProof::new(
                *self.proof().stf_proof.as_proof(),
                StfProofInput {
                    key: Arc::clone(&zone.key),
                    public,
                },
            ),
        })
    }
}

impl<Mode: VerificationMode> ExecutableOperation for SignedOperation<ZoneProveOp, Verified, Mode> {
    type Context<'a> = ZoneProveExecutionContext<'a>;
    type Error = Error;

    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let (zone, zone_state) = context.channels.zone(operation.zone)?;
        oldest_inscription(operation, zone_state)?;
        let total = minted_value(operation, zone_state)?;

        // Mint the deposits into the deposit note, then apply the transfers,
        // in order. The outputs join the zone note set and no buffer, the
        // payouts the ledger note set and its buffer.
        let mut note_set = context
            .note_sets
            .channel(&operation.zone)
            .expect("a zone holds a note set")
            .clone();
        if let Some(deposit_note) = operation.deposit_note(total) {
            note_set = note_set.execute_adding(&[deposit_note])?;
        }
        for transfer in operation.transfers.iter() {
            note_set = note_set
                .execute_spending(transfer.inputs.as_slice())?
                .execute_adding(transfer.outputs.as_slice())?;
        }
        let mut note_sets = context.note_sets.update_channel(note_set);
        for transfer in operation.transfers.iter() {
            note_sets = note_sets.add_tx_outputs(
                context.tx_notes,
                NoteSetIndex::Ledger,
                transfer.payouts.as_slice(),
            )?;
        }
        context.note_sets = note_sets;

        let mut deposits = zone_state.deposits.clone();
        for deposit_id in operation.deposits.iter() {
            deposits = deposits.remove(deposit_id);
        }
        let mut zone_state = ZoneState {
            deposits,
            unproven: zone_state
                .unproven
                .dequeue()
                .expect("the step proves an unproven inscription"),
            state_root: operation.state_root,
            ..zone_state.clone()
        };
        let mut zone = zone.clone();
        // A next configuration applies from the block of its step, and
        // restarts the round-robin.
        if let Some(config) = &operation.next_config {
            zone_state.key = Arc::new(ZoneKey::new(config.verification_key.clone())?);
            zone_state.config_root = config.root();
            zone = L2State {
                accredited_keys: Arc::new(UnverifiedChannelKeys::new_unchecked(
                    config
                        .keys
                        .iter()
                        .map(|key| key.into_unverified())
                        .collect(),
                )),
                tip_slot: context.block_slot,
                tip_sequencer: 0,
                tip_sequencer_starting_slot: context.block_slot,
                posting_timeframe: config.posting_timeframe.clone(),
                posting_timeout: config.posting_timeout.clone(),
                ..zone
            };
        }
        zone.zone = Some(zone_state);
        context.channels.channels = context.channels.channels.insert(operation.zone, zone);
        Ok((context, Vec::new()))
    }
}

// The slot of the block of the inscription the step proves, which must be the
// oldest unproven one of the zone.
fn oldest_inscription(operation: &ZoneProveOp, zone: &ZoneState) -> Result<Slot, Error> {
    match zone.unproven.peek() {
        Some((inscription_id, slot)) if *inscription_id == operation.inscription_id => Ok(*slot),
        _ => Err(Error::NotOldestInscription {
            zone: operation.zone,
            inscription_id: operation.inscription_id,
        }),
    }
}

// The total value of the deposits the step mints, each pending in the zone.
fn minted_value(operation: &ZoneProveOp, zone: &ZoneState) -> Result<Value, Error> {
    operation.deposits.iter().try_fold(0, |total: Value, id| {
        let deposit = zone.deposits.get(id).ok_or(Error::DepositNotPending(*id))?;
        total
            .checked_add(deposit.value)
            .ok_or(Error::DepositOverflow)
    })
}

const fn mmr_full() -> Error {
    Error::NoteSet(NoteSetError::MmrFull)
}

#[cfg(test)]
mod tests {
    use lb_groth16::{
        CompressedGroth16Proof, Groth16VerificationKey,
        test_utils::{TestProvingKey, sum_square_prove, sum_square_setup},
    };

    use super::*;
    use crate::mantle::{
        TxHash,
        batch::{Error as BatchError, test_utils::batch_verify},
        channel::L2Kind,
        fixtures::ops::op_values::{ZONE_PROVE, ZONE_PROVE_OP_ID_HEX},
        note_set::CommitmentMmr,
        notes::NoteNullifier,
        ops::{op_proof::samples::SampleProof as _, zone::create::ZoneCreateOp},
        zone::{PendingDeposit, ZoneVerificationKey, test_utils::create_zone},
    };

    const INSCRIPTION: Hash = [0x56; 32];
    const DEPOSIT: Hash = [0x4d; 32];
    const INSCRIPTION_SLOT: u64 = 5;
    const BLOCK_SLOT: u64 = 9;

    fn zone_id() -> L2Id {
        L2Id::from([0x4c; 32])
    }

    fn keys() -> (Groth16VerificationKey, TestProvingKey) {
        sum_square_setup::<STF_PUBLIC_INPUTS>(7)
    }

    fn config(key: &Groth16VerificationKey) -> ZoneConfig {
        ZoneConfig {
            verification_key: ZoneVerificationKey::try_from(key).unwrap(),
            ..ZoneCreateOp::sample().config
        }
    }

    // The zone under the key of the sum square circuit, with one unproven
    // inscription and one pending deposit of 10.
    fn state() -> (ChannelsAndZones, NoteSets) {
        let (channels, note_sets) = create_zone(
            ChannelsAndZones::new(),
            NoteSets::new(),
            zone_id(),
            &config(&keys().0),
        );
        let (zone, zone_state) = channels.zone(zone_id()).unwrap();
        let zone = L2State {
            zone: Some(ZoneState {
                unproven: zone_state
                    .unproven
                    .enqueue((INSCRIPTION, Slot::from(INSCRIPTION_SLOT))),
                deposits: zone_state.deposits.insert(
                    DEPOSIT,
                    PendingDeposit {
                        value: 10,
                        intent: Fr::from(3u64),
                    },
                ),
                ..zone_state.clone()
            }),
            ..zone.clone()
        };
        let mut channels = channels;
        channels.channels = channels.channels.insert(zone_id(), zone);
        (channels, note_sets)
    }

    fn transfer(input: u64, output: u64, payout: u64) -> ZoneTransfer {
        ZoneTransfer {
            inputs: [NoteNullifier(Fr::from(input))].into(),
            outputs: [NoteCommitment(Fr::from(output))].into(),
            payouts: [NoteCommitment(Fr::from(payout))].into(),
        }
    }

    // A step proving the inscription, minting the deposit, with two transfers
    // and no next configuration.
    fn step() -> ZoneProveOp {
        ZoneProveOp {
            zone: zone_id(),
            inscription_id: INSCRIPTION,
            deposits: [DEPOSIT].into(),
            transfers: [transfer(1, 2, 3), transfer(4, 5, 6)].into(),
            state_root: Fr::from(77u64),
            stf_slot: Slot::from(BLOCK_SLOT),
            next_config: None,
        }
    }

    fn tx_hash_view() -> TxHashView {
        TxHashView::from(TxHash::from([9u8; 32]))
    }

    fn sample_proof(transfers: usize) -> ZoneProveProof {
        ZoneProveProof {
            transfer_proofs: vec![ZkTransferProof::sample(); transfers],
            stf_proof: ZkTransferProof::sample(),
        }
    }

    fn preverified(
        operation: ZoneProveOp,
        proof: ZoneProveProof,
    ) -> Result<SignedOperation<ZoneProveOp, Preverified, StandardMode>, Error> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, proof).into_preverified(&())
    }

    fn verify_with(
        operation: ZoneProveOp,
        proof: ZoneProveProof,
        channels: &ChannelsAndZones,
        note_sets: &NoteSets,
        tx_hash_view: &TxHashView,
    ) -> Result<ZoneProveDeferredProofs, Error> {
        preverified(operation, proof)?.verify(&ZoneProveValidationContext {
            channels,
            note_sets,
            block_slot: Slot::from(BLOCK_SLOT),
            tx_hash_view,
        })
    }

    fn verify(operation: ZoneProveOp) -> Result<ZoneProveDeferredProofs, Error> {
        let (channels, note_sets) = state();
        let proof = sample_proof(operation.transfers.len());
        verify_with(operation, proof, &channels, &note_sets, &tx_hash_view())
    }

    // The STF proof of `operation` against the sample state, in the
    // transaction of `tx_hash_view`.
    fn stf_proof(operation: &ZoneProveOp, tx_hash_view: &TxHashView) -> ZkTransferProof {
        let (channels, _) = state();
        let (_, zone) = channels.zone(zone_id()).unwrap();
        let next_config_root = operation
            .next_config
            .as_ref()
            .map_or(zone.config_root, ZoneConfig::root);
        let public = [
            zone.state_root,
            operation.state_root,
            zone.config_root,
            next_config_root,
            operation.msg(),
            Fr::from(INSCRIPTION_SLOT),
            Fr::from(operation.stf_slot.into_inner()),
            *tx_hash_view.as_fr(),
        ];
        let proof = sum_square_prove(&keys().1, public, 11);
        ZkTransferProof::new(CompressedGroth16Proof::try_from(&proof).unwrap())
    }

    fn deposit_note() -> NoteCommitment {
        step().deposit_note(10).unwrap()
    }

    #[test]
    fn op_id_is_the_spec_vector() {
        assert_eq!(hex::encode(ZONE_PROVE.op_id()), ZONE_PROVE_OP_ID_HEX);
    }

    #[test]
    fn decode_rejects_an_optional_config_tag_other_than_0_or_1() {
        let mut bytes = step().encode();
        *bytes.last_mut().unwrap() = 2;
        assert!(ZoneProveOp::decode_all(&bytes, &()).is_err());
    }

    #[test]
    fn preverify_rejects_a_proof_count_other_than_the_transfer_count() {
        assert_eq!(
            preverified(step(), sample_proof(1)).map(|_| ()),
            Err(Error::ZoneTransferProofCount {
                transfers: 2,
                proofs: 1
            })
        );
    }

    #[test]
    fn preverify_rejects_a_deposit_minted_twice() {
        let operation = ZoneProveOp {
            deposits: [DEPOSIT, DEPOSIT].into(),
            ..step()
        };
        assert_eq!(
            preverified(operation, sample_proof(2)).map(|_| ()),
            Err(Error::DuplicateDeposit(DEPOSIT))
        );
    }

    #[test]
    fn verify_rejects_a_step_of_another_inscription_than_the_oldest() {
        let operation = ZoneProveOp {
            inscription_id: [1; 32],
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::NotOldestInscription {
                zone: zone_id(),
                inscription_id: [1; 32]
            }
        );
    }

    #[test]
    fn verify_rejects_a_deposit_not_pending() {
        let operation = ZoneProveOp {
            deposits: [[1; 32]].into(),
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::DepositNotPending([1; 32])
        );
    }

    #[test]
    fn verify_rejects_a_note_spent_by_two_transfers() {
        let operation = ZoneProveOp {
            transfers: [transfer(1, 2, 3), transfer(1, 5, 6)].into(),
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::ZoneDoubleSpend(NoteNullifier(Fr::from(1u64)))
        );
    }

    #[test]
    fn verify_rejects_an_stf_slot_after_the_block() {
        let operation = ZoneProveOp {
            stf_slot: Slot::from(BLOCK_SLOT + 1),
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::StfSlotAhead {
                stf_slot: Slot::from(BLOCK_SLOT + 1),
                block_slot: Slot::from(BLOCK_SLOT),
            }
        );
    }

    #[test]
    fn verify_rejects_a_channel() {
        let operation = ZoneProveOp {
            zone: L2Id::from([1; 32]),
            ..step()
        };
        let (channels, note_sets) = state();
        let keys = UnverifiedChannelKeys::new_unchecked(Vec::new());
        let (channels, note_sets) =
            channels.create_channel(L2Id::from([1; 32]), Slot::from(0u64), keys, note_sets);
        assert!(matches!(
            verify_with(
                operation,
                sample_proof(2),
                &channels,
                &note_sets,
                &tx_hash_view()
            ),
            Err(Error::WrongKind {
                expected: L2Kind::Zone,
                ..
            })
        ));
    }

    #[test]
    fn verify_proves_each_transfer_against_the_live_zone_set_bound_to_the_inscription() {
        let deferred = verify(step()).unwrap();
        let [first, second] = deferred.zk_transfers.as_slice() else {
            panic!("one ZkTransfer per transfer");
        };

        let after_deposit = CommitmentMmr::new().push(deposit_note()).unwrap();
        let deposit_root = after_deposit.frontier_root();
        let first_root = after_deposit
            .push(NoteCommitment(Fr::from(2u64)))
            .unwrap()
            .frontier_root();
        for (transfer, root, (input, output, payout)) in [
            (first, deposit_root, (1u64, 2u64, 3u64)),
            (second, first_root, (4, 5, 6)),
        ] {
            let public = transfer.inputs();
            assert_eq!(public.inputs[0].into_inner(), Fr::from(input));
            assert_eq!(public.outputs[0].into_inner(), Fr::from(output));
            assert_eq!(public.outputs[1].into_inner(), Fr::from(payout));
            assert_eq!(public.excess_value.into_inner(), Fr::from(0u64));
            assert_eq!(public.tx_commitment_root.into_inner(), root);
            assert_eq!(public.msg.into_inner(), step().msg());
        }
    }

    #[test]
    fn the_stf_proof_verifies_only_in_its_transaction() {
        let (channels, note_sets) = state();
        let proof = ZoneProveProof {
            stf_proof: stf_proof(&step(), &tx_hash_view()),
            ..sample_proof(2)
        };
        let deferred = verify_with(
            step(),
            proof.clone(),
            &channels,
            &note_sets,
            &tx_hash_view(),
        )
        .unwrap();
        assert!(batch_verify(deferred.stf_proof).is_ok());

        let other_tx = TxHashView::from(TxHash::from([8u8; 32]));
        let deferred = verify_with(step(), proof, &channels, &note_sets, &other_tx).unwrap();
        assert!(matches!(
            batch_verify(deferred.stf_proof),
            Err(BatchError::InvalidStfProof)
        ));
    }

    #[test]
    fn the_stf_proof_of_a_next_configuration_covers_its_config_root() {
        let (channels, note_sets) = state();
        let next_key = sum_square_setup::<STF_PUBLIC_INPUTS>(8).0;
        let operation = ZoneProveOp {
            next_config: Some(config(&next_key)),
            ..step()
        };
        let proof = ZoneProveProof {
            stf_proof: stf_proof(&operation, &tx_hash_view()),
            ..sample_proof(2)
        };
        let deferred = verify_with(
            operation,
            proof.clone(),
            &channels,
            &note_sets,
            &tx_hash_view(),
        )
        .unwrap();
        assert!(batch_verify(deferred.stf_proof).is_ok());

        // The same proof does not cover the step without the configuration.
        let deferred = verify_with(step(), proof, &channels, &note_sets, &tx_hash_view()).unwrap();
        assert!(matches!(
            batch_verify(deferred.stf_proof),
            Err(BatchError::InvalidStfProof)
        ));
    }

    fn execute<'a>(
        operation: &ZoneProveOp,
        tx_notes: &'a mut TxNoteState,
    ) -> ZoneProveExecutionContext<'a> {
        let (channels, note_sets) = state();
        let signed: SignedOperation<_, Verified, StandardMode> =
            SignedOperation::new(operation.clone(), sample_proof(operation.transfers.len()))
                .into_state_trusted();
        let (context, events) = signed
            .execute(ZoneProveExecutionContext {
                channels,
                note_sets,
                tx_notes,
                block_slot: Slot::from(BLOCK_SLOT),
            })
            .unwrap();
        assert_eq!(events, []);
        context
    }

    #[test]
    fn execute_mints_the_deposits_applies_the_transfers_and_pops_the_inscription() {
        let mut tx_notes = TxNoteState::new();
        let context = execute(&step(), &mut tx_notes);

        let zone_set = context.note_sets.channel(&zone_id()).unwrap();
        let expected = CommitmentMmr::new()
            .push(deposit_note())
            .unwrap()
            .push(NoteCommitment(Fr::from(2u64)))
            .unwrap()
            .push(NoteCommitment(Fr::from(5u64)))
            .unwrap();
        assert_eq!(zone_set.commitment_root(), expected.frontier_root());
        assert!(
            zone_set
                .contains_nullifier(&NoteNullifier(Fr::from(1u64)))
                .unwrap()
        );
        assert!(
            zone_set
                .contains_nullifier(&NoteNullifier(Fr::from(4u64)))
                .unwrap()
        );

        let ledger = context.note_sets.ledger();
        let payouts = CommitmentMmr::new()
            .push(NoteCommitment(Fr::from(3u64)))
            .unwrap()
            .push(NoteCommitment(Fr::from(6u64)))
            .unwrap();
        assert_eq!(ledger.commitment_root(), payouts.frontier_root());
        assert_eq!(context.tx_notes.buffer(NoteSetIndex::Ledger).len(), 2);
        assert_eq!(
            context
                .tx_notes
                .buffer(NoteSetIndex::Channel(zone_id()))
                .len(),
            0
        );

        let (_, zone) = context.channels.zone(zone_id()).unwrap();
        assert_eq!(zone.state_root, Fr::from(77u64));
        assert!(zone.deposits.is_empty());
        assert_eq!(zone.unproven.peek(), None);
    }

    #[test]
    fn execute_applies_a_next_configuration_and_restarts_the_round_robin() {
        let next_key = sum_square_setup::<STF_PUBLIC_INPUTS>(8).0;
        let next = ZoneConfig {
            posting_timeframe: 3.into(),
            ..config(&next_key)
        };
        let mut tx_notes = TxNoteState::new();
        let context = execute(
            &ZoneProveOp {
                next_config: Some(next.clone()),
                ..step()
            },
            &mut tx_notes,
        );

        let (zone, zone_state) = context.channels.zone(zone_id()).unwrap();
        assert_eq!(zone_state.config_root, next.root());
        assert_eq!(zone_state.key.key(), &next.verification_key);
        assert_eq!(zone.posting_timeframe, next.posting_timeframe);
        assert_eq!(zone.tip_sequencer, 0);
        assert_eq!(zone.tip_slot, Slot::from(BLOCK_SLOT));
        assert_eq!(zone.tip_sequencer_starting_slot, Slot::from(BLOCK_SLOT));
    }
}
