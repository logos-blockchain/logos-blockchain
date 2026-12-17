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
        batch::DeferredZkTransfer,
        channel::{
            ChannelData, ChannelState, Channels, Error, ZkChannelData,
            posting_timeout_within_timeframe,
        },
        gas::{
            Gas, GasOverflow, GasProfile, OpGasCalculator, OpGasContext, ZK_CHANNEL_KEY_GAS,
            ZK_CHANNEL_PROOF_GAS,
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
            channel::ChannelId,
            zk_transfer::{defer_zk_transfer, preverify_zk_transfer},
        },
        transactions::{
            hash::TxHashView,
            states::{Preverified, Unverified, Verified},
        },
        zk_channel::{StfProof, StfPublicInputs, ZkChannelConfig, ZkChannelKey, ZkData},
    },
};

/// `DepositIds = UINT16 *Hash32` and `ZkChannelTransfers = UINT16
/// *ZkChannelTransfer`.
pub const MAX_ZK_CHANNEL_LIST_LEN: usize = u16::MAX as usize;
pub type DepositIds = UpperBoundedVec<Hash, MAX_ZK_CHANNEL_LIST_LEN>;
pub type ZkChannelTransfers = UpperBoundedVec<ZkChannelTransfer, MAX_ZK_CHANNEL_LIST_LEN>;

/// A transfer of a step: a `ZkTransfer` whose outputs are its `outputs`, notes
/// of the ZK channel note set, followed by its `payouts`, notes of the ledger
/// note set. It balances exactly.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode, BinaryDecode)]
pub struct ZkChannelTransfer {
    pub inputs: InputNullifiers,
    pub outputs: OutputCommitments,
    pub payouts: OutputCommitments,
}

impl ZkChannelTransfer {
    fn created(&self) -> impl Iterator<Item = &NoteCommitment> {
        self.outputs.iter().chain(self.payouts.iter())
    }

    /// Whether the transfer spends from or adds to the ZK channel note set.
    #[must_use]
    pub const fn moves_zk_channel_notes(&self) -> bool {
        !self.inputs.is_empty() || !self.outputs.is_empty()
    }
}

/// `ZK_CHANNEL_PROVE`: applies the oldest unproven inscription of a ZK channel
/// with a step. Anyone posts it.
///
/// The step mints the pending deposits it lists into one note of the ZK
/// channel, the deposit note, applies its transfers to the notes of the ZK
/// channel and pays their payouts to the ledger note set, and sets the next
/// state root of the ZK channel and, when it carries one, its next
/// configuration. Its STF proof covers all of it through the hash of its
/// transaction.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, BinaryEncode)]
pub struct ZkChannelProveOp {
    pub zk_channel: ChannelId,
    /// The `op_id` of the inscription the step proves.
    pub inscription_id: Hash,
    /// The `op_id` of each pending deposit the step mints.
    pub deposits: DepositIds,
    /// The transfers of the step, in the order they apply.
    pub transfers: ZkChannelTransfers,
    /// The next state root of the ZK channel.
    #[serde(with = "serde_fr")]
    pub state_root: Fr,
    /// A slot the STF reads, no later than the block of the step.
    pub stf_slot: Slot,
    /// The next configuration of the ZK channel, `None` to keep the current
    /// one.
    pub next_config: Option<ZkChannelConfig>,
}

impl BinaryDecode for ZkChannelProveOp {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, zk_channel) = ChannelId::decode(input, &())?;
        let (rest, inscription_id) = Hash::decode(rest, &())?;
        let (rest, deposits) = DepositIds::decode(rest, &())?;
        let (rest, transfers) = ZkChannelTransfers::decode(rest, &())?;
        let (rest, state_root) = Fr::decode(rest, &())?;
        let (rest, stf_slot) = Slot::decode(rest, &())?;
        // `OptionalConfig = %x00 / (%x01 ZkChannelConfig)`
        let (rest, tag) = u8::decode(rest, &())?;
        let (rest, next_config) = match tag {
            0 => (rest, None),
            1 => {
                let (rest, config) = ZkChannelConfig::decode(rest, &())?;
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
                zk_channel,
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

impl ZkChannelProveOp {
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
}

impl OpId for ZkChannelProveOp {
    fn op_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

/// The proof of a step: one `ZkTransfer` per transfer, in their order, and the
/// STF proof under the current key of the ZK channel (`ZkChannelProveOpProof`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZkChannelProveProof {
    pub transfer_proofs: Vec<ZkTransferProof>,
    pub stf_proof: StfProof,
}

impl ZkChannelProveProof {
    /// The number of transfers of `operation`, the context its proof decodes
    /// with.
    #[must_use]
    pub const fn decode_context(operation: &ZkChannelProveOp) -> usize {
        operation.transfers.len()
    }

    /// The size of the encoded proof of `operation`.
    #[must_use]
    pub const fn encoded_length_for(operation: &ZkChannelProveOp) -> usize {
        (operation.transfers.len() + 1) * COMPRESSED_PROOF_SIZE
    }
}

impl BinaryEncode for ZkChannelProveProof {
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

impl BinaryDecode for ZkChannelProveProof {
    // The number of transfers of the step.
    type Context = usize;

    fn decode<'input>(
        input: &'input [u8],
        transfers: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let mut rest = input;
        let mut transfer_proofs = Vec::with_capacity((*transfers).min(MAX_ZK_CHANNEL_LIST_LEN));
        for _ in 0..*transfers {
            let (next, proof) = ZkTransferProof::decode(rest, &())?;
            transfer_proofs.push(proof);
            rest = next;
        }
        let (rest, stf_proof) = StfProof::decode(rest, &())?;
        Ok((
            rest,
            Self {
                transfer_proofs,
                stf_proof,
            },
        ))
    }
}

impl ProvableOperation for ZkChannelProveOp {
    type Proof = ZkChannelProveProof;
    const CODE: u8 = 0x43;
}

impl OpGasCalculator for ZkChannelProveOp {
    // Each transfer as a Transfer of its notes, the STF proof, and the key of a
    // next configuration.
    fn execution_gas(
        &self,
        profile: &GasProfile,
        _context: &impl OpGasContext,
    ) -> Result<Gas, GasOverflow> {
        let mut gas = ZK_CHANNEL_PROOF_GAS;
        for transfer in self.transfers.iter() {
            let transfer_gas = profile.transfer.checked_add(profile.spend_gas(
                transfer.inputs.len(),
                transfer.outputs.len() + transfer.payouts.len(),
            )?)?;
            gas = gas.checked_add(transfer_gas)?;
        }
        if self.next_config.is_some() {
            gas = gas.checked_add(ZK_CHANNEL_KEY_GAS)?;
        }
        Ok(gas)
    }
}

pub struct ZkChannelProveValidationContext<'a> {
    pub channels: &'a Channels,
    pub note_sets: &'a NoteSets,
    pub block_slot: Slot,
    pub tx_hash_view: &'a TxHashView,
}

pub struct ZkChannelProveExecutionContext<'a> {
    pub channels: Channels,
    pub note_sets: NoteSets,
    pub tx_notes: &'a mut TxNoteState,
    pub block_slot: Slot,
}

impl PreverifiableOperation<StandardMode>
    for SignedOperation<ZkChannelProveOp, Unverified, StandardMode>
{
    type Context<'a> = ();
    type Error = Error;

    // One proof per transfer, each transfer fitting the `ZkTransfer` circuit,
    // distinct deposits, and the points of a next key valid. The posting
    // timeout of a next configuration must not exceed its posting timeframe
    // when both are non-zero.
    fn preverify(&self, _context: &Self::Context<'_>) -> Result<(), Self::Error> {
        let operation = self.operation();
        let proofs = self.proof().transfer_proofs.len();
        if proofs != operation.transfers.len() {
            return Err(Error::ZkChannelTransferProofCount {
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
            if !posting_timeout_within_timeframe(&config.posting_timeframe, &config.posting_timeout)
            {
                return Err(Error::InvalidChannelConfig);
            }
            config.verification_key.to_groth16()?;
        }
        Ok(())
    }
}

impl VerifiableOperation<StandardMode>
    for SignedOperation<ZkChannelProveOp, Preverified, StandardMode>
{
    type DeferredProof = Vec<DeferredZkTransfer>;
    type Context<'a> = ZkChannelProveValidationContext<'a>;
    type Error = Error;

    fn verify(&self, context: &Self::Context<'_>) -> Result<Self::DeferredProof, Self::Error> {
        let operation = self.operation();
        let zk_channel = &context
            .channels
            .zk_channel_data(operation.zk_channel)?
            .zk_state;
        let slot_k = oldest_inscription(operation, zk_channel)?;
        let total = minted_value(operation, zk_channel)?;
        let msg = operation.msg();

        // The transfers are verified against the live MMR of the ZK channel
        // note set, extended with the deposit note, then with the
        // outputs of each earlier transfer.
        let note_set = context
            .note_sets
            .channel(&operation.zk_channel)
            .expect("a ZK channel holds a note set");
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
                    return Err(Error::ZkChannelDoubleSpend(*note_nullifier));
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

        // A configuration with the current config root gives the STF proof
        // the same public inputs as no configuration, yet restarts the
        // round-robin.
        let next_config_root = match &operation.next_config {
            Some(config) => {
                let root = config.root();
                if root == zk_channel.config_root {
                    return Err(Error::UnchangedZkChannelConfig {
                        zk_channel: operation.zk_channel,
                    });
                }
                root
            }
            None => zk_channel.config_root,
        };

        if context.block_slot < operation.stf_slot {
            return Err(Error::StfSlotAhead {
                stf_slot: operation.stf_slot,
                block_slot: context.block_slot,
            });
        }

        // The STF proof is verified alone, under the key of its ZK channel:
        // unlike the ZkTransfers, it is not batched with the proofs of
        // the block.
        let public = StfPublicInputs {
            state_root: zk_channel.state_root,
            next_state_root: operation.state_root,
            config_root: zk_channel.config_root,
            next_config_root,
            inscription_id: msg,
            inscription_slot: slot_k,
            stf_slot: operation.stf_slot,
            tx_hash: *context.tx_hash_view.as_fr(),
        };
        if !zk_channel.key.verify(&self.proof().stf_proof, &public)? {
            return Err(Error::InvalidStfProof {
                zk_channel: operation.zk_channel,
            });
        }
        Ok(zk_transfers)
    }
}

impl<Mode: VerificationMode> ExecutableOperation
    for SignedOperation<ZkChannelProveOp, Verified, Mode>
{
    type Context<'a> = ZkChannelProveExecutionContext<'a>;
    type Error = Error;

    fn execute<'a>(
        &self,
        mut context: Self::Context<'a>,
    ) -> Result<(Self::Context<'a>, Vec<TxEvent>), Self::Error> {
        let operation = self.operation();
        let channel = context.channels.zk_channel_data(operation.zk_channel)?;
        oldest_inscription(operation, &channel.zk_state)?;
        let total = minted_value(operation, &channel.zk_state)?;

        // Mint the deposits into the deposit note, then apply the transfers,
        // in order. The outputs join the ZK channel note set and no buffer, the
        // payouts the ledger note set and its buffer.
        let mut note_set = context
            .note_sets
            .channel(&operation.zk_channel)
            .expect("a ZK channel holds a note set")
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

        let mut deposits = channel.zk_state.deposits.clone();
        for deposit_id in operation.deposits.iter() {
            deposits = deposits.remove(deposit_id);
        }
        let mut zk_state = ZkData {
            deposits,
            unproven: channel
                .zk_state
                .unproven
                .dequeue()
                .expect("the step proves an unproven inscription"),
            state_root: operation.state_root,
            ..channel.zk_state.clone()
        };
        let mut base = channel.base.clone();
        // A next configuration applies from the block of its step, and
        // restarts the round-robin.
        if let Some(config) = &operation.next_config {
            zk_state.key = Arc::new(ZkChannelKey::new(config.verification_key.clone())?);
            zk_state.config_root = config.root();
            base = ChannelData {
                accredited_keys: Arc::new(config.keys.map_ref(|key| key.into_unverified())),
                tip_slot: context.block_slot,
                tip_sequencer: 0,
                tip_sequencer_starting_slot: context.block_slot,
                posting_timeframe: config.posting_timeframe.clone(),
                posting_timeout: config.posting_timeout.clone(),
                ..base
            };
        }
        context.channels.channels = context.channels.channels.insert(
            operation.zk_channel,
            ChannelState::ZkChannel(ZkChannelData { base, zk_state }),
        );
        Ok((context, Vec::new()))
    }
}

// The slot of the block of the inscription the step proves, which must be the
// oldest unproven one of the ZK channel.
fn oldest_inscription(operation: &ZkChannelProveOp, zk_channel: &ZkData) -> Result<Slot, Error> {
    match zk_channel.unproven.peek() {
        Some((inscription_id, slot)) if *inscription_id == operation.inscription_id => Ok(*slot),
        _ => Err(Error::NotOldestInscription {
            zk_channel: operation.zk_channel,
            inscription_id: operation.inscription_id,
        }),
    }
}

// The total value of the deposits the step mints, each pending in the ZK
// channel.
fn minted_value(operation: &ZkChannelProveOp, zk_channel: &ZkData) -> Result<Value, Error> {
    operation.deposits.iter().try_fold(0, |total: Value, id| {
        let deposit = zk_channel
            .deposits
            .get(id)
            .ok_or(Error::DepositNotPending(*id))?;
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
    use lb_key_management_system_keys::keys::Ed25519Key;

    use super::*;
    use crate::mantle::{
        TxHash,
        channel::ChannelKind,
        note_set::CommitmentMmr,
        notes::NoteNullifier,
        ops::{
            channel::{MsgId, UnverifiedChannelKeys},
            op_proof::samples::SampleProof as _,
        },
        zk_channel::{
            PendingDeposit, STF_PUBLIC_INPUTS, ZkChannelVerificationKey,
            test_utils::{create_zk_channel, sample_config},
        },
    };

    const INSCRIPTION: Hash = [0x56; 32];
    const DEPOSIT: Hash = [0x4d; 32];
    const INSCRIPTION_SLOT: u64 = 5;
    const BLOCK_SLOT: u64 = 9;

    fn zk_channel_id() -> ChannelId {
        ChannelId::from([0x4c; 32])
    }

    fn keys() -> (Groth16VerificationKey, TestProvingKey) {
        sum_square_setup::<STF_PUBLIC_INPUTS>(7)
    }

    fn config(key: &Groth16VerificationKey) -> ZkChannelConfig {
        ZkChannelConfig {
            verification_key: ZkChannelVerificationKey::try_from(key).unwrap(),
            ..sample_config([Ed25519Key::from_bytes(&[15; 32]).public_key()].into())
        }
    }

    // The ZK channel under the key of the sum square circuit, with one unproven
    // inscription and one pending deposit of 10.
    fn state() -> (Channels, NoteSets) {
        let (channels, note_sets) = create_zk_channel(
            Channels::new(),
            NoteSets::new(),
            zk_channel_id(),
            MsgId::root(),
            &config(&keys().0),
        );
        let channel = channels.zk_channel_data(zk_channel_id()).unwrap();
        let zk_channel = ZkChannelData {
            zk_state: ZkData {
                unproven: channel
                    .zk_state
                    .unproven
                    .enqueue((INSCRIPTION, Slot::from(INSCRIPTION_SLOT))),
                deposits: channel.zk_state.deposits.insert(
                    DEPOSIT,
                    PendingDeposit {
                        value: 10,
                        intent: Fr::from(3u64),
                    },
                ),
                ..channel.zk_state.clone()
            },
            ..channel.clone()
        };
        let mut channels = channels;
        channels.channels = channels
            .channels
            .insert(zk_channel_id(), ChannelState::ZkChannel(zk_channel));
        (channels, note_sets)
    }

    fn transfer(input: u64, output: u64, payout: u64) -> ZkChannelTransfer {
        ZkChannelTransfer {
            inputs: [NoteNullifier(Fr::from(input))].into(),
            outputs: [NoteCommitment(Fr::from(output))].into(),
            payouts: [NoteCommitment(Fr::from(payout))].into(),
        }
    }

    // A step proving the inscription, minting the deposit, with two transfers
    // and no next configuration.
    fn step() -> ZkChannelProveOp {
        ZkChannelProveOp {
            zk_channel: zk_channel_id(),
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

    fn sample_proof(transfers: usize) -> ZkChannelProveProof {
        ZkChannelProveProof {
            transfer_proofs: vec![ZkTransferProof::sample(); transfers],
            stf_proof: StfProof::sample(),
        }
    }

    fn preverified(
        operation: ZkChannelProveOp,
        proof: ZkChannelProveProof,
    ) -> Result<SignedOperation<ZkChannelProveOp, Preverified, StandardMode>, Error> {
        SignedOperation::<_, Unverified, StandardMode>::new(operation, proof).into_preverified(&())
    }

    fn verify_with(
        operation: ZkChannelProveOp,
        proof: ZkChannelProveProof,
        channels: &Channels,
        note_sets: &NoteSets,
        tx_hash_view: &TxHashView,
    ) -> Result<Vec<DeferredZkTransfer>, Error> {
        preverified(operation, proof)?.verify(&ZkChannelProveValidationContext {
            channels,
            note_sets,
            block_slot: Slot::from(BLOCK_SLOT),
            tx_hash_view,
        })
    }

    // Verifies `operation` against the sample state, with the STF proof of
    // its transaction.
    fn verify(operation: ZkChannelProveOp) -> Result<Vec<DeferredZkTransfer>, Error> {
        let (channels, note_sets) = state();
        let proof = ZkChannelProveProof {
            stf_proof: stf_proof(&operation, &tx_hash_view()),
            ..sample_proof(operation.transfers.len())
        };
        verify_with(operation, proof, &channels, &note_sets, &tx_hash_view())
    }

    // The STF proof of `operation` against the sample state, in the
    // transaction of `tx_hash_view`.
    fn stf_proof(operation: &ZkChannelProveOp, tx_hash_view: &TxHashView) -> StfProof {
        let (channels, _) = state();
        let zk_channel = &channels.zk_channel_data(zk_channel_id()).unwrap().zk_state;
        let next_config_root = operation
            .next_config
            .as_ref()
            .map_or(zk_channel.config_root, ZkChannelConfig::root);
        let public = StfPublicInputs {
            state_root: zk_channel.state_root,
            next_state_root: operation.state_root,
            config_root: zk_channel.config_root,
            next_config_root,
            inscription_id: operation.msg(),
            inscription_slot: Slot::from(INSCRIPTION_SLOT),
            stf_slot: operation.stf_slot,
            tx_hash: *tx_hash_view.as_fr(),
        };
        let proof = sum_square_prove(&keys().1, public.to_array(), 11);
        StfProof::new(CompressedGroth16Proof::try_from(&proof).unwrap())
    }

    fn deposit_note() -> NoteCommitment {
        step().deposit_note(10).unwrap()
    }

    #[test]
    fn decode_rejects_an_optional_config_tag_other_than_0_or_1() {
        let mut bytes = step().encode();
        *bytes.last_mut().unwrap() = 2;
        assert!(ZkChannelProveOp::decode_all(&bytes, &()).is_err());
    }

    #[test]
    fn preverify_rejects_a_proof_count_other_than_the_transfer_count() {
        assert_eq!(
            preverified(step(), sample_proof(1)).map(|_| ()),
            Err(Error::ZkChannelTransferProofCount {
                transfers: 2,
                proofs: 1
            })
        );
    }

    #[test]
    fn preverify_rejects_a_deposit_minted_twice() {
        let operation = ZkChannelProveOp {
            deposits: [DEPOSIT, DEPOSIT].into(),
            ..step()
        };
        assert_eq!(
            preverified(operation, sample_proof(2)).map(|_| ()),
            Err(Error::DuplicateDeposit(DEPOSIT))
        );
    }

    #[test]
    fn preverify_rejects_a_next_posting_timeout_above_the_posting_timeframe() {
        let operation = ZkChannelProveOp {
            next_config: Some(ZkChannelConfig {
                posting_timeframe: 10.into(),
                posting_timeout: 11.into(),
                ..config(&keys().0)
            }),
            zk_channel: ChannelId::from([0u8; 32]),
            ..step()
        };
        assert_eq!(
            preverified(operation, sample_proof(2)).map(|_| ()),
            Err(Error::InvalidChannelConfig)
        );
    }

    #[test]
    fn verify_rejects_a_step_of_another_inscription_than_the_oldest() {
        let operation = ZkChannelProveOp {
            inscription_id: [1; 32],
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::NotOldestInscription {
                zk_channel: zk_channel_id(),
                inscription_id: [1; 32]
            }
        );
    }

    #[test]
    fn verify_rejects_a_deposit_not_pending() {
        let operation = ZkChannelProveOp {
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
        let operation = ZkChannelProveOp {
            transfers: [transfer(1, 2, 3), transfer(1, 5, 6)].into(),
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::ZkChannelDoubleSpend(NoteNullifier(Fr::from(1u64)))
        );
    }

    #[test]
    fn verify_rejects_an_stf_slot_after_the_block() {
        let operation = ZkChannelProveOp {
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
        let operation = ZkChannelProveOp {
            zk_channel: ChannelId::from([1; 32]),
            ..step()
        };
        let (channels, note_sets) = state();
        let keys = UnverifiedChannelKeys::new_unchecked(Vec::new());
        let (channels, note_sets) =
            channels.create_channel(ChannelId::from([1; 32]), Slot::from(0u64), keys, note_sets);
        assert!(matches!(
            verify_with(
                operation,
                sample_proof(2),
                &channels,
                &note_sets,
                &tx_hash_view()
            ),
            Err(Error::WrongKind {
                expected: ChannelKind::ZkChannel,
                ..
            })
        ));
    }

    #[test]
    fn verify_proves_each_transfer_against_the_live_zk_channel_set_bound_to_the_inscription() {
        let zk_transfers = verify(step()).unwrap();
        let [first, second] = zk_transfers.as_slice() else {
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
    fn verify_rejects_a_next_config_with_the_current_config_root() {
        let operation = ZkChannelProveOp {
            next_config: Some(config(&keys().0)),
            ..step()
        };
        assert_eq!(
            verify(operation).unwrap_err(),
            Error::UnchangedZkChannelConfig {
                zk_channel: zk_channel_id()
            }
        );
    }

    #[test]
    fn the_stf_proof_verifies_only_in_its_transaction() {
        let (channels, note_sets) = state();
        let proof = ZkChannelProveProof {
            stf_proof: stf_proof(&step(), &tx_hash_view()),
            ..sample_proof(2)
        };
        assert!(
            verify_with(
                step(),
                proof.clone(),
                &channels,
                &note_sets,
                &tx_hash_view()
            )
            .is_ok()
        );

        let other_tx = TxHashView::from(TxHash::from([8u8; 32]));
        assert_eq!(
            verify_with(step(), proof, &channels, &note_sets, &other_tx).unwrap_err(),
            Error::InvalidStfProof {
                zk_channel: zk_channel_id()
            }
        );
    }

    #[test]
    fn the_stf_proof_of_a_next_configuration_covers_its_config_root() {
        let (channels, note_sets) = state();
        let next_key = sum_square_setup::<STF_PUBLIC_INPUTS>(8).0;
        let operation = ZkChannelProveOp {
            next_config: Some(config(&next_key)),
            ..step()
        };
        let proof = ZkChannelProveProof {
            stf_proof: stf_proof(&operation, &tx_hash_view()),
            ..sample_proof(2)
        };
        assert!(
            verify_with(
                operation,
                proof.clone(),
                &channels,
                &note_sets,
                &tx_hash_view()
            )
            .is_ok()
        );

        // The same proof does not cover the step without the configuration.
        assert_eq!(
            verify_with(step(), proof, &channels, &note_sets, &tx_hash_view()).unwrap_err(),
            Error::InvalidStfProof {
                zk_channel: zk_channel_id()
            }
        );
    }

    fn execute<'a>(
        operation: &ZkChannelProveOp,
        tx_notes: &'a mut TxNoteState,
    ) -> ZkChannelProveExecutionContext<'a> {
        let (channels, note_sets) = state();
        let signed: SignedOperation<_, Verified, StandardMode> =
            SignedOperation::new(operation.clone(), sample_proof(operation.transfers.len()))
                .into_state_trusted();
        let (context, events) = signed
            .execute(ZkChannelProveExecutionContext {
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

        let zk_channel_set = context.note_sets.channel(&zk_channel_id()).unwrap();
        let expected = CommitmentMmr::new()
            .push(deposit_note())
            .unwrap()
            .push(NoteCommitment(Fr::from(2u64)))
            .unwrap()
            .push(NoteCommitment(Fr::from(5u64)))
            .unwrap();
        assert_eq!(zk_channel_set.commitment_root(), expected.frontier_root());
        assert!(
            zk_channel_set
                .contains_nullifier(&NoteNullifier(Fr::from(1u64)))
                .unwrap()
        );
        assert!(
            zk_channel_set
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
                .buffer(NoteSetIndex::Channel(zk_channel_id()))
                .len(),
            0
        );

        let zk_channel = &context
            .channels
            .zk_channel_data(zk_channel_id())
            .unwrap()
            .zk_state;
        assert_eq!(zk_channel.state_root, Fr::from(77u64));
        assert!(zk_channel.deposits.is_empty());
        assert_eq!(zk_channel.unproven.peek(), None);
    }

    #[test]
    fn execute_applies_a_next_configuration_and_restarts_the_round_robin() {
        let next_key = sum_square_setup::<STF_PUBLIC_INPUTS>(8).0;
        let next = ZkChannelConfig {
            posting_timeframe: 3.into(),
            ..config(&next_key)
        };
        let mut tx_notes = TxNoteState::new();
        let context = execute(
            &ZkChannelProveOp {
                next_config: Some(next.clone()),
                ..step()
            },
            &mut tx_notes,
        );

        let ZkChannelData {
            base,
            zk_state: zk_channel,
        } = context.channels.zk_channel_data(zk_channel_id()).unwrap();
        assert_eq!(zk_channel.config_root, next.root());
        assert_eq!(zk_channel.key.key(), &next.verification_key);
        assert_eq!(base.posting_timeframe, next.posting_timeframe);
        assert_eq!(base.tip_sequencer, 0);
        assert_eq!(base.tip_slot, Slot::from(BLOCK_SLOT));
        assert_eq!(base.tip_sequencer_starting_slot, Slot::from(BLOCK_SLOT));
    }
}
