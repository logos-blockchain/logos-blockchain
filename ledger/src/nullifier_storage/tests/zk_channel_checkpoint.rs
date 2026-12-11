use std::{array::from_fn, slice::from_ref};

use lb_core::{
    mantle::{
        Op, OpProof, SignedOps, TxHash,
        batch::Error as BatchError,
        ledger::verification_mode::StandardMode,
        note_set::CommitmentMmr,
        notes::{Note, derive_note_nullifier},
        ops::{
            NoOpProof, OpId as _, ZkTransferProof,
            channel::{MsgId, inscribe::Inscription},
            transfer::test_utils::prove_transfer,
            zk_channel::{
                create::ZkChannelCreateOp,
                deposit::ZkChannelDepositOp,
                inscribe::ZkChannelInscribeOp,
                prove::{ZkChannelProveOp, ZkChannelProveProof},
            },
        },
        traits::Hashable as _,
        transactions::{OpProofs, Ops, TxList, states::Preverified},
        zk_channel::{
            PendingDeposit, STF_PUBLIC_INPUTS, StfProof, StfPublicInputs, ZkChannelVerificationKey,
            test_utils::sample_config,
        },
    },
    proofs::leader_proof::LeaderProof as _,
};
use lb_cryptarchia_engine::{PrunedBlocks, Slot, UncleSlots};
use lb_groth16::{
    CompressedGroth16Proof, Fr,
    test_utils::{TestProvingKey, sum_square_prove, sum_square_setup},
};
use lb_key_management_system_keys::keys::{Ed25519Key, ZkKey};
use lb_kv_store::{ErasedKv, MemKv};
use lb_mmr::MerklePath;

use super::{Chain, GENESIS, Id, LEDGER_SET, assert_zk_pending_records, channel, fr};
use crate::{
    Ledger, LedgerState, Restored,
    cryptarchia::tests::{computed_reward_value, config, generate_proof, genesis_parameters, note},
    test_utils::FORK_DIGEST,
    update::PreparedUpdate,
};

type Tx = SignedOps<Preverified, StandardMode>;

const COMMON: Id = [1; 32];
const FORK_PARENT: Id = [2; 32];
const STALE: Id = [3; 32];
const CANONICAL: Id = [4; 32];
const RETAINED: Id = [5; 32];
const NEXT: Id = [6; 32];
const REJECTED: Id = [7; 32];

struct Fixture {
    signer: Ed25519Key,
    create: ZkChannelCreateOp,
    stf_proving_key: TestProvingKey,
    funding: Vec<(Note, Fr, MerklePath)>,
    funding_root: Fr,
}

impl Fixture {
    fn new() -> Self {
        let signer = Ed25519Key::from_bytes(&[3; 32]);
        let (key, stf_proving_key) = sum_square_setup::<STF_PUBLIC_INPUTS>(3);
        let mut config = sample_config(signer.public_key().into());
        config.verification_key = ZkChannelVerificationKey::try_from(&key).unwrap();
        let secret = fr(9);
        let public = ZkKey::new(secret).to_public_key();
        let notes: [Note; 6] =
            from_fn(|index| Note::new(10_000_000_000, fr(index as u64 + 1), public));
        let mut mmr = CommitmentMmr::new();
        let mut paths = Vec::new();
        for note in &notes {
            let (next, path) = mmr.push_with_paths(note.commitment(), &mut paths).unwrap();
            mmr = next;
            paths.push(path);
        }
        Self {
            signer,
            create: ZkChannelCreateOp {
                zk_channel: channel(3),
                parent: MsgId::root(),
                config,
                state_root: fr(1),
            },
            stf_proving_key,
            funding: notes
                .into_iter()
                .zip(paths)
                .map(|(n, p)| (n, secret, p))
                .collect(),
            funding_root: mmr.frontier_root(),
        }
    }

    fn deposit(&self, input: usize) -> ZkChannelDepositOp {
        let (note, secret, _) = &self.funding[input];
        let nullifier =
            derive_note_nullifier(&note.commitment(), &ZkKey::new(*secret).nullifier_key());
        let value = 11 + input as u64;
        ZkChannelDepositOp {
            zk_channel: self.create.zk_channel,
            inputs: [nullifier].into(),
            commitment_merkle_root: self.funding_root,
            excess_value: note.value - value,
            value,
            intent: fr(100 + value),
            inscription: Inscription::new_unchecked(vec![input as u8]),
        }
    }

    fn deposit_proof(&self, input: usize, message: Fr) -> OpProof {
        // Each deposit spends a distinct genesis note against its recent root.
        let proof = prove_transfer(
            &self.funding[input..=input],
            &[],
            self.funding_root,
            message,
        );
        OpProof::ZkTransfer(ZkTransferProof::new(proof))
    }

    fn inscription(&self, parent: MsgId, content: &[u8]) -> ZkChannelInscribeOp {
        ZkChannelInscribeOp {
            zk_channel: self.create.zk_channel,
            inscription: Inscription::new_unchecked(content.to_vec()),
            parent,
            signer: self.signer.public_key(),
        }
    }

    fn inscribe_proof(&self, hash: TxHash) -> OpProof {
        OpProof::Ed25519Sig(self.signer.sign_payload(hash.as_signing_bytes()))
    }

    fn step(
        &self,
        inscription: &ZkChannelInscribeOp,
        deposit: Option<&ZkChannelDepositOp>,
        state_root: u64,
    ) -> ZkChannelProveOp {
        ZkChannelProveOp {
            zk_channel: self.create.zk_channel,
            inscription_id: inscription.op_id(),
            deposits: deposit.map_or_else(|| [].into(), |deposit| [deposit.op_id()].into()),
            transfers: [].into(),
            state_root: fr(state_root),
            stf_slot: slot(COMMON),
            next_config: None,
        }
    }

    fn step_proof(&self, step: &ZkChannelProveOp, state_root: Fr, hash: TxHash) -> OpProof {
        let config_root = self.create.config.root();
        let public = StfPublicInputs {
            state_root,
            next_state_root: step.state_root,
            config_root,
            next_config_root: config_root,
            inscription_id: step.msg(),
            inscription_slot: slot(COMMON),
            stf_slot: step.stf_slot,
            tx_hash: hash.to_fr(),
        };
        let proof = sum_square_prove(&self.stf_proving_key, public.to_array(), 5);
        OpProof::ZkChannelProve(ZkChannelProveProof {
            transfer_proofs: Vec::new(),
            stf_proof: StfProof::new(CompressedGroth16Proof::try_from(&proof).unwrap()),
        })
    }

    fn fork_tx(
        &self,
        steps: &[ZkChannelProveOp],
        inscription: &ZkChannelInscribeOp,
        input: usize,
        mut state_root: Fr,
    ) -> (Tx, ZkChannelDepositOp) {
        let deposit = self.deposit(input);
        let tx = signed_tx(
            steps.iter().cloned().map(Op::ZkChannelProve).chain([
                Op::ZkChannelInscribe(inscription.clone()),
                Op::ZkChannelDeposit(deposit.clone()),
            ]),
            |hash| {
                let mut proofs: Vec<_> = steps
                    .iter()
                    .map(|step| {
                        let proof = self.step_proof(step, state_root, hash);
                        state_root = step.state_root;
                        proof
                    })
                    .collect();
                proofs.extend([
                    self.inscribe_proof(hash),
                    self.deposit_proof(input, hash.to_fr()),
                ]);
                proofs
            },
        );
        (tx, deposit)
    }
}

fn signed_tx(ops: impl IntoIterator<Item = Op>, proofs: impl FnOnce(TxHash) -> Vec<OpProof>) -> Tx {
    let ops = Ops::new(
        FORK_DIGEST,
        TxList::new_unchecked(ops.into_iter().collect()),
    );
    let proofs = OpProofs::new_unchecked(proofs(ops.hash()));
    SignedOps::from_parts(ops, proofs)
        .unwrap()
        .preverify()
        .unwrap()
}

fn slot(block: Id) -> Slot {
    Slot::from(u64::from(block[0]))
}

fn prepare(ledger: &Ledger<Id>, parent: Id, block: Id, txs: &[Tx]) -> PreparedUpdate<Id> {
    let slot = slot(block);
    let proof = generate_proof(
        &ledger.state(&parent).unwrap().cryptarchia_ledger,
        &note(),
        slot,
    );
    let uncles = UncleSlots::default();
    let reward = computed_reward_value(ledger, parent, slot, &proof, &uncles, txs.iter().cloned())
        .expect("the block transactions execute");
    ledger
        .prepare_update(
            block,
            parent,
            slot,
            &proof.entropy(),
            proof.reward_commitment(),
            reward,
            &uncles,
            txs.iter().cloned(),
        )
        .unwrap()
}

fn commit(ledger: &mut Ledger<Id>, parent: Id, block: Id, txs: &[Tx]) {
    let update = prepare(ledger, parent, block, txs)
        .verify_batch_proofs()
        .unwrap();
    ledger.commit_update(update).unwrap();
}

fn receive(chain: &mut Chain, parent: Id, block: Id) -> PrunedBlocks<Id> {
    chain
        .engine
        .receive_block(block, parent, slot(block), UncleSlots::default())
        .unwrap()
        .0
}

fn assert_pending(
    ledger: &Ledger<Id>,
    block: Id,
    deposits: &[&ZkChannelDepositOp],
    inscriptions: &[(&ZkChannelInscribeOp, Id)],
) {
    assert_zk_pending_records(
        ledger.state(&block).unwrap(),
        deposits.iter().map(|deposit| {
            (
                deposit.op_id(),
                PendingDeposit {
                    value: deposit.value,
                    intent: deposit.intent,
                },
            )
        }),
        inscriptions
            .iter()
            .map(|(inscription, posted)| (inscription.op_id(), slot(*posted))),
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Keep both forks and the checkpoint and replay boundaries in one scenario"
)]
fn zk_channel_checkpoint_finalizes_the_canonical_fork_and_replays_its_retained_block() {
    let fixture = Fixture::new();
    let mut chain = Chain::with_genesis(ErasedKv::into_dyn(MemKv::new()), |_| {
        LedgerState::from_notes(
            fixture.funding.iter().map(|(note, _, _)| *note),
            &config(),
            &genesis_parameters(),
        )
    });
    let first = fixture.inscription(fixture.create.parent, b"first");
    let second = fixture.inscription(first.id(), b"second");
    let first_deposit = fixture.deposit(0);
    let second_deposit = fixture.deposit(1);
    let common_tx = signed_tx(
        [
            Op::ZkChannelCreate(fixture.create.clone()),
            Op::ZkChannelInscribe(first.clone()),
            Op::ZkChannelInscribe(second.clone()),
            Op::ZkChannelDeposit(first_deposit.clone()),
            Op::ZkChannelDeposit(second_deposit.clone()),
        ],
        |hash| {
            vec![
                OpProof::None(NoOpProof),
                fixture.inscribe_proof(hash),
                fixture.inscribe_proof(hash),
                fixture.deposit_proof(0, hash.to_fr()),
                fixture.deposit_proof(1, hash.to_fr()),
            ]
        },
    );
    commit(&mut chain.ledger, GENESIS, COMMON, &[common_tx]);
    assert!(receive(&mut chain, GENESIS, COMMON).is_empty());
    commit(&mut chain.ledger, COMMON, FORK_PARENT, &[]);
    let pruned = receive(&mut chain, COMMON, FORK_PARENT);
    assert_eq!(chain.engine.lib(), COMMON);
    chain
        .ledger
        .prune_with_lib_state(COMMON, &pruned, &COMMON[0])
        .unwrap();
    let baseline = chain.restore();
    assert_eq!(baseline.lib, COMMON);
    assert_pending(
        &baseline.ledger,
        COMMON,
        &[&first_deposit, &second_deposit],
        &[(&first, COMMON), (&second, COMMON)],
    );

    // The stale fork consumes both common inscriptions and the second deposit.
    let stale_inscription = fixture.inscription(second.id(), b"stale");
    let (stale_tx, stale_deposit) = fixture.fork_tx(
        &[
            fixture.step(&first, Some(&second_deposit), 2),
            fixture.step(&second, None, 3),
        ],
        &stale_inscription,
        2,
        fixture.create.state_root,
    );
    commit(&mut chain.ledger, FORK_PARENT, STALE, &[stale_tx]);
    assert_pending(
        &chain.ledger,
        STALE,
        &[&first_deposit, &stale_deposit],
        &[(&stale_inscription, STALE)],
    );
    let stale_version = chain.version(STALE);
    let mut pruned = receive(&mut chain, FORK_PARENT, STALE);

    let canonical_inscription = fixture.inscription(second.id(), b"canonical");
    let first_step = fixture.step(&first, Some(&first_deposit), 4);
    let (canonical_tx, canonical_deposit) = fixture.fork_tx(
        from_ref(&first_step),
        &canonical_inscription,
        3,
        fixture.create.state_root,
    );
    commit(&mut chain.ledger, FORK_PARENT, CANONICAL, &[canonical_tx]);
    pruned.extend(&receive(&mut chain, FORK_PARENT, CANONICAL));

    // Execution stages an inscription and deposit before the wrong-message
    // transfer proof rejects the candidate block at batch verification.
    let rejected_inscription = fixture.inscription(canonical_inscription.id(), b"rejected");
    let rejected_deposit = fixture.deposit(5);
    let rejected_tx = signed_tx(
        [
            Op::ZkChannelInscribe(rejected_inscription),
            Op::ZkChannelDeposit(rejected_deposit.clone()),
        ],
        |hash| {
            vec![
                fixture.inscribe_proof(hash),
                fixture.deposit_proof(5, fr(0)),
            ]
        },
    );
    assert!(matches!(
        prepare(&chain.ledger, CANONICAL, REJECTED, &[rejected_tx]).verify_batch_proofs(),
        Err(BatchError::InvalidZkTransfers)
    ));

    let retained_inscription = fixture.inscription(canonical_inscription.id(), b"retained");
    let (retained_tx, retained_deposit) = fixture.fork_tx(
        &[fixture.step(&second, Some(&second_deposit), 5)],
        &retained_inscription,
        4,
        first_step.state_root,
    );
    let retained_txs = [retained_tx];
    let replayed_deposits = [&canonical_deposit, &retained_deposit];
    let replayed_inscriptions = [
        (&canonical_inscription, CANONICAL),
        (&retained_inscription, RETAINED),
    ];
    commit(&mut chain.ledger, CANONICAL, RETAINED, &retained_txs);
    assert_pending(
        &chain.ledger,
        RETAINED,
        &replayed_deposits,
        &replayed_inscriptions,
    );
    let retained_version = chain.version(RETAINED);
    pruned.extend(&receive(&mut chain, CANONICAL, RETAINED));
    assert_eq!(chain.engine.lib(), CANONICAL);
    assert!(pruned.stale_blocks().any(|block| *block == STALE));
    chain
        .ledger
        .prune_with_lib_state(CANONICAL, &pruned, &CANONICAL[0])
        .unwrap();
    assert!(chain.ledger.state(&STALE).is_none());
    assert_eq!(chain.written(LEDGER_SET, stale_version), 0);

    let Restored {
        lib,
        ledger: mut recovered,
        ..
    } = chain.restore();
    assert_eq!(lib, CANONICAL);
    // The second deposit and inscription consumed on the stale fork still
    // wait here. Neither the stale nor the rejected additions are present.
    assert_pending(
        &recovered,
        lib,
        &[&second_deposit, &canonical_deposit],
        &[(&second, COMMON), (&canonical_inscription, CANONICAL)],
    );
    let note_sets = recovered.state(&lib).unwrap().latest_note_sets();
    assert!(
        note_sets
            .ledger()
            .contains_nullifier(&canonical_deposit.inputs[0])
            .unwrap()
    );
    for deposit in [&stale_deposit, &rejected_deposit, &retained_deposit] {
        assert!(
            !note_sets
                .ledger()
                .contains_nullifier(&deposit.inputs[0])
                .unwrap()
        );
    }

    commit(&mut recovered, CANONICAL, RETAINED, &retained_txs);
    assert_eq!(chain.version(RETAINED), retained_version);
    assert_eq!(recovered.discard_lost_blocks().unwrap(), 0);
    assert_pending(
        &recovered,
        RETAINED,
        &replayed_deposits,
        &replayed_inscriptions,
    );

    commit(&mut recovered, RETAINED, NEXT, &[]);
    let pruned = receive(&mut chain, RETAINED, NEXT);
    assert_eq!(chain.engine.lib(), RETAINED);
    recovered
        .prune_with_lib_state(RETAINED, &pruned, &RETAINED[0])
        .unwrap();
    let restarted = chain.restore();
    assert_eq!(restarted.lib, RETAINED);
    assert_pending(
        &restarted.ledger,
        RETAINED,
        &replayed_deposits,
        &replayed_inscriptions,
    );
    assert!(
        restarted
            .ledger
            .state(&RETAINED)
            .unwrap()
            .latest_note_sets()
            .ledger()
            .contains_nullifier(&retained_deposit.inputs[0])
            .unwrap()
    );
}
