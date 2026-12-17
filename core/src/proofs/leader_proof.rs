use core::fmt::Debug;
use std::sync::LazyLock;

use ark_ff::{AdditiveGroup as _, PrimeField as _};
use lb_binary_codec::{
    bincode::BoundedSerializeOp,
    canonical::{BinaryDecode, BinaryEncode, DecodeError},
};
use lb_groth16::{COMPRESSED_PROOF_SIZE, FR_BYTES_SIZE, Fr, fr_from_bytes, serde::serde_fr};
use lb_key_management_system_keys::keys::{
    ED25519_PUBLIC_KEY_SIZE, Ed25519PublicKey, UnverifiedEd25519PublicKey, ZkPublicKey,
};
use lb_log_targets::proofs;
use lb_poseidon2::Poseidon2Bn254Hasher;
use lb_utxotree::MerklePath;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::error;

use crate::{
    mantle::{
        ledger::{NoteId, Utxo},
        ops::leader_claim::VoucherCm,
    },
    proofs::merkle::merkle_path_to_witness,
};

const LOG_TARGET: &str = proofs::LEADER;

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Groth16LeaderProof {
    #[serde(with = "proof_serde")]
    proof: lb_pol::PoLProof,
    #[serde(with = "serde_fr")]
    entropy_contribution: Fr,
    // We cannot use the verified one because a key of `0`s is used in the genesis block, and that
    // would fail verification during deserialization.
    leader_key: UnverifiedEd25519PublicKey,
    voucher_cm: VoucherCm,
}

const GROTH16_LEADER_PROOF_BINCODE_SIZE: usize = COMPRESSED_PROOF_SIZE
    + FR_BYTES_SIZE
    + <UnverifiedEd25519PublicKey as BoundedSerializeOp>::MAX_ENCODED_SIZE
    + <VoucherCm as BoundedSerializeOp>::MAX_ENCODED_SIZE;

impl BoundedSerializeOp for Groth16LeaderProof {
    type Bytes = [u8; GROTH16_LEADER_PROOF_BINCODE_SIZE];
}

impl Debug for Groth16LeaderProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Groth16LeaderProof")
            .field(
                "proof",
                &format_args!("{} bytes", size_of::<lb_pol::PoLProof>()),
            )
            .field("entropy_contribution", &self.entropy_contribution)
            .field("leader_key", &self.leader_key)
            .field("voucher_cm", &self.voucher_cm)
            .finish()
    }
}

impl BinaryEncode for Groth16LeaderProof {
    fn encoded_length(&self) -> usize {
        Self::CANONICAL_ENCODED_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.proof.to_bytes());
        self.entropy_contribution.encode_into(out);
        self.leader_key.encode_into(out);
        self.voucher_cm.encode_into(out);
    }
}

impl BinaryDecode for Groth16LeaderProof {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, proof_bytes) = <[u8; COMPRESSED_PROOF_SIZE]>::decode(input, &())?;
        let (rest, entropy_contribution) = Fr::decode(rest, &())?;
        let (rest, leader_key) = UnverifiedEd25519PublicKey::decode(rest, &())?;
        let (rest, voucher_cm) = VoucherCm::decode(rest, &())?;
        Ok((
            rest,
            Self {
                proof: lb_pol::PoLProof::from_bytes(&proof_bytes),
                entropy_contribution,
                leader_key,
                voucher_cm,
            },
        ))
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("Proof of leadership failed: {0}")]
    PoLProofFailed(#[from] lb_pol::ProveError),
}

impl Groth16LeaderProof {
    /// The fixed-size canonical representation of a proof of leadership.
    pub const CANONICAL_ENCODED_SIZE: usize = COMPRESSED_PROOF_SIZE
        + FR_BYTES_SIZE
        + ED25519_PUBLIC_KEY_SIZE
        + VoucherCm::CANONICAL_ENCODED_SIZE;

    pub fn prove(witness: LeaderPrivate, voucher_cm: VoucherCm) -> Result<Self, Error> {
        let start_t = std::time::Instant::now();
        let leader_key = witness.pk;
        let (proof, entropy_contribution) = Self::generate_proof(witness)?;
        tracing::debug!(target: LOG_TARGET, "groth16 prover time: {:.2?}", start_t.elapsed(),);

        Ok(Self {
            proof,
            entropy_contribution,
            leader_key: leader_key.into_unverified(),
            voucher_cm,
        })
    }

    #[must_use]
    pub fn genesis() -> Self {
        Self {
            proof: lb_pol::PoLProof::from_bytes(&[0u8; 128]),
            entropy_contribution: Fr::ZERO,
            leader_key: UnverifiedEd25519PublicKey::from_bytes(&[0u8; 32]).unwrap(),
            voucher_cm: VoucherCm::default(),
        }
    }

    fn generate_proof(private: LeaderPrivate) -> Result<(lb_pol::PoLProof, Fr), Error> {
        let (proof, verif_inputs) =
            lb_pol::prove(private.input.into()).map_err(Error::PoLProofFailed)?;
        Ok((proof, verif_inputs.entropy_contribution.into_inner()))
    }

    #[must_use]
    pub const fn proof(&self) -> &lb_pol::PoLProof {
        &self.proof
    }

    /// Construct a proof directly from its parts.
    ///
    /// Crate-internal: the resulting proof is not necessarily valid; it is used
    /// to build deterministic reference test vectors and codec fixtures with
    /// distinct per-field values (so a field-transposition bug in another
    /// implementation cannot be masked by shared values).
    #[must_use]
    pub(crate) const fn from_parts(
        proof: lb_pol::PoLProof,
        entropy_contribution: Fr,
        leader_key: Ed25519PublicKey,
        voucher_cm: VoucherCm,
    ) -> Self {
        Self {
            proof,
            entropy_contribution,
            leader_key: leader_key.into_unverified(),
            voucher_cm,
        }
    }
}

pub trait LeaderProof {
    /// Verify the proof against the public inputs.
    fn verify(&self, public_inputs: &LeaderPublic) -> bool;

    fn verify_genesis(&self) -> bool;

    /// Get the entropy used in the proof.
    fn entropy(&self) -> Fr;

    fn leader_key(&self) -> &UnverifiedEd25519PublicKey;

    fn voucher_cm(&self) -> &VoucherCm;
}

impl LeaderProof for Groth16LeaderProof {
    fn verify(&self, public_inputs: &LeaderPublic) -> bool {
        let leader_pk = ed25519_pk_to_fr_tuple(self.leader_key());
        lb_pol::verify(
            &self.proof,
            &lb_pol::PolVerifierInput::new(
                self.entropy(),
                public_inputs.slot,
                public_inputs.epoch_nonce,
                public_inputs.aged_root,
                public_inputs.latest_root,
                public_inputs.lottery_0,
                public_inputs.lottery_1,
                leader_pk,
            ),
        )
        .unwrap_or_else(|e| {
            error!(target: LOG_TARGET, "LeaderProof verification failed: {e:?}");
            false
        })
    }

    fn verify_genesis(&self) -> bool {
        let expected_genesis = Self::genesis();
        self.proof == expected_genesis.proof
            && self.entropy_contribution == expected_genesis.entropy_contribution
            && self.leader_key == expected_genesis.leader_key
            && self.voucher_cm == expected_genesis.voucher_cm
    }

    fn entropy(&self) -> Fr {
        self.entropy_contribution
    }

    fn leader_key(&self) -> &UnverifiedEd25519PublicKey {
        &self.leader_key
    }

    fn voucher_cm(&self) -> &VoucherCm {
        &self.voucher_cm
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaderPublic {
    pub slot: u64,
    #[serde(with = "serde_fr")]
    pub epoch_nonce: Fr,
    #[serde(with = "serde_fr")]
    pub lottery_0: Fr,
    #[serde(with = "serde_fr")]
    pub lottery_1: Fr,
    #[serde(with = "serde_fr")]
    pub aged_root: Fr,
    #[serde(with = "serde_fr")]
    pub latest_root: Fr,
}

/// Check if the given note is owned by the leader and wins the lottery with
/// the given public inputs.
#[must_use]
pub fn check_winning(
    utxo: Utxo,
    public_inputs: LeaderPublic,
    publib_key: &ZkPublicKey,
    secret_key: Fr,
) -> bool {
    SlotLottery::new(public_inputs, *publib_key, secret_key).is_winning(&utxo, &utxo.id())
}

/// The lottery of one slot for the notes of one key, as [`check_winning`].
///
/// The ticket's hash of the slot, which comes before the note in it, is
/// computed once for all the notes. A ticket then takes 3 permutations of the
/// sponge, where [`check_winning`] takes 13 with the note ID.
#[derive(Clone)]
pub struct SlotLottery {
    public_key: ZkPublicKey,
    secret_key: Fr,
    lottery: (Fr, Fr),
    ticket_prefix: Poseidon2Bn254Hasher,
}

impl SlotLottery {
    #[must_use]
    pub fn new(public_inputs: LeaderPublic, public_key: ZkPublicKey, secret_key: Fr) -> Self {
        Self {
            public_key,
            secret_key,
            lottery: (public_inputs.lottery_0, public_inputs.lottery_1),
            ticket_prefix: LeaderPublic::ticket_prefix(
                public_inputs.epoch_nonce,
                Fr::from(public_inputs.slot),
            ),
        }
    }

    /// Whether `utxo` is owned by the key and wins the slot. `note_id` is the
    /// UTXO's, which the caller usually holds already.
    #[must_use]
    pub fn is_winning(&self, utxo: &Utxo, note_id: &NoteId) -> bool {
        debug_assert_eq!(utxo.id(), *note_id, "the ID of another note");
        if utxo.note.pk != self.public_key {
            return false;
        }
        let threshold =
            LeaderPublic::phi_approx(&Fr::from(utxo.note.value), &self.lottery).into_bigint();
        let ticket = LeaderPublic::ticket_from_prefix(
            self.ticket_prefix.clone(),
            note_id.0,
            self.secret_key,
        )
        .into_bigint();
        ticket < threshold
    }
}

impl LeaderPublic {
    #[must_use]
    pub const fn new(
        aged_root: Fr,
        latest_root: Fr,
        epoch_nonce: Fr,
        slot: u64,
        lottery_0: Fr,
        lottery_1: Fr,
    ) -> Self {
        Self {
            slot,
            epoch_nonce,
            lottery_0,
            lottery_1,
            aged_root,
            latest_root,
        }
    }

    #[must_use]
    pub fn check_winning(&self, value: u64, note_id: Fr, sk: Fr) -> bool {
        let threshold =
            Self::phi_approx(&Fr::from(value), &(self.lottery_0, self.lottery_1)).into_bigint();
        let ticket = Self::ticket(note_id, sk, self.epoch_nonce, Fr::from(self.slot)).into_bigint();
        ticket < threshold
    }

    fn phi_approx(stake: &Fr, approx: &(Fr, Fr)) -> Fr {
        // stake * (t0 + t1 * stake)
        *stake * (approx.0 + (approx.1 * *stake))
    }

    fn ticket(note_id: Fr, sk: Fr, epoch_nonce: Fr, slot: Fr) -> Fr {
        Self::ticket_from_prefix(Self::ticket_prefix(epoch_nonce, slot), note_id, sk)
    }

    // The sponge absorbs one element per permutation, so the elements of the
    // ticket before the note can be absorbed once for all the notes of a slot.
    fn ticket_prefix(epoch_nonce: Fr, slot: Fr) -> Poseidon2Bn254Hasher {
        let mut hasher = <Poseidon2Bn254Hasher as lb_poseidon2::Digest>::new();
        for input in [*LEAD_V1, epoch_nonce, slot] {
            lb_poseidon2::Digest::update(&mut hasher, &input);
        }
        hasher
    }

    fn ticket_from_prefix(mut prefix: Poseidon2Bn254Hasher, note_id: Fr, sk: Fr) -> Fr {
        lb_poseidon2::Digest::update(&mut prefix, &note_id);
        lb_poseidon2::Digest::update(&mut prefix, &sk);
        lb_poseidon2::Digest::finalize(prefix)
    }
}

static LEAD_V1: LazyLock<Fr> =
    LazyLock::new(|| fr_from_bytes(b"LEAD_V1").expect("BigUint should load from constant string"));

#[derive(Debug, Clone)]
pub struct LeaderPrivate {
    input: lb_pol::PolWitnessInputsData,
    pk: Ed25519PublicKey,
}

impl LeaderPrivate {
    #[must_use]
    pub fn new(
        public: LeaderPublic,
        note: Utxo,
        aged_path: &MerklePath<Fr>,
        latest_path: &MerklePath<Fr>,
        secret_key: Fr,
        leader_pk: &Ed25519PublicKey,
    ) -> Self {
        let public_key = *leader_pk;
        let leader_pk = ed25519_pk_to_fr_tuple(leader_pk.as_unverified());
        let chain = lb_pol::PolChainInputsData {
            slot_number: public.slot,
            epoch_nonce: public.epoch_nonce,
            lottery_0: public.lottery_0,
            lottery_1: public.lottery_1,
            aged_root: public.aged_root,
            latest_root: public.latest_root,
            leader_pk,
        };
        let (aged_path, aged_selector) = merkle_path_to_witness(aged_path);
        let (latest_path, latest_selector) = merkle_path_to_witness(latest_path);
        let wallet = lb_pol::PolWalletInputsData {
            note_value: note.note.value,
            transaction_hash: Fr::from_le_bytes_mod_order(note.op_id.as_ref()),
            output_number: note.output_index as u64,
            aged_path,
            aged_selectors: aged_selector,
            latest_path,
            latest_selectors: latest_selector,
            secret_key,
        };
        let input = lb_pol::PolWitnessInputsData::from_chain_and_wallet_data(chain, wallet);
        Self {
            input,
            pk: public_key,
        }
    }

    #[must_use]
    pub const fn input(&self) -> &lb_pol::PolWitnessInputsData {
        &self.input
    }
}

impl From<LeaderPrivate> for lb_pol::PolWitnessInputsData {
    fn from(value: LeaderPrivate) -> Self {
        value.input
    }
}

mod proof_serde {
    use lb_groth16::COMPRESSED_PROOF_SIZE;
    use serde::{Deserializer, Serializer};

    // Hex string for human-readable formats; a fixed-size 128-byte array
    // (no length prefix) for binary formats like bincode.
    pub fn serialize<S>(item: &lb_pol::PoLProof, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        lb_utils::serde::serialize_bytes_array(item.to_bytes(), serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<lb_pol::PoLProof, D::Error>
    where
        D: Deserializer<'de>,
    {
        let proof_array =
            lb_utils::serde::deserialize_bytes_array::<{ COMPRESSED_PROOF_SIZE }, D>(deserializer)?;
        Ok(lb_pol::PoLProof::from_bytes(&proof_array))
    }
}

fn ed25519_pk_to_fr_tuple(pk: &UnverifiedEd25519PublicKey) -> (Fr, Fr) {
    let pk_bytes = pk.as_bytes();
    // Convert each half of the public key to Fr so that they alwasy fit
    (
        fr_from_bytes(&pk_bytes[0..16]).unwrap(),
        fr_from_bytes(&pk_bytes[16..32]).unwrap(),
    )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use lb_pol::LotteryConstants;
    use lb_utils::math::ProperFraction;
    use rand::RngCore as _;

    use super::*;

    /// Compute the Hoeffding sample size:
    ///     n >= (1 / (2 * eps^2)) * ln(2/alpha)
    /// <https://en.wikipedia.org/wiki/Hoeffding's_inequality>
    fn hoeffding_sample_size(eps: f64, alpha: f64) -> usize {
        assert!(eps > 0.0 && eps < 1.0, "eps must be in (0,1)");
        assert!(alpha > 0.0 && alpha < 1.0, "alpha must be in (0,1)");
        let n = (1.0 / (2.0 * eps * eps)) * (2.0 / alpha).ln();
        n.ceil() as usize
    }

    /// Runs the generator `n` times and returns the observed success rate.
    fn empirical_rate(n: usize, f: impl Fn() -> bool) -> f64 {
        let mut k: usize = 0;
        for _ in 0..n {
            if f() {
                k += 1;
            }
        }
        k as f64 / n as f64
    }

    fn check_prob(target: f64, f: impl Fn() -> bool) {
        let eps = if target < 0.1 {
            0.01 // tight tolerance for low target (±1%p)
        } else {
            0.08 // loose tolerance for high target (±8%p)
        };

        let n = hoeffding_sample_size(
            eps,
            // fails with probability at most 1e-6 if the observed rate is within EPS of target
            1e-6,
        );
        println!("Sampling n = {n}");

        let observed = empirical_rate(n, f);

        assert!(
            (observed - target).abs() <= eps,
            "Rate out of tolerance: observed={observed:.6}, target={target:.6}, eps={eps:.6}, n={n}"
        );
    }

    fn rand_inputs(lottery_constants: &LotteryConstants) -> (LeaderPublic, Fr, Fr) {
        let (lottery_0, lottery_1) = lottery_constants.compute_lottery_values(1);
        let mut rng = rand::thread_rng();
        let public = LeaderPublic::new(
            Fr::ZERO,
            Fr::ZERO,
            Fr::ZERO,
            rng.next_u64(),
            lottery_0,
            lottery_1,
        );
        let note = Fr::from(rng.next_u64()); // note value
        let sk = Fr::from(rng.next_u64()); // secret key
        (public, note, sk)
    }

    #[test]
    fn test_genesis_verification() {
        let genesis_proof = Groth16LeaderProof::genesis();
        assert!(genesis_proof.verify_genesis());
    }

    /// Check that ticket is derived correctly with known values.
    ///
    /// NOTE: This test must be updated if the ticket derivation changes.
    #[test]
    fn test_ticket_derivation() {
        let ticket = LeaderPublic::ticket(
            fr_from_bytes(b"node_id").unwrap(),
            fr_from_bytes(b"sk").unwrap(),
            fr_from_bytes(b"epoch_nonce").unwrap(),
            fr_from_bytes(b"slot").unwrap(),
        );
        assert_eq!(
            ticket,
            Fr::from_str(
                "10938646954300723195015130306902300454523545182210299629143086933853387042384"
            )
            .unwrap()
        );
    }

    /// The lottery of a slot decides as [`check_winning`] does, for notes of
    /// the key and of other keys.
    #[test]
    fn slot_lottery_decides_as_check_winning() {
        use crate::mantle::ledger::Note;

        let secret_key = Fr::from(7u64);
        let public_key = ZkPublicKey::new(Fr::from(70u64));
        let other = ZkPublicKey::new(Fr::from(80u64));
        let constants =
            LotteryConstants::new(ProperFraction::new(1, 2.try_into().unwrap()).unwrap());
        let (lottery_0, lottery_1) = constants.compute_lottery_values(10_000);
        let mut wins = 0;
        for slot in 0..20 {
            let public = LeaderPublic::new(
                Fr::from(1u64),
                Fr::from(1u64),
                Fr::from(3u64),
                slot,
                lottery_0,
                lottery_1,
            );
            let lottery = SlotLottery::new(public, public_key, secret_key);
            for index in 0..20usize {
                let pk = if index % 5 == 0 { other } else { public_key };
                let utxo = Utxo {
                    op_id: [1; 32],
                    output_index: index,
                    note: Note::new(1_000 + index as u64, pk),
                };
                let expected = check_winning(utxo, public, &public_key, secret_key);
                assert_eq!(lottery.is_winning(&utxo, &utxo.id()), expected);
                wins += usize::from(expected);
            }
        }
        // Both outcomes are covered.
        assert!(wins > 0 && wins < 400, "{wins} wins");
    }

    #[test]
    fn test_check_winning() {
        let slot_activation_coeff = ProperFraction::new(1, 10.try_into().unwrap()).unwrap();
        let constants = LotteryConstants::new(slot_activation_coeff);

        // winning rate of all the stake should be ~ active slot coeff
        check_prob(slot_activation_coeff.as_f64(), || {
            let (public, note_id, sk) = rand_inputs(&constants);
            public.check_winning(1, note_id, sk)
        });
    }
}
