use core::fmt::Debug;
use std::sync::LazyLock;

use ark_ff::{AdditiveGroup as _, PrimeField as _};
use lb_binary_codec::{
    bincode::BoundedSerializeOp,
    canonical::{BinaryDecode, BinaryEncode, DecodeError},
};
use lb_dynamic_merkle::{MerkleNode, MerklePath};
use lb_groth16::{COMPRESSED_PROOF_SIZE, FR_BYTES_SIZE, Fr, fr_from_bytes, serde::serde_fr};
use lb_imt::store::LowLeaf;
use lb_key_management_system_keys::keys::kdf_public_key;
use lb_log_targets::proofs;
use lb_poseidon2::{Digest as _, Poseidon2Bn254Hasher};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::error;

use crate::{
    crypto::ZkHasher,
    mantle::{
        Value,
        note_set::{NoteSet, NoteSetError, NoteSetIndex, NoteSets},
        notes::{self, NoteCommitment, NoteNullifier},
    },
};

const LOG_TARGET: &str = proofs::LEADER;

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Groth16LeaderProof {
    #[serde(with = "proof_serde")]
    proof: lb_pol::PoLProof,
    #[serde(with = "serde_fr")]
    entropy_contribution: Fr,
    reward_commitment: NoteCommitment,
    reward_value: Value,
}

const GROTH16_LEADER_PROOF_BINCODE_SIZE: usize =
    COMPRESSED_PROOF_SIZE + FR_BYTES_SIZE + FR_BYTES_SIZE + size_of::<Value>();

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
            .field("reward_commitment", &self.reward_commitment)
            .field("reward_value", &self.reward_value)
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
        self.reward_commitment.encode_into(out);
        self.reward_value.encode_into(out);
    }
}

impl BinaryDecode for Groth16LeaderProof {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (rest, proof_bytes) = <[u8; COMPRESSED_PROOF_SIZE]>::decode(input, &())?;
        let proof = lb_pol::PoLProof::try_from_bytes(&proof_bytes)
            .map_err(|error| DecodeError::invalid_value::<Self>(error.to_string()))?;
        let (rest, entropy_contribution) = Fr::decode(rest, &())?;
        let (rest, reward_commitment) = NoteCommitment::decode(rest, &())?;
        let (rest, reward_value) = Value::decode(rest, &())?;
        Ok((
            rest,
            Self {
                proof,
                entropy_contribution,
                reward_commitment,
                reward_value,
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
    pub const CANONICAL_ENCODED_SIZE: usize =
        COMPRESSED_PROOF_SIZE + FR_BYTES_SIZE + FR_BYTES_SIZE + size_of::<Value>();

    pub fn prove(witness: LeaderPrivate) -> Result<Self, Error> {
        let start_t = std::time::Instant::now();
        let reward_value = witness.input.chain.reward_value;
        let (proof, verif_inputs) =
            lb_pol::prove(witness.input.into()).map_err(Error::PoLProofFailed)?;
        tracing::debug!(target: LOG_TARGET, "groth16 prover time: {:.2?}", start_t.elapsed(),);

        Ok(Self {
            proof,
            entropy_contribution: verif_inputs.entropy_contribution.into_inner(),
            reward_commitment: NoteCommitment(verif_inputs.reward_commitment.into_inner()),
            reward_value,
        })
    }

    #[must_use]
    pub fn genesis() -> Self {
        Self {
            proof: lb_pol::PoLProof::from_bytes(&[0u8; 128]),
            entropy_contribution: Fr::ZERO,
            reward_commitment: NoteCommitment(Fr::ZERO),
            reward_value: 0,
        }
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
        reward_commitment: NoteCommitment,
        reward_value: Value,
    ) -> Self {
        Self {
            proof,
            entropy_contribution,
            reward_commitment,
            reward_value,
        }
    }
}

pub trait LeaderProof {
    /// Verify the proof against the public inputs.
    fn verify(&self, public_inputs: &LeaderPublic) -> bool;

    fn verify_genesis(&self) -> bool;

    /// Get the entropy used in the proof.
    fn entropy(&self) -> Fr;

    /// The commitment of the note paying the leader reward of the block.
    fn reward_commitment(&self) -> NoteCommitment;

    /// The value of that note, which must be the computed leader reward.
    fn reward_value(&self) -> Value;
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the former `LeaderProof` impl, kept in place for a minimal diff"
)]
impl Groth16LeaderProof {
    #[must_use]
    pub fn verify(&self, public_inputs: &LeaderPublic, msg: Fr) -> bool {
        lb_pol::verify(
            &self.proof,
            &lb_pol::PolVerifierInput::new(
                self.entropy(),
                self.reward_commitment.0,
                public_inputs.slot,
                public_inputs.epoch_nonce,
                public_inputs.aged_root,
                public_inputs.latest_root,
                public_inputs.lottery_0,
                public_inputs.lottery_1,
                msg,
                self.reward_value,
            ),
        )
        .unwrap_or_else(|e| {
            error!(target: LOG_TARGET, "LeaderProof verification failed: {e:?}");
            false
        })
    }

    #[must_use]
    pub fn verify_genesis(&self) -> bool {
        let expected_genesis = Self::genesis();
        self.proof == expected_genesis.proof
            && self.entropy_contribution == expected_genesis.entropy_contribution
            && self.reward_commitment == expected_genesis.reward_commitment
            && self.reward_value == expected_genesis.reward_value
    }

    #[must_use]
    pub const fn entropy(&self) -> Fr {
        self.entropy_contribution
    }

    #[must_use]
    pub const fn reward_commitment(&self) -> NoteCommitment {
        self.reward_commitment
    }

    #[must_use]
    pub const fn reward_value(&self) -> Value {
        self.reward_value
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

/// Check if the given note leads and wins the lottery with the given keys.
///
/// The nullifier key derives the public key of the note and the staking secret
/// key its staking key and the ticket.
#[must_use]
pub fn check_winning(
    note: &notes::Note,
    public_inputs: LeaderPublic,
    nullifier_key: Fr,
    staking_secret_key: Fr,
) -> bool {
    note.public_key == kdf_public_key(&nullifier_key)
        && note.stake_public_key == kdf_public_key(&staking_secret_key)
        && public_inputs.check_winning(note.value, note.commitment().0, staking_secret_key)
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

    // The ticket is derived from the staking secret key of the note.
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
        Poseidon2Bn254Hasher::digest(&[*LEAD_V1, epoch_nonce, slot, note_id, sk])
    }
}

static LEAD_V1: LazyLock<Fr> =
    LazyLock::new(|| fr_from_bytes(b"LEAD_V1").expect("BigUint should load from constant string"));

#[derive(Debug, Clone)]
pub struct LeaderPrivate {
    input: lb_pol::PolWitnessInputsData,
}

impl LeaderPrivate {
    #[must_use]
    pub const fn new(
        public: LeaderPublic,
        wallet: lb_pol::PolWalletInputsData,
        msg: Fr,
        reward_value: Value,
    ) -> Self {
        let chain = lb_pol::PolChainInputsData {
            slot_number: public.slot,
            epoch_nonce: public.epoch_nonce,
            lottery_0: public.lottery_0,
            lottery_1: public.lottery_1,
            eligible_aged: public.aged_root,
            eligible_latest: public.latest_root,
            msg,
            reward_value,
        };
        let input = lb_pol::PolWitnessInputsData::from_chain_and_wallet_data(chain, wallet);
        Self { input }
    }

    #[must_use]
    pub const fn input(&self) -> &lb_pol::PolWitnessInputsData {
        &self.input
    }

    /// The entropy contribution the proof outputs,
    /// `zkhash(NONCE_CONTRIB_V1, slot, commitment, staking_sk)`. The block ID
    /// covers it and the proof is bound to the block ID, so the leader computes
    /// it before proving.
    #[must_use]
    pub fn entropy_contribution(&self) -> Fr {
        let wallet = &self.input.wallet;
        let note = notes::Note {
            value: wallet.note_value,
            nonce: wallet.note_nonce,
            public_key: kdf_public_key(&wallet.nullifier_key),
            stake_public_key: kdf_public_key(&wallet.staking_secret_key),
        };
        Poseidon2Bn254Hasher::digest(&[
            *NONCE_CONTRIB_V1,
            Fr::from(self.input.chain.slot_number),
            note.commitment().0,
            wallet.staking_secret_key,
        ])
    }

    /// The witness bound to `msg`, the block ID of the header it proves.
    #[must_use]
    pub const fn with_msg(mut self, msg: Fr) -> Self {
        self.input.chain.msg = msg;
        self
    }
}

static NONCE_CONTRIB_V1: LazyLock<Fr> = LazyLock::new(|| {
    fr_from_bytes(b"NONCE_CONTRIB_V1").expect("BigUint should load from constant string")
});

impl From<LeaderPrivate> for lb_pol::PolWitnessInputsData {
    fn from(value: LeaderPrivate) -> Self {
        value.input
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum LeaderWitnessError {
    #[error("Note set {0} is unknown")]
    UnknownNoteSet(NoteSetIndex),
    #[error("The aged path does not lead to the aged commitment root of note set {0}")]
    AgedPathMismatch(NoteSetIndex),
    #[error("The note is spent in the latest note set")]
    Spent,
    #[error("Note set error: {0}")]
    NoteSet(#[from] NoteSetError),
}

// The low leaf of `nullifier` in `set` and its path, or `Spent` if the set
// holds `nullifier`.
fn low_leaf_witness(
    set: &NoteSet,
    nullifier: &NoteNullifier,
) -> Result<(LowLeaf, MerklePath<Fr, { lb_pol::NOTE_SET_TREE_DEPTH }>), LeaderWitnessError> {
    let nullifiers = set.nullifiers();
    let low = nullifiers
        .low_leaf(&nullifier.0)
        .map_err(NoteSetError::from)?
        .ok_or(LeaderWitnessError::Spent)?;
    let path = nullifiers
        .path(low.index)
        .map_err(NoteSetError::from)?
        .expect("the low leaf is in the tree");
    Ok((low, path))
}

fn nodes_and_selectors(
    path: &MerklePath<Fr, { lb_pol::NOTE_SET_TREE_DEPTH }>,
) -> (
    [Fr; lb_pol::NOTE_SET_TREE_DEPTH],
    [bool; lb_pol::NOTE_SET_TREE_DEPTH],
) {
    (
        core::array::from_fn(|level| *path[level].item()),
        core::array::from_fn(|level| matches!(path[level], MerkleNode::Left(_))),
    )
}

// The wallet half of a PoL witness. The nullifier key and the staking secret
// key are left 0 for the KMS to fill, the key and the nonce of the reward note
// for the proposer to set once the block is built.
pub fn pol_wallet_inputs(
    note: &notes::Note,
    note_set: NoteSetIndex,
    nullifier: &NoteNullifier,
    commitment_aged_path: &lb_mmr::MerklePath,
    aged: &NoteSets,
    latest: &NoteSets,
) -> Result<lb_pol::PolWalletInputsData, LeaderWitnessError> {
    let unknown = || LeaderWitnessError::UnknownNoteSet(note_set);
    let aged_set = aged.get(note_set).ok_or_else(unknown)?;
    let latest_set = latest.get(note_set).ok_or_else(unknown)?;

    let mismatch = || LeaderWitnessError::AgedPathMismatch(note_set);
    if !commitment_aged_path.verify::<ZkHasher>(note.commitment().0, aged_set.commitment_root()) {
        return Err(mismatch());
    }
    let commitment_aged_selectors =
        core::array::from_fn(|level| commitment_aged_path.path_and_selectors(level).selector);
    let commitment_aged_path = commitment_aged_path
        .siblings()
        .try_into()
        .map_err(|_| mismatch())?;

    let (LowLeaf { leaf: low, .. }, low_path) = low_leaf_witness(latest_set, nullifier)?;
    let (low_leaf_path, low_leaf_selectors) = nodes_and_selectors(&low_path);

    // The same low leaf at the freeze of the stake distribution, for the PoQ.
    let (LowLeaf { leaf: low_aged, .. }, low_aged_path) = low_leaf_witness(aged_set, nullifier)?;
    let (low_leaf_aged_path, low_leaf_aged_selectors) = nodes_and_selectors(&low_aged_path);

    // Both eligible trees hold the set at the same index, so the selectors
    // agree.
    let (set_aged_path, set_selectors) =
        nodes_and_selectors(&aged.eligible_path(note_set).ok_or_else(unknown)?);
    let (set_latest_path, _) =
        nodes_and_selectors(&latest.eligible_path(note_set).ok_or_else(unknown)?);

    Ok(lb_pol::PolWalletInputsData {
        note_value: note.value,
        note_nonce: note.nonce,
        set_selectors,
        commitment_aged_path,
        commitment_aged_selectors,
        nullifier_root_aged: aged_set.nullifier_root()?,
        low_leaf_aged_nullifier: low_aged.nullifier,
        low_leaf_aged_next_nullifier: low_aged.next_nullifier,
        low_leaf_aged_path,
        low_leaf_aged_selectors,
        set_aged_path,
        low_leaf_nullifier: low.nullifier,
        low_leaf_next_nullifier: low.next_nullifier,
        low_leaf_path,
        low_leaf_selectors,
        commitment_root_latest: latest_set.commitment_root(),
        set_latest_path,
        nullifier_key: Fr::ZERO,
        staking_secret_key: Fr::ZERO,
        reward_public_key: Fr::ZERO,
        reward_nonce: Fr::ZERO,
    })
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
        lb_pol::PoLProof::try_from_bytes(&proof_array).map_err(serde::de::Error::custom)
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils {
    use std::num::NonZeroU64;

    use lb_key_management_system_keys::keys::UnsecuredZkKey;
    use lb_pol::LotteryConstants;
    use lb_utils::math::ProperU32Fraction;

    use super::*;
    use crate::mantle::{
        note_set::CommitmentMmr,
        notes::{Note, derive_note_nullifier},
    };

    #[must_use]
    pub fn note_set_leader_inputs(
        secret_key: Fr,
        value: u64,
        nonce: Fr,
        msg: Fr,
        reward: &Note,
    ) -> (LeaderPublic, LeaderPrivate) {
        // The wallet default: the nullifier key is the staking secret key.
        let key = UnsecuredZkKey::new(secret_key);
        let nullifier_key = key.nullifier_key();
        let note = Note::new(value, nonce, key.to_public_key());
        let commitment = note.commitment();

        let (mmr, commitment_path) = CommitmentMmr::new()
            .push_with_paths(commitment, &mut [])
            .expect("the commitment MMR is empty");

        let sets = NoteSets::new();
        let ledger = sets
            .ledger()
            .clone()
            .execute_adding(&[commitment])
            .expect("the commitment MMR is not full");
        let sets = sets
            .update_ledger(ledger)
            .end_block(1, 1024)
            .expect("a new tree is hashed without reading the store");
        let set = sets.ledger();
        assert_eq!(
            set.commitment_root(),
            mmr.frontier_root(),
            "the note set and the MMR hold the same commitments"
        );

        let nullifier = derive_note_nullifier(&commitment, &nullifier_key);

        let eligible = sets.eligible_root();
        let (lottery_0, lottery_1) =
            LotteryConstants::new(ProperU32Fraction::new(1, 10.try_into().unwrap()).unwrap())
                .unwrap()
                .compute_lottery_values(
                    NonZeroU64::new(value).expect("a note of value 0 never wins the lottery"),
                );
        let public = (0..10_000u64)
            .map(|epoch_nonce| {
                LeaderPublic::new(
                    eligible,
                    eligible,
                    Fr::from(epoch_nonce),
                    0,
                    lottery_0,
                    lottery_1,
                )
            })
            .find(|public| public.check_winning(value, commitment.0, nullifier_key))
            .expect("a winning epoch nonce below 10000");

        let wallet = lb_pol::PolWalletInputsData {
            nullifier_key,
            staking_secret_key: nullifier_key,
            reward_public_key: *reward.public_key.as_fr(),
            reward_nonce: reward.nonce,
            ..pol_wallet_inputs(
                &note,
                NoteSetIndex::Ledger,
                &nullifier,
                &commitment_path,
                &sets,
                &sets,
            )
            .expect("the note is in the ledger set and unspent")
        };
        (
            public,
            LeaderPrivate::new(public, wallet, msg, reward.value),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::{
        num::{NonZeroU32, NonZeroU64, NonZeroU128},
        str::FromStr as _,
    };

    use ark_ff::Field as _;
    use lb_key_management_system_keys::keys::{UnsecuredZkKey, ZkPublicKey};
    use lb_pol::LotteryConstants;
    use lb_utils::math::{NonNegativeU32Ratio, ProperU32Fraction};
    use rand::Rng as _;

    use super::*;
    use crate::mantle::{note_set::CommitmentMmr, notes::derive_note_nullifier};

    #[test]
    fn a_proof_flagging_the_point_at_infinity_does_not_decode() {
        let mut bytes = Groth16LeaderProof::from_parts(
            lb_pol::PoLProof::from_bytes(&[0u8; 128]),
            Fr::from(1u64),
            NoteCommitment(Fr::from(1u64)),
            1,
        )
        .encode_to_vec();
        bytes[31] |= 0x40;
        assert!(matches!(
            Groth16LeaderProof::decode(&bytes, &()),
            Err(DecodeError::InvalidValue { .. })
        ));
    }

    /// `ln 2 < 69_315 / 100_000`: `ln 2 = 0.693147...`.
    const LN_2_UPPER_BOUND: (u128, u128) = (69_315, 100_000);

    const PERCENT: NonZeroU32 = NonZeroU32::new(100).unwrap();

    /// Compute the Hoeffding sample size for a tolerance `eps` and a failure
    /// probability `alpha = 1 / alpha_inverse`:
    ///     n >= (1 / (2 * eps^2)) * ln(2/alpha)
    /// <https://en.wikipedia.org/wiki/Hoeffding's_inequality>
    /// It bounds `ln(2/alpha) = log2(2/alpha) * ln 2` from above by
    /// `(⌊log2(2/alpha)⌋ + 1) * 0.69315`, so the sample is never smaller than
    /// the inequality asks.
    fn hoeffding_sample_size(eps: NonNegativeU32Ratio, alpha_inverse: u64) -> u32 {
        assert!(
            eps.numerator > 0 && eps.numerator < eps.denominator.get(),
            "eps must be in (0,1)"
        );
        assert!(alpha_inverse > 1, "alpha must be in (0,1)");
        let log2_upper_bound = u128::from(alpha_inverse.strict_mul(2).ilog2().strict_add(1));
        let (ln_2_numerator, ln_2_denominator) = LN_2_UPPER_BOUND;
        let eps_numerator = u128::from(eps.numerator);
        let eps_denominator = NonZeroU128::from(eps.denominator).get();
        // n >= ln(2/alpha) * eps_denominator^2 / (2 * eps_numerator^2)
        log2_upper_bound
            .strict_mul(ln_2_numerator)
            .strict_mul(eps_denominator.strict_pow(2))
            .div_ceil(
                ln_2_denominator
                    .strict_mul(2)
                    .strict_mul(eps_numerator.strict_pow(2)),
            )
            .try_into()
            .expect("The sample size must fit in a `u32`.")
    }

    /// Runs the generator `n` times and returns how many runs succeeded.
    fn successes(n: u32, f: impl Fn() -> bool) -> u32 {
        u32::try_from((0..n).filter(|_| f()).count()).expect("At most `n` runs succeed.")
    }

    fn check_prob(target: NonNegativeU32Ratio, f: impl Fn() -> bool) {
        let target_numerator = u128::from(target.numerator);
        let target_denominator = NonZeroU128::from(target.denominator).get();
        let eps = if target_numerator.strict_mul(10) < target_denominator {
            NonNegativeU32Ratio::new(1, PERCENT) // tight tolerance for low target (±1%p)
        } else {
            NonNegativeU32Ratio::new(8, PERCENT) // loose tolerance for high target (±8%p)
        };

        let n = hoeffding_sample_size(
            eps,
            // fails with probability at most 1e-6 if the observed rate is within EPS of target
            1_000_000,
        );
        println!("Sampling n = {n}");

        let k = successes(n, f);

        // `|k/n - target| <= eps`, with both sides multiplied by
        // `n * target_denominator * eps_denominator`.
        let (eps_numerator, eps_denominator) = (eps.numerator, eps.denominator);
        let samples = u128::from(n);
        let deviation = u128::from(k)
            .strict_mul(target_denominator)
            .abs_diff(target_numerator.strict_mul(samples));
        assert!(
            deviation.strict_mul(NonZeroU128::from(eps_denominator).get())
                <= u128::from(eps_numerator)
                    .strict_mul(samples)
                    .strict_mul(target_denominator),
            "Rate out of tolerance: observed={k}/{n}, target={target_numerator}/{target_denominator}, eps={eps_numerator}/{eps_denominator}, n={n}"
        );
    }

    fn rand_inputs(lottery_constants: &LotteryConstants) -> (LeaderPublic, Fr, Fr) {
        let (lottery_0, lottery_1) = lottery_constants.compute_lottery_values(NonZeroU64::MIN);
        let mut rng = rand::rng();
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

    #[test]
    fn test_check_winning() {
        let slot_activation_coeff = ProperU32Fraction::new(1, 10.try_into().unwrap()).unwrap();
        let constants = LotteryConstants::new(slot_activation_coeff).unwrap();

        // winning rate of all the stake should be ~ active slot coeff
        check_prob(slot_activation_coeff.get(), || {
            let (public, note_id, sk) = rand_inputs(&constants);
            public.check_winning(1, note_id, sk)
        });
    }

    #[test]
    fn test_prove_and_verify_with_note_set_witness() {
        let msg = Fr::from(99u64);
        let reward = notes::Note::new(500, Fr::from(13u64), ZkPublicKey::new(Fr::from(17u64)));
        let (public, private) =
            test_utils::note_set_leader_inputs(Fr::from(7u64), 1000, Fr::from(11u64), msg, &reward);
        // The leader computes the entropy contribution before proving, to bind
        // the proof to the block ID that covers it.
        let entropy_contribution = private.entropy_contribution();
        let proof = Groth16LeaderProof::prove(private).unwrap();
        assert!(proof.verify(&public, msg));
        assert_eq!(proof.entropy(), entropy_contribution);
        // The circuit derives the commitment of the node's note, under its
        // value.
        assert_eq!(proof.reward_commitment(), reward.commitment());
        assert_eq!(proof.reward_value(), 500);

        let wrong_latest = LeaderPublic {
            latest_root: Fr::ONE,
            ..public
        };
        assert!(!proof.verify(&wrong_latest, msg));
        assert!(!proof.verify(&public, msg + Fr::ONE));
    }

    #[test]
    fn pol_wallet_inputs_reads_the_aged_and_latest_note_sets() {
        let secret_key = Fr::from(7u64);
        let note = notes::Note::new(
            1000,
            Fr::from(11u64),
            UnsecuredZkKey::new(secret_key).to_public_key(),
        );
        let commitment = note.commitment();
        let (_, path) = CommitmentMmr::new()
            .push_with_paths(commitment, &mut [])
            .unwrap();
        let sets = NoteSets::new();
        let ledger = sets.ledger().clone().execute_adding(&[commitment]).unwrap();
        let sets = sets.update_ledger(ledger).end_block(1, 1024).unwrap();
        let nullifier = derive_note_nullifier(
            &commitment,
            &UnsecuredZkKey::new(secret_key).nullifier_key(),
        );

        let wallet =
            pol_wallet_inputs(&note, NoteSetIndex::Ledger, &nullifier, &path, &sets, &sets)
                .unwrap();
        assert_eq!(
            (wallet.nullifier_key, wallet.staking_secret_key),
            (Fr::ZERO, Fr::ZERO)
        );
        assert_eq!(
            (wallet.note_value, wallet.note_nonce),
            (1000, Fr::from(11u64))
        );
        assert_eq!(
            wallet.commitment_root_latest,
            sets.ledger().commitment_root()
        );
        assert_eq!(
            wallet.nullifier_root_aged,
            sets.ledger().nullifier_root().unwrap()
        );
        assert_eq!(
            (wallet.low_leaf_nullifier, wallet.low_leaf_next_nullifier,),
            (Fr::ZERO, Fr::ZERO)
        );
        assert_eq!(wallet.set_selectors, [false; 40]);

        let spent_set = sets
            .ledger()
            .clone()
            .execute_spending(&[nullifier])
            .unwrap();
        let latest = sets
            .clone()
            .update_ledger(spent_set)
            .end_block(2, 1024)
            .unwrap();
        assert_eq!(
            pol_wallet_inputs(
                &note,
                NoteSetIndex::Ledger,
                &nullifier,
                &path,
                &sets,
                &latest
            )
            .unwrap_err(),
            LeaderWitnessError::Spent
        );

        let (_, foreign) = CommitmentMmr::new()
            .push(NoteCommitment(Fr::from(5u64)))
            .unwrap()
            .push_with_paths(commitment, &mut [])
            .unwrap();
        assert_eq!(
            pol_wallet_inputs(
                &note,
                NoteSetIndex::Ledger,
                &nullifier,
                &foreign,
                &sets,
                &sets
            )
            .unwrap_err(),
            LeaderWitnessError::AgedPathMismatch(NoteSetIndex::Ledger)
        );
        assert_eq!(
            pol_wallet_inputs(
                &note,
                NoteSetIndex::Channel(crate::mantle::ops::channel::ChannelId::from([7; 32])),
                &nullifier,
                &path,
                &sets,
                &sets
            )
            .unwrap_err(),
            LeaderWitnessError::UnknownNoteSet(NoteSetIndex::Channel(
                crate::mantle::ops::channel::ChannelId::from([7; 32])
            ))
        );
    }

    #[test]
    fn check_winning_requires_the_nullifier_key_and_the_staking_secret_key_of_the_note() {
        let key = UnsecuredZkKey::new(Fr::from(7u64));
        let nullifier_key = key.nullifier_key();
        let note = notes::Note::new(1000, Fr::from(11u64), key.to_public_key());
        // A threshold of p - 1000: almost every ticket wins.
        let public = LeaderPublic::new(Fr::ONE, Fr::ONE, Fr::from(3u64), 5, -Fr::ONE, Fr::ZERO);
        // The wallet default: the nullifier key is the staking secret key.
        assert!(check_winning(&note, public, nullifier_key, nullifier_key));
        // The spending secret key does not lead.
        assert!(!check_winning(&note, public, *key.as_fr(), *key.as_fr()));

        // A note staked under another key leads with its staking secret key
        // only.
        let staking_secret_key = Fr::from(9u64);
        let staked = notes::Note {
            stake_public_key: kdf_public_key(&staking_secret_key),
            ..note
        };
        assert!(!check_winning(
            &staked,
            public,
            nullifier_key,
            nullifier_key
        ));
        assert!(check_winning(
            &staked,
            public,
            nullifier_key,
            staking_secret_key
        ));
    }
}
