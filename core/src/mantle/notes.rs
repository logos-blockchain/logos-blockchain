use std::sync::LazyLock;

use ark_ff::{AdditiveGroup as _, PrimeField as _};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode};
use lb_groth16::{Fr, fr_from_bytes, serde::serde_fr};
use lb_key_management_system_keys::keys::ZkPublicKey;
use lb_poseidon2::Digest as _;
use lb_utils::bounded::UpperBoundedVec;
use lb_zktransfer::MAX_INPUTS;
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{Hash, ZkHasher},
    mantle::ledger::Value,
};

static NOTE_CM_V1: LazyLock<Fr> = LazyLock::new(|| {
    fr_from_bytes(b"NOTE_CM_V1").expect("BigUint should load from constant string")
});

static NOTE_NF_V1: LazyLock<Fr> = LazyLock::new(|| {
    fr_from_bytes(b"NOTE_NF_V1").expect("BigUint should load from constant string")
});

static NOTE_NONCE_V1: LazyLock<Fr> = LazyLock::new(|| {
    fr_from_bytes(b"NOTE_NONCE_V1").expect("BigUint should load from constant string")
});

static NONCE_SEED_V1: LazyLock<Fr> = LazyLock::new(|| {
    fr_from_bytes(b"NONCE_SEED_V1").expect("BigUint should load from constant string")
});

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    BinaryEncode,
    BinaryDecode,
)]
#[serde(transparent)]
pub struct NoteCommitment(#[serde(with = "serde_fr")] pub Fr);

impl AsRef<Fr> for NoteCommitment {
    fn as_ref(&self) -> &Fr {
        &self.0
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    BinaryEncode,
    BinaryDecode,
)]
#[serde(transparent)]
pub struct NoteNullifier(#[serde(with = "serde_fr")] pub Fr);

impl AsRef<Fr> for NoteNullifier {
    fn as_ref(&self) -> &Fr {
        &self.0
    }
}

// The private randomness a ZkTransfer derives the nonces of its outputs from.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct NonceRandomness(#[serde(with = "serde_fr")] pub Fr);

// The count of `Inputs` and `Outputs` is a byte in the encoding.
pub const MAX_NOTE_LIST_LEN: usize = u8::MAX as usize;
pub type InputNullifiers = UpperBoundedVec<NoteNullifier, MAX_NOTE_LIST_LEN>;
pub type OutputCommitments = UpperBoundedVec<NoteCommitment, MAX_NOTE_LIST_LEN>;

#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub struct Note {
    pub value: Value,
    #[serde(with = "serde_fr")]
    pub nonce: Fr,
    pub public_key: ZkPublicKey,
    // The staking key, whose secret the Proof of Leadership takes.
    pub stake_public_key: ZkPublicKey,
}

impl Note {
    // A note under one key, its public key being also its staking key. It is
    // the default of a wallet and of a transfer output, and the leader reward
    // note, the Genesis notes,
    // the service notes, the service reward notes and the proof of work claim
    // notes have their one key as both.
    #[must_use]
    pub const fn new(value: Value, nonce: Fr, public_key: ZkPublicKey) -> Self {
        Self {
            value,
            nonce,
            public_key,
            stake_public_key: public_key,
        }
    }

    #[must_use]
    pub fn commitment(&self) -> NoteCommitment {
        // constants and structure as defined in the Mantle spec:
        // https://lip.logos.co/blockchain/raw/bedrock-v1.1-mantle-specification.html
        NoteCommitment(ZkHasher::digest(&[
            *NOTE_CM_V1,
            Fr::from(self.value),
            self.nonce,
            *self.public_key.as_fr(),
            *self.stake_public_key.as_fr(),
        ]))
    }
}

// The nullifier of a note, from the nullifier key of its holder.
#[must_use]
pub fn derive_note_nullifier(commitment: &NoteCommitment, nullifier_key: &Fr) -> NoteNullifier {
    NoteNullifier(ZkHasher::digest(&[
        *NOTE_NF_V1,
        commitment.0,
        *nullifier_key,
    ]))
}

#[must_use]
pub fn derive_note_nonce(
    op_id: &Hash,
    output_number: usize,
    value: Value,
    public_key: &ZkPublicKey,
) -> Fr {
    ZkHasher::digest(&[
        *NOTE_NONCE_V1,
        Fr::from_le_bytes_mod_order(op_id),
        Fr::from(output_number as u64),
        Fr::from(value),
        *public_key.as_fr(),
    ])
}

// The seed of the output nonces of a ZkTransfer, from the nullifiers it
// consumes, 0 for each inactive input, and its private nonce randomness.
#[must_use]
pub fn derive_nonce_seed(inputs: &[NoteNullifier], nonce_randomness: NonceRandomness) -> Fr {
    let mut preimage = vec![*NONCE_SEED_V1];
    preimage.extend(
        (0..MAX_INPUTS).map(|index| inputs.get(index).map_or(Fr::ZERO, |nullifier| nullifier.0)),
    );
    preimage.push(nonce_randomness.0);
    ZkHasher::digest(&preimage)
}

// The nonce of the output `output_number` of a ZkTransfer, in compression mode.
#[must_use]
pub fn derive_output_nonce(seed: Fr, output_number: usize) -> Fr {
    ZkHasher::compress(&[seed, Fr::from(output_number as u64)])
}

#[cfg(test)]
mod test {
    use lb_groth16::fr_from_bytes_unchecked;
    use lb_key_management_system_keys::keys::ZkKey;

    use super::*;

    #[test]
    fn test_user_note_commitment_has_its_key_as_staking_key() {
        let note = Note::new(100, Fr::from(7u64), ZkPublicKey::from(Fr::from(456u64)));
        assert_eq!(note.stake_public_key, note.public_key);
        assert_eq!(
            note.commitment().0,
            ZkHasher::digest(&[
                fr_from_bytes_unchecked(b"NOTE_CM_V1"),
                Fr::from(100u64),
                Fr::from(7u64),
                Fr::from(456u64),
                Fr::from(456u64),
            ])
        );
        // the staking key is part of the commitment
        let restaked = Note {
            stake_public_key: ZkPublicKey::from(Fr::from(789u64)),
            ..note
        };
        assert_ne!(restaked.commitment(), note.commitment());
    }

    #[test]
    fn test_zktransfer_outputs_match_note_derivations() {
        let data = lb_zktransfer::test_utils::sample_witness_data();
        let (_, public) = lb_zktransfer::prove(data.clone().into()).unwrap();
        for (index, input) in data.wallet.inputs.iter().enumerate() {
            let expected = if data.chain.inputs_active[index] {
                let key = ZkKey::new(input.secret_key);
                let commitment = Note {
                    stake_public_key: ZkPublicKey::new(input.stake_public_key),
                    ..Note::new(input.value, input.nonce, key.to_public_key())
                }
                .commitment();
                derive_note_nullifier(&commitment, &key.nullifier_key()).0
            } else {
                Fr::ZERO
            };
            assert_eq!(public.inputs[index].into_inner(), expected);
        }
        let nullifiers = public
            .inputs
            .map(|nullifier| NoteNullifier(nullifier.into_inner()));
        let seed = derive_nonce_seed(&nullifiers, NonceRandomness(data.wallet.nonce_randomness));
        for (index, output) in data.wallet.outputs.iter().enumerate() {
            let expected = if data.chain.outputs_active[index] {
                Note {
                    stake_public_key: ZkPublicKey::new(output.stake_public_key),
                    ..Note::new(
                        output.value,
                        derive_output_nonce(seed, index),
                        ZkPublicKey::new(output.public_key),
                    )
                }
                .commitment()
                .0
            } else {
                Fr::ZERO
            };
            assert_eq!(public.outputs[index].into_inner(), expected);
        }
        assert_eq!(public.excess_value.into_inner(), Fr::from(57u64));
    }

    // The test vector of the ZkTransfer output nonces in Mantle.
    #[test]
    fn test_zktransfer_output_nonces_match_the_test_vector() {
        let le = |encoded: &str| Fr::from_le_bytes_mod_order(&hex::decode(encoded).unwrap());
        let seed = derive_nonce_seed(
            &[NoteNullifier(Fr::from(1u64)), NoteNullifier(Fr::from(2u64))],
            NonceRandomness(Fr::from(3u64)),
        );
        assert_eq!(
            seed,
            le("dc2b47fcf4573df1918856996a32d313ec4ea016fdfd3ba82ca496e9009a870e")
        );
        assert_eq!(
            [0, 1, 2].map(|index| derive_output_nonce(seed, index)),
            [
                le("72c0a25ed4bb88ad01dc306e04360b5bfb1f7623271b5a1128d2c13f883d2e26"),
                le("36656f6ca0bf9c5083155ca39e7b043f4ce5077ee842612e0cf2098b2bb6d916"),
                le("ac9a912dd8fdf771a0995abbd6826a712ff28b1f9112005da758ac25cb7d2700"),
            ]
        );
    }

    #[test]
    fn test_mantle_note_is_the_private_note() {
        use crate::mantle::Note as MantleNote;

        let note = MantleNote::new(100, Fr::from(7u64), ZkPublicKey::from(Fr::from(456u64)));
        assert_eq!(
            note.commitment(),
            Note::new(100, Fr::from(7u64), ZkPublicKey::from(Fr::from(456u64))).commitment()
        );
    }
}
