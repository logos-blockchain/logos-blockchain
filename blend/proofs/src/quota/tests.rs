use const_hex::FromHex as _;
use lb_binary_codec::{
    bincode::{DeserializeOp as _, SerializeOp as _},
    canonical::BinaryDecode as _,
};
use lb_blend_crypto::{ZkHash, merkle::MerkleTree};
use lb_groth16::{
    AdditiveGroup as _, Field as _, Fr, fr_from_bytes_unchecked, fr_modulus, fr_to_bytes,
};
use lb_key_management_system_keys::keys::{UnsecuredZkKey, ZkPublicKey, kdf_public_key};

use crate::{
    quota::{
        DOMAIN_SEPARATION_TAG_FR, ED25519_PUBLIC_KEY_SIZE, Ed25519PublicKey, KEY_NULLIFIER_SIZE,
        KeyIndex, PROOF_OF_QUOTA_SIZE, ProofOfQuota, Quota, VerifiedProofOfQuota,
        fixtures::{
            valid_proof_of_core_quota_inputs, valid_proof_of_leadership_quota_inputs,
            valid_proof_of_work_quota_inputs,
        },
        inputs::prove::{
            PrivateInputs, PublicInputs,
            private::ProofOfCoreQuotaInputs,
            public::{CoreInputs, LeaderInputs, PowInputs},
        },
    },
    selection::derive_key_nullifier_from_secret_selection_randomness,
};

#[test]
fn secret_selection_randomness_dst_encoding() {
    // Blend spec: <https://lip.logos.co/blockchain/raw/proof-of-quota.html>
    assert_eq!(
        *DOMAIN_SEPARATION_TAG_FR,
        fr_from_bytes_unchecked(
            &<[u8; 23]>::from_hex("0x53454c454354494f4e5f52414e444f4d4e4553535f5631").unwrap()
        ),
    );
}

#[test]
fn valid_proof_of_core_quota() {
    let (public_inputs, private_inputs) = valid_proof_of_core_quota_inputs(
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        Quota::ONE,
    );

    let (proof, secret_selection_randomness) = VerifiedProofOfQuota::new(
        &public_inputs,
        PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), private_inputs),
    )
    .unwrap();

    let verified_proof_of_quota = proof.into_inner().verify(&public_inputs).unwrap();
    assert_eq!(
        derive_key_nullifier_from_secret_selection_randomness(secret_selection_randomness),
        verified_proof_of_quota.key_nullifier()
    );
}

// We test that our assumption that two PoQs with the exact same public and
// private inputs but different ephemeral key still produce the same nullifier.
#[test]
fn same_key_nullifier_for_different_public_keys() {
    let key_1: Ed25519PublicKey =
        Ed25519PublicKey::from_bytes(&[200; ED25519_PUBLIC_KEY_SIZE]).unwrap();
    let key_2: Ed25519PublicKey =
        Ed25519PublicKey::from_bytes(&[250; ED25519_PUBLIC_KEY_SIZE]).unwrap();

    let (public_inputs_key_1, private_inputs_key_1) =
        valid_proof_of_core_quota_inputs(key_1, Quota::ONE);
    let (public_inputs_key_2, private_inputs_key_2) =
        valid_proof_of_core_quota_inputs(key_2, Quota::ONE);

    let (proof_key_1, _) = VerifiedProofOfQuota::new(
        &public_inputs_key_1,
        PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), private_inputs_key_1),
    )
    .unwrap();
    let verified_proof_of_quota_1 = proof_key_1
        .into_inner()
        .verify(&public_inputs_key_1)
        .unwrap();
    let (proof_key_2, _) = VerifiedProofOfQuota::new(
        &public_inputs_key_2,
        PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), private_inputs_key_2),
    )
    .unwrap();
    let verified_proof_of_quota_2 = proof_key_2
        .into_inner()
        .verify(&public_inputs_key_2)
        .unwrap();

    assert_eq!(
        verified_proof_of_quota_1.key_nullifier(),
        verified_proof_of_quota_2.key_nullifier()
    );
}

#[test]
fn valid_proof_of_leadership_quota() {
    let (public_inputs, private_inputs) = valid_proof_of_leadership_quota_inputs(
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        Quota::ONE,
    );

    let (proof, secret_selection_randomness) = VerifiedProofOfQuota::new(
        &public_inputs,
        PrivateInputs::new_proof_of_leadership_quota_inputs(KeyIndex::new::<0>(), private_inputs),
    )
    .unwrap();

    let verified_proof_of_quota = proof.into_inner().verify(&public_inputs).unwrap();
    assert_eq!(
        derive_key_nullifier_from_secret_selection_randomness(secret_selection_randomness),
        verified_proof_of_quota.key_nullifier()
    );
}

#[test]
fn valid_proof_of_work_quota() {
    let (public_inputs, private_inputs) = valid_proof_of_work_quota_inputs(
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        Quota::new::<20>(),
    );

    let (proof, secret_selection_randomness) = VerifiedProofOfQuota::new(
        &public_inputs,
        PrivateInputs::new_proof_of_work_quota_inputs(KeyIndex::new::<0>(), private_inputs),
    )
    .unwrap();

    let verified_proof_of_quota = proof.into_inner().verify(&public_inputs).unwrap();
    assert_eq!(
        derive_key_nullifier_from_secret_selection_randomness(secret_selection_randomness),
        verified_proof_of_quota.key_nullifier()
    );
}

struct PoQInputs<const INPUTS: usize> {
    public_inputs: PublicInputs,
    secret_inputs: [ProofOfCoreQuotaInputs; INPUTS],
}

// The zk_id of a quota secret key, which the core branch proves.
fn zk_id(core_sk: &UnsecuredZkKey) -> ZkPublicKey {
    kdf_public_key(core_sk.as_fr())
}

fn generate_inputs<const INPUTS: usize>() -> PoQInputs<INPUTS> {
    let keys: [_; INPUTS] = (1..=INPUTS as u64)
        .map(|i| {
            let sk = UnsecuredZkKey::new(ZkHash::from(i));
            let pk = zk_id(&sk);
            (sk, pk)
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let merkle_tree =
        MerkleTree::new(keys.clone().map(|(_, pk)| pk.into_inner()).to_vec()).unwrap();
    let public_inputs = {
        let core_inputs = CoreInputs {
            quota: Quota::ONE,
            zk_root: merkle_tree.root(),
        };
        let leader_inputs = LeaderInputs {
            message_quota: Quota::ONE,
            pol_epoch_nonce: ZkHash::ZERO,
            pol_eligible_aged: ZkHash::ZERO,
            lottery_0: Fr::ZERO,
            lottery_1: Fr::ZERO,
            pol_window_first_slot: 0,
            pol_window_last_slot: 0,
        };
        let signing_key = Ed25519PublicKey::from_bytes(&[10; ED25519_PUBLIC_KEY_SIZE]).unwrap();
        PublicInputs {
            core: core_inputs,
            leader: leader_inputs,
            pow: PowInputs::default(),
            signing_key,
        }
    };
    let secret_inputs = keys.map(|(sk, pk)| {
        let proof = merkle_tree.get_proof_for_key(pk.as_fr()).unwrap();
        ProofOfCoreQuotaInputs {
            core_sk: sk.into_inner(),
            core_path_and_selectors: proof,
        }
    });

    PoQInputs {
        public_inputs,
        secret_inputs,
    }
}

#[test]
fn poq_interaction_single_key() {
    let PoQInputs {
        public_inputs,
        secret_inputs,
    } = generate_inputs::<1>();

    for secret_input in secret_inputs {
        let (poq, _) = VerifiedProofOfQuota::new(
            &public_inputs,
            PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), secret_input),
        )
        .unwrap();
        poq.into_inner().verify(&public_inputs).unwrap();
    }
}

#[test]
fn poq_interaction_two_keys() {
    let PoQInputs {
        public_inputs,
        secret_inputs,
    } = generate_inputs::<2>();

    for secret_input in secret_inputs {
        let (poq, _) = VerifiedProofOfQuota::new(
            &public_inputs,
            PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), secret_input),
        )
        .unwrap();
        poq.into_inner().verify(&public_inputs).unwrap();
    }
}

#[test]
fn poq_interaction_three_keys() {
    let PoQInputs {
        public_inputs,
        secret_inputs,
    } = generate_inputs::<3>();

    for secret_input in secret_inputs {
        let (poq, _) = VerifiedProofOfQuota::new(
            &public_inputs,
            PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), secret_input),
        )
        .unwrap();
        poq.into_inner().verify(&public_inputs).unwrap();
    }
}

#[test]
fn poq_interaction_four_keys() {
    let PoQInputs {
        public_inputs,
        secret_inputs,
    } = generate_inputs::<3>();

    for secret_input in secret_inputs {
        let (poq, _) = VerifiedProofOfQuota::new(
            &public_inputs,
            PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), secret_input),
        )
        .unwrap();
        poq.into_inner().verify(&public_inputs).unwrap();
    }
}

#[test]
fn poq_interaction_one_hundred_keys() {
    let PoQInputs {
        public_inputs,
        secret_inputs,
    } = generate_inputs::<100>();

    for secret_input in secret_inputs {
        let (poq, _) = VerifiedProofOfQuota::new(
            &public_inputs,
            PrivateInputs::new_proof_of_core_quota_inputs(KeyIndex::new::<0>(), secret_input),
        )
        .unwrap();
        poq.into_inner().verify(&public_inputs).unwrap();
    }
}

#[test]
fn same_key_different_indices() {
    let key = UnsecuredZkKey::one();
    let merkle_tree = MerkleTree::new(vec![zk_id(&key).into_inner()]).unwrap();

    let PoQInputs {
        public_inputs,
        secret_inputs,
    } = PoQInputs {
        public_inputs: PublicInputs {
            core: CoreInputs {
                quota: Quota::new::<2>(),
                zk_root: merkle_tree.root(),
            },
            leader: LeaderInputs::default(),
            pow: PowInputs::default(),
            signing_key: Ed25519PublicKey::from_bytes(&[10; _]).unwrap(),
        },
        secret_inputs: [ProofOfCoreQuotaInputs {
            core_path_and_selectors: merkle_tree.get_proof_for_key(zk_id(&key).as_fr()).unwrap(),
            core_sk: key.into_inner(),
        }],
    };

    let (poq_index_0, _) = VerifiedProofOfQuota::new(
        &public_inputs,
        PrivateInputs::new_proof_of_core_quota_inputs(
            KeyIndex::new::<0>(),
            secret_inputs[0].clone(),
        ),
    )
    .unwrap();
    let key_nullifier_poq_index_0 = poq_index_0
        .into_inner()
        .verify(&public_inputs)
        .unwrap()
        .key_nullifier();

    let (poq_index_1, _) = VerifiedProofOfQuota::new(
        &public_inputs,
        PrivateInputs::new_proof_of_core_quota_inputs(
            KeyIndex::new::<1>(),
            secret_inputs[0].clone(),
        ),
    )
    .unwrap();
    let key_nullifier_poq_index_1 = poq_index_1
        .into_inner()
        .verify(&public_inputs)
        .unwrap()
        .key_nullifier();

    // We test that the same key with different indices produces different
    // nullifiers.
    assert_ne!(key_nullifier_poq_index_0, key_nullifier_poq_index_1);
}

#[test]
fn different_keys_same_index() {
    let key = UnsecuredZkKey::one();
    let merkle_tree = MerkleTree::new(vec![zk_id(&key).into_inner()]).unwrap();

    let PoQInputs {
        public_inputs: public_inputs_key_1,
        secret_inputs,
    } = PoQInputs {
        public_inputs: PublicInputs {
            core: CoreInputs {
                quota: Quota::ONE,
                zk_root: merkle_tree.root(),
            },
            leader: LeaderInputs::default(),
            pow: PowInputs::default(),
            signing_key: Ed25519PublicKey::from_bytes(&[1; _]).unwrap(),
        },
        secret_inputs: [ProofOfCoreQuotaInputs {
            core_path_and_selectors: merkle_tree.get_proof_for_key(zk_id(&key).as_fr()).unwrap(),
            core_sk: key.into_inner(),
        }],
    };

    // Use same public inputs, just a different signing key.
    let public_inputs_key_2 = {
        let mut public_inputs_key_2 = public_inputs_key_1;
        public_inputs_key_2.signing_key = Ed25519PublicKey::from_bytes(&[3; _]).unwrap();

        public_inputs_key_2
    };

    let (poq_key_1, _) = VerifiedProofOfQuota::new(
        &public_inputs_key_1,
        PrivateInputs::new_proof_of_core_quota_inputs(
            KeyIndex::new::<0>(),
            secret_inputs[0].clone(),
        ),
    )
    .unwrap();
    let key_nullifier_poq_key_1 = poq_key_1
        .into_inner()
        .verify(&public_inputs_key_1)
        .unwrap()
        .key_nullifier();

    let (poq_key_2, _) = VerifiedProofOfQuota::new(
        &public_inputs_key_2,
        PrivateInputs::new_proof_of_core_quota_inputs(
            KeyIndex::new::<0>(),
            secret_inputs[0].clone(),
        ),
    )
    .unwrap();
    let key_nullifier_poq_key_2 = poq_key_2
        .into_inner()
        .verify(&public_inputs_key_2)
        .unwrap()
        .key_nullifier();

    // We test that different keys with the same index produce the same
    // nullifier, so it's not possible to "cheat" the system by using
    // different keys for the same index.
    assert_eq!(key_nullifier_poq_key_1, key_nullifier_poq_key_2);
}

#[test]
fn leader_inputs_carry_the_aged_eligible_root() {
    let (public, _) = valid_proof_of_leadership_quota_inputs(
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        Quota::try_new(1).unwrap(),
    );
    let (chain, _, _) = lb_poq::test_utils::leader_witness_data();
    assert_eq!(public.leader.pol_eligible_aged, chain.pol_eligible_aged);
    assert!(format!("{:?}", public.leader).contains("pol_eligible_aged"));
}

/// `p` as the bytes of a `key_nullifier`: the least value the decoders reject.
fn modulus_bytes() -> [u8; KEY_NULLIFIER_SIZE] {
    let mut bytes = [0; KEY_NULLIFIER_SIZE];
    let modulus = fr_modulus().to_bytes_le();
    bytes[..modulus.len()].copy_from_slice(&modulus);
    bytes
}

/// `p − 1` as the bytes of a `key_nullifier`: the largest value the decoders
/// accept.
fn largest_key_nullifier_bytes() -> [u8; KEY_NULLIFIER_SIZE] {
    fr_to_bytes(&-Fr::ONE)
}

/// A Proof of Quota of `key_nullifier` and a proof of zero bytes.
fn proof_of_quota_bytes(key_nullifier: [u8; KEY_NULLIFIER_SIZE]) -> [u8; PROOF_OF_QUOTA_SIZE] {
    let mut bytes = [0; PROOF_OF_QUOTA_SIZE];
    bytes[..KEY_NULLIFIER_SIZE].copy_from_slice(&key_nullifier);
    bytes
}

#[test]
fn a_key_nullifier_of_p_is_rejected_from_an_array() {
    assert!(ProofOfQuota::try_from(proof_of_quota_bytes(modulus_bytes())).is_err());
    assert!(ProofOfQuota::try_from(proof_of_quota_bytes(largest_key_nullifier_bytes())).is_ok());
}

#[test]
fn a_key_nullifier_of_p_is_rejected_by_the_binary_decoder() {
    let decode = |key_nullifier| {
        ProofOfQuota::decode(&proof_of_quota_bytes(key_nullifier), &()).map(|(_, proof)| proof)
    };
    assert!(decode(modulus_bytes()).is_err());
    assert!(decode(largest_key_nullifier_bytes()).is_ok());
}

#[test]
fn a_key_nullifier_of_p_is_rejected_by_serde() {
    let largest = largest_key_nullifier_bytes();
    let accepted = VerifiedProofOfQuota::from_bytes_unchecked(proof_of_quota_bytes(largest))
        .into_inner()
        .to_bytes()
        .unwrap();
    let position = accepted
        .windows(KEY_NULLIFIER_SIZE)
        .position(|window| window == largest)
        .expect("the serialized proof holds its key nullifier");
    let mut rejected = accepted.to_vec();
    rejected[position..position + KEY_NULLIFIER_SIZE].copy_from_slice(&modulus_bytes());
    assert!(ProofOfQuota::from_bytes(&rejected).is_err());
    assert!(ProofOfQuota::from_bytes(&accepted).is_ok());
}
