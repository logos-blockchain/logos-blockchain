use core::{convert::Infallible, num::NonZeroU64};

use lb_binary_codec::{
    bincode::{DeserializeOp as _, SerializeOp as _},
    canonical::{BinaryDecode as _, BinaryEncode as _},
};
use lb_blend_proofs::{
    quota::{ProofOfQuota, VerifiedProofOfQuota},
    selection::{ProofOfSelection, VerifiedProofOfSelection, inputs::VerifyInputs},
};
use lb_key_management_system_keys::keys::{
    ED25519_PUBLIC_KEY_SIZE, ED25519_SIGNATURE_SIZE, Ed25519PublicKey, Ed25519Signature,
    UnsecuredEd25519Key, X25519PrivateKey,
};

use crate::{
    Error, PaddedPayloadBody, PayloadType,
    crypto::{
        key_ext::Ed25519SecretKeyExt as _, proofs::PoQVerificationInputsMinusSigningKey,
        test_keys::mixed_order_key_and_signature,
    },
    deserialize_encapsulated_message,
    encap::{
        MessageLayout, ProofsVerifier,
        decapsulated::DecapsulationOutput,
        encapsulated::{EncapsulatedMessage, EncapsulatedPart},
        validated::{
            EncapsulatedMessageWithVerifiedPublicHeader, EncapsulatedMessageWithVerifiedSignature,
            RequiredProofOfSelectionVerificationInputs,
        },
    },
    input::EncapsulationInput,
    message::{
        blending_header::BLENDING_HEADER_ENCODED_SIZE,
        public_header::{PUBLIC_HEADER_ENCODED_SIZE, VerifiedPublicHeader},
    },
};

/// The payload body size of the test messages.
const PAYLOAD_BODY_SIZE: u16 = 64;

/// `content` padded to [`PAYLOAD_BODY_SIZE`].
fn body(content: &[u8]) -> PaddedPayloadBody {
    PaddedPayloadBody::try_new(content, PAYLOAD_BODY_SIZE).unwrap()
}

/// The layout of a test message with `num_blend_layers` blending headers.
fn layout(num_blend_layers: u64) -> MessageLayout {
    MessageLayout {
        num_blend_layers: NonZeroU64::new(num_blend_layers).unwrap(),
        payload_body_size: PAYLOAD_BODY_SIZE,
    }
}

struct NeverFailingProofsVerifier;

impl ProofsVerifier for NeverFailingProofsVerifier {
    type Error = Infallible;

    fn new(_public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
        Self
    }

    fn verify_proof_of_quota(
        &self,
        proof: ProofOfQuota,
        _signing_key: &Ed25519PublicKey,
    ) -> Result<VerifiedProofOfQuota, Self::Error> {
        Ok(VerifiedProofOfQuota::from_proof_of_quota_unchecked(proof))
    }

    fn verify_proof_of_selection(
        &self,
        proof: ProofOfSelection,
        _inputs: &VerifyInputs,
    ) -> Result<VerifiedProofOfSelection, Self::Error> {
        Ok(VerifiedProofOfSelection::from_proof_of_selection_unchecked(
            proof,
        ))
    }
}

struct AlwaysFailingProofOfQuotaVerifier;

impl ProofsVerifier for AlwaysFailingProofOfQuotaVerifier {
    type Error = ();

    fn new(_public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
        Self
    }

    fn verify_proof_of_quota(
        &self,
        _proof: ProofOfQuota,
        _signing_key: &Ed25519PublicKey,
    ) -> Result<VerifiedProofOfQuota, Self::Error> {
        Err(())
    }

    fn verify_proof_of_selection(
        &self,
        proof: ProofOfSelection,
        _inputs: &VerifyInputs,
    ) -> Result<VerifiedProofOfSelection, Self::Error> {
        Ok(VerifiedProofOfSelection::from_proof_of_selection_unchecked(
            proof,
        ))
    }
}

struct AlwaysFailingProofOfSelectionVerifier;

impl ProofsVerifier for AlwaysFailingProofOfSelectionVerifier {
    type Error = ();

    fn new(_public_inputs: PoQVerificationInputsMinusSigningKey) -> Self {
        Self
    }

    fn verify_proof_of_quota(
        &self,
        proof: ProofOfQuota,
        _signing_key: &Ed25519PublicKey,
    ) -> Result<VerifiedProofOfQuota, Self::Error> {
        Ok(VerifiedProofOfQuota::from_proof_of_quota_unchecked(proof))
    }

    fn verify_proof_of_selection(
        &self,
        _proof: ProofOfSelection,
        _inputs: &VerifyInputs,
    ) -> Result<VerifiedProofOfSelection, Self::Error> {
        Err(())
    }
}

#[test]
fn encapsulate_and_decapsulate() {
    const PAYLOAD_BODY: &[u8] = b"hello";
    let verifier = NeverFailingProofsVerifier;

    let (inputs, blend_node_enc_keys) = generate_inputs(2);
    let msg = EncapsulatedMessage::from(
        try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(PAYLOAD_BODY))
            .unwrap(),
    );

    // NOTE: We expect that the decapsulations can be done
    // in the "reverse" order of blend_node_enc_keys.
    // (following the spec)

    // We can decapsulate with the correct private key.
    let DecapsulationOutput::Incompleted {
        remaining_encapsulated_message: msg,
        ..
    } = msg
        .verify_public_header(&verifier)
        .unwrap()
        .decapsulate(
            blend_node_enc_keys.last().unwrap(),
            &RequiredProofOfSelectionVerificationInputs::default(),
            &verifier,
        )
        .unwrap()
    else {
        panic!("Expected an incompleted message");
    };
    let msg = EncapsulatedMessage::from(*msg);

    // We cannot decapsulate with an invalid private key,
    // which we already used for the first decapsulation.
    assert!(
        msg.clone()
            .verify_public_header(&verifier)
            .unwrap()
            .decapsulate(
                blend_node_enc_keys.last().unwrap(),
                &RequiredProofOfSelectionVerificationInputs::default(),
                &verifier,
            )
            .is_err()
    );

    // We can decapsulate with the correct private key
    // and the fully-decapsulated payload is correct.
    let DecapsulationOutput::Completed {
        fully_decapsulated_message: decapsulated_message,
        ..
    } = msg
        .verify_public_header(&verifier)
        .unwrap()
        .decapsulate(
            blend_node_enc_keys.first().unwrap(),
            &RequiredProofOfSelectionVerificationInputs::default(),
            &verifier,
        )
        .unwrap()
    else {
        panic!("Expected an incompleted message");
    };
    // The payload body should be the same as the original one.
    assert_eq!(
        decapsulated_message.payload_type(),
        PayloadType::BlockProposal
    );
    assert_eq!(decapsulated_message.payload_body(), PAYLOAD_BODY);
}

#[test]
#[should_panic(expected = "Payload too large")]
fn payload_too_long() {
    let (inputs, _) = generate_inputs(1);
    drop(try_new_fully_encapsulated(
        &inputs,
        PayloadType::BlockProposal,
        PaddedPayloadBody::try_new(
            &vec![0u8; usize::from(PAYLOAD_BODY_SIZE) + 1],
            PAYLOAD_BODY_SIZE,
        )
        .expect("Payload too large"),
    ));
}

#[test]
fn invalid_public_header_signature() {
    const PAYLOAD_BODY: &[u8] = b"hello";
    let verifier = NeverFailingProofsVerifier;

    let msg_with_invalid_signature = {
        let (inputs, _) = generate_inputs(2);
        let mut msg = EncapsulatedMessage::from(
            try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(PAYLOAD_BODY))
                .unwrap(),
        );
        *msg.public_header_mut().signature_mut() = Ed25519Signature::from([100u8; _]);
        msg
    };

    let public_header_verification_result =
        msg_with_invalid_signature.verify_public_header(&verifier);
    assert!(matches!(
        public_header_verification_result,
        Err(Error::SignatureVerificationFailed)
    ));
}

#[test]
fn invalid_public_header_proof_of_quota() {
    use lb_blend_proofs::quota::Error as PoQError;

    const PAYLOAD_BODY: &[u8] = b"hello";
    let verifier = AlwaysFailingProofOfQuotaVerifier;

    let (inputs, _) = generate_inputs(2);
    let msg = EncapsulatedMessage::from(
        try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(PAYLOAD_BODY))
            .unwrap(),
    );

    let public_header_verification_result = msg.verify_public_header(&verifier);
    assert!(matches!(
        public_header_verification_result,
        Err(Error::ProofOfQuotaVerificationFailed(
            PoQError::InvalidProof
        ))
    ));
}

#[test]
fn invalid_blend_header_proof_of_selection() {
    use lb_blend_proofs::selection::Error as PoSelError;

    const PAYLOAD_BODY: &[u8] = b"hello";
    let verifier = AlwaysFailingProofOfSelectionVerifier;

    let (inputs, blend_node_enc_keys) = generate_inputs(2);
    let msg = EncapsulatedMessage::from(
        try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(PAYLOAD_BODY))
            .unwrap(),
    );
    let validated_message = msg.verify_public_header(&verifier).unwrap();

    let validated_message_decapsulation_result = validated_message.decapsulate(
        blend_node_enc_keys.last().unwrap(),
        &RequiredProofOfSelectionVerificationInputs::default(),
        &verifier,
    );
    assert!(matches!(
        validated_message_decapsulation_result,
        Err(Error::ProofOfSelectionVerificationFailed(
            PoSelError::Verification
        ))
    ));
}

#[test]
fn serde_encapsulated_and_verified() {
    let (inputs, _) = generate_inputs(3);
    let msg = try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(b"")).unwrap();
    let serialized_encapsulated_message = msg.to_bytes().unwrap();

    let deserialized_as_unverified =
        EncapsulatedMessage::from_bytes(&serialized_encapsulated_message).unwrap();
    assert_eq!(deserialized_as_unverified, msg.into());
    deserialized_as_unverified
        .verify_public_header(&NeverFailingProofsVerifier)
        .unwrap();
}

#[test]
fn encapsulate_and_decapsulate_via_two_step_verification() {
    const PAYLOAD_BODY: &[u8] = b"hello";
    let verifier = NeverFailingProofsVerifier;

    let (inputs, blend_node_enc_keys) = generate_inputs(2);
    let msg = EncapsulatedMessage::from(
        try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(PAYLOAD_BODY))
            .unwrap(),
    );

    // Step 1: verify signature (forwarding would happen here)
    let sig_verified = msg.verify_header_signature().unwrap();

    // Step 2: verify PoQ (the service layer does this before decapsulation)
    let fully_verified = sig_verified.verify_proof_of_quota(&verifier).unwrap();

    // Step 3: decapsulate
    let DecapsulationOutput::Incompleted {
        remaining_encapsulated_message: msg,
        ..
    } = fully_verified
        .decapsulate(
            blend_node_enc_keys.last().unwrap(),
            &RequiredProofOfSelectionVerificationInputs::default(),
            &verifier,
        )
        .unwrap()
    else {
        panic!("Expected an incompleted message");
    };
    let msg = EncapsulatedMessage::from(*msg);

    let DecapsulationOutput::Completed {
        fully_decapsulated_message,
        ..
    } = msg
        .verify_public_header(&verifier)
        .unwrap()
        .decapsulate(
            blend_node_enc_keys.first().unwrap(),
            &RequiredProofOfSelectionVerificationInputs::default(),
            &verifier,
        )
        .unwrap()
    else {
        panic!("Expected a completed message");
    };

    assert_eq!(
        fully_decapsulated_message.payload_type(),
        PayloadType::BlockProposal
    );
    assert_eq!(fully_decapsulated_message.payload_body(), PAYLOAD_BODY);
}

#[test]
fn empty_inputs_returns_error() {
    assert!(matches!(
        try_new_fully_encapsulated(&[], PayloadType::BlockProposal, body(b"hello"),),
        Err(Error::EmptyEncapsulationInputs)
    ));
}

#[test]
fn more_inputs_than_layers_returns_error() {
    let (inputs, _) = generate_inputs(4);
    assert!(matches!(
        EncapsulatedMessageWithVerifiedPublicHeader::try_new(
            &inputs,
            PayloadType::BlockProposal,
            body(b"hello"),
            3
        ),
        Err(Error::EncapsulationCountExceeded)
    ));
}

#[test]
fn encapsulate_and_decapsulate_fewer_layers_than_maximum() {
    // A message encapsulated `h` times still carries `ß_max` blending headers;
    // the unused ones hold random filler. Decapsulating it `h` times must yield
    // the original payload, i.e. the filler must not disturb the shift-and-
    // reconstruct invariant that the per-layer signatures depend on.
    const PAYLOAD_BODY: &[u8] = b"hello";
    const MAX_LAYERS: usize = 4;
    let verifier = NeverFailingProofsVerifier;

    for used_layers in 1..=MAX_LAYERS {
        let (inputs, blend_node_enc_keys) = generate_inputs(used_layers);
        let mut msg = EncapsulatedMessage::from(
            EncapsulatedMessageWithVerifiedPublicHeader::try_new(
                &inputs,
                PayloadType::BlockProposal,
                body(PAYLOAD_BODY),
                MAX_LAYERS,
            )
            .unwrap(),
        );

        // Regardless of `used_layers`, the message is the size of a
        // `MAX_LAYERS` one — the encapsulation count never reaches the
        // wire.
        assert_eq!(
            msg.encode().len(),
            msg.encoded_length(),
            "message with {used_layers} used layer(s) has the wrong size"
        );

        // Decapsulate in the reverse order of `blend_node_enc_keys`.
        for (hop, key) in blend_node_enc_keys.iter().enumerate().rev() {
            let output = msg
                .clone()
                .verify_public_header(&verifier)
                .unwrap()
                .decapsulate(
                    key,
                    &RequiredProofOfSelectionVerificationInputs::default(),
                    &verifier,
                )
                .unwrap();
            match output {
                DecapsulationOutput::Incompleted {
                    remaining_encapsulated_message,
                    ..
                } => {
                    assert_ne!(hop, 0, "the innermost layer should complete the message");
                    msg = (*remaining_encapsulated_message).into();
                }
                DecapsulationOutput::Completed {
                    fully_decapsulated_message,
                    ..
                } => {
                    assert_eq!(hop, 0, "only the innermost layer should complete");
                    assert_eq!(
                        fully_decapsulated_message.payload_type(),
                        PayloadType::BlockProposal
                    );
                    assert_eq!(fully_decapsulated_message.payload_body(), PAYLOAD_BODY);
                }
            }
        }
    }
}

#[test]
fn payload_body_is_padded_with_random_data() {
    // The padding past `body_length` must be random, not a fixed filler, so two
    // payloads with the same content differ past the content.
    const BODY: &[u8] = b"hello";
    let pad_of = |body: &[u8]| {
        let mut encoded = Vec::new();
        PaddedPayloadBody::try_new(body, PAYLOAD_BODY_SIZE)
            .unwrap()
            .encode_into(&mut encoded);
        // Skip the `u16` length prefix and the body itself.
        encoded.split_off(size_of::<u16>() + body.len())
    };

    let (first, second) = (pad_of(BODY), pad_of(BODY));
    assert_eq!(first.len(), usize::from(PAYLOAD_BODY_SIZE) - BODY.len());
    assert_ne!(first, second);
    assert!(
        first.iter().any(|&byte| byte != 0),
        "padding must not be a fixed filler"
    );
}

#[test]
fn payload_body_round_trips_through_encapsulation() {
    // Random padding must not disturb the body itself: what comes out of a full
    // decapsulation is exactly what went in, with no padding bleeding into it.
    const BODY: &[u8] = b"hello";
    let verifier = NeverFailingProofsVerifier;

    let (inputs, blend_node_enc_keys) = generate_inputs(1);
    let DecapsulationOutput::Completed {
        fully_decapsulated_message,
        ..
    } = try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(BODY))
        .unwrap()
        .decapsulate(
            blend_node_enc_keys.first().unwrap(),
            &RequiredProofOfSelectionVerificationInputs::default(),
            &verifier,
        )
        .unwrap()
    else {
        panic!("Expected a completed message");
    };
    assert_eq!(fully_decapsulated_message.payload_body(), BODY);
}

#[test]
fn blending_header_differences_change_at_every_hop() {
    // Decapsulation shifts the blending headers by one position. If two
    // received blending headers had the same exclusive-or as the two they
    // become, an observer of both copies of a message would link them.
    const LAYERS: usize = 4;
    let verifier = NeverFailingProofsVerifier;

    let blocks_xor = |message: &[u8], index: usize| {
        let start = PUBLIC_HEADER_ENCODED_SIZE + index * BLENDING_HEADER_ENCODED_SIZE;
        let (first, second) = message[start..start + 2 * BLENDING_HEADER_ENCODED_SIZE]
            .split_at(BLENDING_HEADER_ENCODED_SIZE);
        first
            .iter()
            .zip(second)
            .map(|(a, b)| a ^ b)
            .collect::<Vec<_>>()
    };

    let (inputs, blend_node_enc_keys) = generate_inputs(LAYERS);
    let mut received = EncapsulatedMessage::from(
        try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(b"hello")).unwrap(),
    );
    // Every hop but the last releases a message.
    for key in blend_node_enc_keys[1..].iter().rev() {
        let DecapsulationOutput::Incompleted {
            remaining_encapsulated_message,
            ..
        } = received
            .clone()
            .verify_public_header(&verifier)
            .unwrap()
            .decapsulate(
                key,
                &RequiredProofOfSelectionVerificationInputs::default(),
                &verifier,
            )
            .unwrap()
        else {
            panic!("Expected an incompleted message");
        };
        let released = remaining_encapsulated_message.encode();
        for index in 1..LAYERS - 1 {
            assert_ne!(
                blocks_xor(&received.encode(), index),
                blocks_xor(&released, index - 1)
            );
        }
        received = (*remaining_encapsulated_message).into();
    }
}

/// [`three_layer_message`], which pins the key stream position each blending
/// header is encrypted with. It was built from the spec's key stream rule by an
/// implementation independent of this crate, taking the reconstructable
/// blending headers as this crate builds them
/// (`BlendingHeader::pseudo_random`), which differ from the spec's.
///
/// If this fails after a key stream change, fix the code: do not regenerate the
/// hex from this crate's output, which accepts whatever the key stream code
/// does. Re-derive the positions from the key stream rule of the Message
/// Encapsulation spec. If it fails after a deliberate change elsewhere in the
/// message, the hex is stale rather than the code wrong, and it must be rebuilt
/// by an implementation independent of this crate.
const THREE_LAYER_MESSAGE: &str = concat!(
    // Public header
    "1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003c7d5f0f92a4776b1fe9e692eb0d7be731fe390527f509cf7eb6eb8390c0a501454c010c1f5348588d5716c4a79b56fb13a331bb821d3fb9e692be863a7f0d0a",
    // Blending headers 1, 2 and 3
    "f30a72893a7c2846d6a3b2eb759dadb883a00a39287ccbb22cf6dbc6d3a740019244557f3d966fa4300176ad8d7612f701cabe6f7bdee4409d291a450c2af9e40c4984fade9257f0f85f8207b6f793a8e66d7dfbb44157b650f3766c11536680c68d913db73bb1edf44a43d766124a626ad83b7bc16ddc7cf43695ae8a83c331e5195a739e0ef794441bdc022246bba26c9610486d6e38292a7d16a9e7620a16e991201f51aa180f7513f4ea87ce639a45891093fa96dd239e565c94d7c6b2f20e8e9c8dc204376136121df01099e2105c286f39f17f1b96a5fcbc30bbd4626b67289e0ff6c58da20fe380f3c4bf135bb9ef4e994c191781350a5968b0e58fdcbb4c10c3876cee5d6e71f8463cb79b4b9768a246bce074de0a2379a7791c04c85a",
    "0145f68efb44d6c171bcc7bbc3b46d2fc801a36adf27cc847f7ec73a4656490fae336877f09eddcb6e9f6bd5637d529ac46bd33a4898375481298981951a7b7a713dae2f4815530db1668aec3e8f4d3f7a5a0004a27fb2ebc3022ad09e4c6f07a71d1eafbc7152d43a3f304db4896298cbaa3149b5a35e6e111bea3ae0317a2d5109732f808d1bcba03ee29e041f1a33888467d82c2f0a1ddbe358dc6428e8219c7fa200fe6e764fe0b572c350633f662ad4acc3efb5c037e3376f450c05aac7128e60732ab507f64b048f4bd2506ba5cc3c477b2b5e3d9945751adf058382c3d794aa25aa2d60812e3e078c2c48b020f65b87a75e211ed8672ea239222352779d31bfb3ed2865aedf6e147cce4efa66bdb9b326aa8dfdeb2a7debfabfd6bd7a25",
    "0b33c67d79ab59ff3b490690ffe3232ccc16ed84ea0730179654509a34def94173de6c6cd41393ee0121a6bed49f5c0a44630be9d7e1719bdd0a5a33a19b276fea8457fc0f2da651951be2b0653a8cd58814594f5f42b91a59f79579f258ddb739746d9a78d400733e2b019fc703f75037a4e7599485b527406587b1b114247d162510eda3ad7697912ec464fdf9ed0745e49e0af2a5c92c9f760a46c984e40f168cb65025fc26e14516b7b0e9689a48cec1896b66602e8ec3e0378c3579292ea9ce38183b84c7f020ca86e37e9e5ad662e66d1734a8ec47d6abfc549b8400a236854df656c33d1288291ef505a2e2788733e05bef4a80efa69aa4515f1bde72efb5b856324c15fd091646c10016d212491be871c99797f757cc3d9d6aa9ea0109",
    // Payload
    "561cbc86fd7ec24db0f9b07f1fd3b523085ad2aab92959ca5dabc2729647cca18b786fe91ea69be3f7de279ba148c4c60f27714e59f64d989e1d3e8941151d559a4507",
);

#[test]
fn message_with_three_blending_headers_matches_reference() {
    // A message with one blending header fixes only the key streams of
    // positions 1 and 2. Three blending headers fix every position a blending
    // header takes.
    assert_eq!(
        hex::encode(three_layer_message().encode()),
        THREE_LAYER_MESSAGE
    );
}

/// A message encapsulated three times with fixed keys and a body that fills
/// [`PAYLOAD_BODY_SIZE`], so that none of its bytes is random. Layer `i` (from
/// `0`) has the recipient key `[1 + 3i; 32]` and the ephemeral key
/// `[2 + 3i; 32]`, and the outer sender has the key `[3; 32]`.
fn three_layer_message() -> EncapsulatedMessage {
    let inputs = (0..3u8)
        .map(|i| {
            EncapsulationInput::new(
                UnsecuredEd25519Key::from_bytes(&[2 + 3 * i; 32]),
                &UnsecuredEd25519Key::from_bytes(&[1 + 3 * i; 32]).public_key(),
                VerifiedProofOfQuota::from_bytes_unchecked([0; _]),
                VerifiedProofOfSelection::from_bytes_unchecked([0; _]),
            )
        })
        .collect::<Vec<_>>();
    let (part, signing_key, proof_of_quota) = inputs.iter().enumerate().fold(
        (
            EncapsulatedPart::try_initialize(
                &inputs,
                PayloadType::BlockProposal,
                body(&[0xAA; PAYLOAD_BODY_SIZE as usize]),
                inputs.len(),
            )
            .unwrap(),
            UnsecuredEd25519Key::from_bytes(&[3; 32]),
            VerifiedProofOfQuota::from_bytes_unchecked([0; _]),
        ),
        |(part, signing_key, proof_of_quota), (i, input)| {
            (
                part.encapsulate(
                    input.ephemeral_encryption_key(),
                    &signing_key,
                    &proof_of_quota,
                    *input.proof_of_selection(),
                    i == 0,
                ),
                input.ephemeral_signing_key().clone(),
                *input.proof_of_quota(),
            )
        },
    );
    EncapsulatedMessageWithVerifiedPublicHeader::from_components(
        VerifiedPublicHeader::new(
            proof_of_quota,
            signing_key.public_key(),
            part.sign(&signing_key),
        ),
        part,
    )
    .into()
}

#[test]
fn filler_layers_are_not_reconstructable() {
    // Two messages built from the very same inputs must differ in their filler
    // layers: those come from fresh entropy, not from the shared keys, so no
    // observer (nor the sender, after the fact) can regenerate them.
    let (inputs, _) = generate_inputs(1);
    let encode = || {
        EncapsulatedMessage::from(
            EncapsulatedMessageWithVerifiedPublicHeader::try_new(
                &inputs,
                PayloadType::BlockProposal,
                body(b"hello"),
                3,
            )
            .unwrap(),
        )
        .encode()
    };
    assert_ne!(encode(), encode());
}

#[test]
fn decapsulate_empty_private_headers_returns_error() {
    let msg = {
        let part = EncapsulatedPart::new_unchecked(
            // Empty inputs
            &[],
            PayloadType::BlockProposal,
            body(b"hello"),
            // ...and no filler layers either, so the private header is empty.
            0,
        );
        let verified_public_header = VerifiedPublicHeader::new(
            VerifiedProofOfQuota::from_bytes_unchecked([0; _]),
            UnsecuredEd25519Key::generate_with_chacha_rng().public_key(),
            [0u8; _].into(),
        );
        EncapsulatedMessageWithVerifiedPublicHeader::from_components(verified_public_header, part)
    };
    let result = msg.decapsulate(
        // Dummy private key
        &[0; _].into(),
        &RequiredProofOfSelectionVerificationInputs::default(),
        &NeverFailingProofsVerifier,
    );
    assert!(matches!(result, Err(Error::EmptyEncapsulationInputs)));
}

fn sample_message(num_layers: usize) -> EncapsulatedMessageWithVerifiedPublicHeader {
    let (inputs, _) = generate_inputs(num_layers);
    try_new_fully_encapsulated(&inputs, PayloadType::BlockProposal, body(b"payload")).unwrap()
}

#[test]
fn serialized_size_constants_match_wire_format() {
    // The O(1) size gate in `deserialize_from_remote` relies on
    // `expected_serialized_len` being exact. Build real, genuinely-encapsulated
    // messages of varying layer counts and confirm the constant-derived length
    // matches the actual encoded length — this pins every size constant to the
    // real wire encoding.
    for num_layers in 1..=4u64 {
        let message = EncapsulatedMessage::from(sample_message(num_layers as usize));

        let actual_len = message.encode().len();
        let expected_len = message.encoded_length();

        assert_eq!(
            expected_len, actual_len,
            "expected_serialized_len mismatch for {num_layers} layer(s)"
        );
    }
}

#[test]
fn encode_decode_round_trip() {
    // A message encoded to the wire format and decoded back with the expected
    // layer count reconstructs the original.
    for num_layers in 1..=4u64 {
        let message = EncapsulatedMessage::from(sample_message(num_layers as usize));
        let layout = layout(num_layers);

        let encoded = message.encode();
        let (remaining, decoded) = EncapsulatedMessage::decode(&encoded, &layout).unwrap();

        assert!(
            remaining.is_empty(),
            "leftover bytes for {num_layers} layer(s)"
        );
        assert_eq!(
            decoded, message,
            "round-trip mismatch for {num_layers} layer(s)"
        );
    }
}

#[test]
fn wire_bytes_identical_across_message_types() {
    // The send path serializes a verified variant; the receiver decodes an
    // `EncapsulatedMessage`. All three must produce byte-identical wire output.
    let with_public_header = sample_message(3);
    let with_signature: EncapsulatedMessageWithVerifiedSignature =
        with_public_header.clone().into();
    let unverified = EncapsulatedMessage::from(with_public_header.clone());

    let bytes = with_public_header.encode();
    assert_eq!(with_signature.encode(), bytes);
    assert_eq!(unverified.encode(), bytes);
}

// Rejecting a message whose layer count differs from the expected one is now
// the responsibility of the network-side size gate (it compares the received
// length against `EncapsulatedMessage::expected_serialized_len`), covered by
// the `blend-network` tests. `decode` itself assumes a correctly-sized input.

/// Encapsulate with `ß_max` equal to the number of inputs, i.e. the message
/// uses up every layer it carries and has no random filler.
fn try_new_fully_encapsulated(
    inputs: &[EncapsulationInput],
    payload_type: PayloadType,
    payload_body: PaddedPayloadBody,
) -> Result<EncapsulatedMessageWithVerifiedPublicHeader, Error> {
    EncapsulatedMessageWithVerifiedPublicHeader::try_new(
        inputs,
        payload_type,
        payload_body,
        inputs.len(),
    )
}

fn generate_inputs(cnt: usize) -> (Vec<EncapsulationInput>, Vec<X25519PrivateKey>) {
    let recipient_signing_keys =
        core::iter::repeat_with(UnsecuredEd25519Key::generate_with_chacha_rng)
            .take(cnt)
            .collect::<Vec<_>>();
    let inputs = recipient_signing_keys
        .iter()
        .map(|recipient_signing_key| {
            EncapsulationInput::new(
                UnsecuredEd25519Key::generate_with_chacha_rng(),
                &recipient_signing_key.public_key(),
                VerifiedProofOfQuota::from_bytes_unchecked([0; _]),
                VerifiedProofOfSelection::from_bytes_unchecked([0; _]),
            )
        })
        .collect::<Vec<_>>();
    (
        inputs,
        recipient_signing_keys
            .iter()
            .map(UnsecuredEd25519Key::derive_x25519)
            .collect(),
    )
}

/// The offset of the signature in a public header, and in a blending header,
/// which starts with the same three fields.
const SIGNATURE_OFFSET: usize = PUBLIC_HEADER_ENCODED_SIZE - ED25519_SIGNATURE_SIZE;

/// A message of `layers` blending headers, encapsulated once per input, as
/// wire bytes.
fn wire(inputs: &[EncapsulationInput], layers: usize) -> Vec<u8> {
    EncapsulatedMessage::from(
        EncapsulatedMessageWithVerifiedPublicHeader::try_new(
            inputs,
            PayloadType::BlockProposal,
            body(b"hello"),
            layers,
        )
        .unwrap(),
    )
    .encode()
    .to_vec()
}

/// Re-signs the public header of `bytes` over `signed`, with the outermost
/// ephemeral key.
fn resign(bytes: &mut [u8], inputs: &[EncapsulationInput], signed: &[u8]) {
    let signature = inputs
        .last()
        .unwrap()
        .ephemeral_signing_key()
        .sign_payload(signed);
    bytes[SIGNATURE_OFFSET..PUBLIC_HEADER_ENCODED_SIZE].copy_from_slice(&signature.to_bytes());
}

/// Re-signs the public header of `bytes` as a sender does: over the private
/// header followed by the payload.
fn resign_over_private_part(bytes: &mut [u8], inputs: &[EncapsulationInput]) {
    let signed = bytes[PUBLIC_HEADER_ENCODED_SIZE..].to_vec();
    resign(bytes, inputs, &signed);
}

/// Decodes `bytes`, verifies their public header, and decapsulates them with
/// `key` under `verifier`.
fn decapsulate_wire<Verifier: ProofsVerifier>(
    bytes: &[u8],
    layers: u64,
    key: &X25519PrivateKey,
    verifier: &Verifier,
) -> Result<DecapsulationOutput, Error> {
    deserialize_encapsulated_message(bytes, &layout(layers))?
        .verify_public_header(&NeverFailingProofsVerifier)?
        .decapsulate(
            key,
            &RequiredProofOfSelectionVerificationInputs::default(),
            verifier,
        )
}

/// XORs `from ^ to` into `bytes` at `offset`. A blending header is encrypted
/// by XOR, so this turns the plaintext `from` into `to` without the key.
fn xor_replace(bytes: &mut [u8], offset: usize, from: &[u8], to: &[u8]) {
    for ((byte, from), to) in bytes[offset..].iter_mut().zip(from).zip(to) {
        *byte ^= from ^ to;
    }
}

#[test]
fn a_mixed_order_key_in_the_public_header_is_refused_at_relaying() {
    let (inputs, _) = generate_inputs(1);
    let mut bytes = wire(&inputs, 3);
    let (key, signature) = mixed_order_key_and_signature(&bytes[PUBLIC_HEADER_ENCODED_SIZE..]);
    bytes[..ED25519_PUBLIC_KEY_SIZE].copy_from_slice(key.as_bytes());
    bytes[SIGNATURE_OFFSET..PUBLIC_HEADER_ENCODED_SIZE].copy_from_slice(&signature.to_bytes());

    let message = deserialize_encapsulated_message(&bytes, &layout(3)).unwrap();
    assert!(matches!(
        message.clone().verify_header_signature(),
        Err(Error::SignatureVerificationFailed)
    ));
    assert!(matches!(
        message.verify_public_header(&NeverFailingProofsVerifier),
        Err(Error::SignatureVerificationFailed)
    ));
}

#[test]
fn a_mixed_order_key_in_a_blending_header_is_refused_at_decapsulation() {
    let (inputs, keys) = generate_inputs(2);
    let bytes = wire(&inputs, 3);
    // The first hop releases its blending header's key, proof of quota and
    // signature as the next public header, followed by the bytes that
    // signature covers.
    let Ok(DecapsulationOutput::Incompleted {
        remaining_encapsulated_message,
        ..
    }) = decapsulate_wire(&bytes, 3, &keys[1], &NeverFailingProofsVerifier)
    else {
        panic!("Expected the first hop to release the message");
    };
    let released = remaining_encapsulated_message.encode();
    let signed = &released[PUBLIC_HEADER_ENCODED_SIZE..];

    // The first blending header, with its key and signature replaced.
    let replace = |key: &Ed25519PublicKey, signature: &Ed25519Signature| {
        let mut bytes = bytes.clone();
        xor_replace(
            &mut bytes,
            PUBLIC_HEADER_ENCODED_SIZE,
            &released[..ED25519_PUBLIC_KEY_SIZE],
            key.as_bytes(),
        );
        xor_replace(
            &mut bytes,
            PUBLIC_HEADER_ENCODED_SIZE + SIGNATURE_OFFSET,
            &released[SIGNATURE_OFFSET..PUBLIC_HEADER_ENCODED_SIZE],
            &signature.to_bytes(),
        );
        resign_over_private_part(&mut bytes, &inputs);
        decapsulate_wire(&bytes, 3, &keys[1], &NeverFailingProofsVerifier)
    };

    let prime_order = UnsecuredEd25519Key::from_bytes(&[9; 32]);
    assert!(matches!(
        replace(&prime_order.public_key(), &prime_order.sign_payload(signed)),
        Ok(DecapsulationOutput::Incompleted { .. })
    ));
    let (mixed_order, signature) = mixed_order_key_and_signature(signed);
    assert!(matches!(
        replace(&mixed_order, &signature),
        Err(Error::SignatureVerificationFailed)
    ));
}

/// The offset of the last flag of the blending header at `position`, counted
/// from `1`.
const fn flag_offset(position: usize) -> usize {
    PUBLIC_HEADER_ENCODED_SIZE + position * BLENDING_HEADER_ENCODED_SIZE - 1
}

/// The offset of the payload in a message of `layers` blending headers.
const fn payload_offset(layers: usize) -> usize {
    PUBLIC_HEADER_ENCODED_SIZE + layers * BLENDING_HEADER_ENCODED_SIZE
}

#[test]
fn a_message_is_not_discarded_at_its_final_hop() {
    // A one-hop message is delivered at its final hop, with its payload. The
    // dummy fields are drawn afresh for every message, so it is checked for
    // many messages.
    for layers in [1, 3] {
        for _ in 0..64 {
            let (inputs, keys) = generate_inputs(1);
            let Ok(DecapsulationOutput::Completed {
                fully_decapsulated_message,
                ..
            }) = decapsulate_wire(
                &wire(&inputs, layers),
                layers as u64,
                &keys[0],
                &NeverFailingProofsVerifier,
            )
            else {
                panic!("A message of {layers} blending headers was lost at its final hop");
            };
            assert_eq!(
                fully_decapsulated_message.payload_type(),
                PayloadType::BlockProposal
            );
            assert_eq!(fully_decapsulated_message.payload_body(), b"hello");
        }
    }
}

#[test]
fn the_final_hop_does_not_verify_the_proof_of_quota_it_carries() {
    // One hop.
    let (inputs, keys) = generate_inputs(1);
    assert!(matches!(
        decapsulate_wire(
            &wire(&inputs, 3),
            3,
            &keys[0],
            &AlwaysFailingProofOfQuotaVerifier
        ),
        Ok(DecapsulationOutput::Completed { .. })
    ));

    // The last of two hops.
    let (inputs, keys) = generate_inputs(2);
    let Ok(DecapsulationOutput::Incompleted {
        remaining_encapsulated_message,
        ..
    }) = decapsulate_wire(&wire(&inputs, 3), 3, &keys[1], &NeverFailingProofsVerifier)
    else {
        panic!("Expected the first hop to release the message");
    };
    assert!(matches!(
        decapsulate_wire(
            &remaining_encapsulated_message.encode(),
            3,
            &keys[0],
            &AlwaysFailingProofOfQuotaVerifier,
        ),
        Ok(DecapsulationOutput::Completed { .. })
    ));
}

#[test]
fn an_intermediate_hop_verifies_the_proof_of_quota_of_its_blending_header() {
    let (inputs, keys) = generate_inputs(2);
    assert!(matches!(
        decapsulate_wire(
            &wire(&inputs, 3),
            3,
            &keys[1],
            &AlwaysFailingProofOfQuotaVerifier
        ),
        Err(Error::ProofOfQuotaVerificationFailed(_))
    ));
}

#[test]
fn the_signature_of_the_blending_header_is_verified_at_every_hop() {
    // Each tampering is followed by the sender re-signing the public header,
    // so that only the blending header's signature can refuse it.
    let tampered = |inputs: &[EncapsulationInput], offset: usize| {
        let mut bytes = wire(inputs, 3);
        bytes[offset] ^= 1;
        resign_over_private_part(&mut bytes, inputs);
        bytes
    };

    // The final hop, with the payload or a blending header other than the
    // first tampered with.
    let (inputs, keys) = generate_inputs(1);
    for offset in [
        payload_offset(3) + 10,
        flag_offset(2) - 7,
        flag_offset(3) - 7,
    ] {
        assert!(matches!(
            decapsulate_wire(
                &tampered(&inputs, offset),
                3,
                &keys[0],
                &NeverFailingProofsVerifier
            ),
            Err(Error::SignatureVerificationFailed)
        ));
    }

    // The first of two hops.
    let (inputs, keys) = generate_inputs(2);
    for offset in [payload_offset(3) + 10, flag_offset(3) - 7] {
        assert!(matches!(
            decapsulate_wire(
                &tampered(&inputs, offset),
                3,
                &keys[1],
                &NeverFailingProofsVerifier
            ),
            Err(Error::SignatureVerificationFailed)
        ));
    }
}

#[test]
fn a_public_header_signed_over_anything_but_the_private_header_and_the_payload_is_refused() {
    let (inputs, _) = generate_inputs(2);
    let bytes = wire(&inputs, 3);
    let private_header = bytes[PUBLIC_HEADER_ENCODED_SIZE..payload_offset(3)].to_vec();
    let payload = bytes[payload_offset(3)..].to_vec();

    let verifies = |signed: &[u8]| {
        let mut bytes = bytes.clone();
        resign(&mut bytes, &inputs, signed);
        let message = deserialize_encapsulated_message(&bytes, &layout(3)).unwrap();
        let signature = message.clone().verify_header_signature().is_ok();
        let public_header = message
            .verify_public_header(&NeverFailingProofsVerifier)
            .is_ok();
        assert_eq!(signature, public_header);
        signature
    };

    assert!(verifies(
        &[private_header.clone(), payload.clone()].concat()
    ));
    assert!(!verifies(&payload), "payload alone");
    assert!(!verifies(&private_header), "private header alone");
    assert!(
        !verifies(&[payload, private_header].concat()),
        "payload first"
    );
    assert!(!verifies(&bytes), "the whole message");
}

#[test]
fn a_last_flag_outside_zero_and_one_is_discarded() {
    let (inputs, keys) = generate_inputs(1);
    // The first blending header carries the flag 1. It is encrypted by XOR, so
    // XOR-ing `mask` into the ciphertext gives the flag `1 ^ mask`, which the
    // sender then signs.
    let with_flag = |mask: u8| {
        let mut bytes = wire(&inputs, 3);
        bytes[flag_offset(1)] ^= mask;
        resign_over_private_part(&mut bytes, &inputs);
        bytes
    };

    assert!(matches!(
        decapsulate_wire(&with_flag(0), 3, &keys[0], &NeverFailingProofsVerifier),
        Ok(DecapsulationOutput::Completed { .. })
    ));
    // Flag 0: not the last blending header, so its proof of quota is verified
    // and what remains is released.
    assert!(matches!(
        decapsulate_wire(&with_flag(1), 3, &keys[0], &NeverFailingProofsVerifier),
        Ok(DecapsulationOutput::Incompleted { .. })
    ));
    assert!(matches!(
        decapsulate_wire(
            &with_flag(1),
            3,
            &keys[0],
            &AlwaysFailingProofOfQuotaVerifier
        ),
        Err(Error::ProofOfQuotaVerificationFailed(_))
    ));
    for (mask, flag) in [(0x03, 2u8), (0x02, 3), (0x80, 0x81), (0xfe, 0xff)] {
        assert!(
            matches!(
                decapsulate_wire(&with_flag(mask), 3, &keys[0], &NeverFailingProofsVerifier),
                Err(Error::PrivateHeaderDeserializationFailed)
            ),
            "flag {flag} was not discarded"
        );
    }
}

#[test]
fn a_message_of_the_wrong_length_does_not_decode() {
    let (inputs, _) = generate_inputs(1);
    let bytes = wire(&inputs, 3);
    assert!(deserialize_encapsulated_message(&bytes, &layout(3)).is_ok());

    // One blending header short, signed as such by the sender.
    let mut short = [&bytes[..payload_offset(2)], &bytes[payload_offset(3)..]].concat();
    resign_over_private_part(&mut short, &inputs);
    assert!(deserialize_encapsulated_message(&short, &layout(3)).is_err());

    // A whole private header and no payload.
    let mut no_payload = bytes[..payload_offset(3)].to_vec();
    resign_over_private_part(&mut no_payload, &inputs);
    assert!(deserialize_encapsulated_message(&no_payload, &layout(3)).is_err());

    // A private header one byte short, one byte short overall, one byte long.
    assert!(deserialize_encapsulated_message(&bytes[..payload_offset(3) - 1], &layout(3)).is_err());
    assert!(deserialize_encapsulated_message(&bytes[..bytes.len() - 1], &layout(3)).is_err());
    let long = [&bytes[..], &[0]].concat();
    assert!(deserialize_encapsulated_message(&long, &layout(3)).is_err());
}

#[test]
fn the_dummy_proof_of_quota_is_drawn_afresh_with_its_key_nullifier_below_the_modulus() {
    // The BN254 scalar field modulus, little-endian.
    const MODULUS_LE: [u8; 32] = [
        0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43, 0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8, 0x33,
        0x28, 0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e,
        0x64, 0x30,
    ];
    const NULLIFIER: core::ops::Range<usize> =
        ED25519_PUBLIC_KEY_SIZE..ED25519_PUBLIC_KEY_SIZE + 32;
    const PROOF: core::ops::Range<usize> = NULLIFIER.end..SIGNATURE_OFFSET;

    // Setting the last flag to 0 makes the final hop release the innermost
    // blending header as a public header, which shows the dummy proof of
    // quota.
    let dummy_proof_of_quota = || {
        let (inputs, keys) = generate_inputs(1);
        let mut bytes = wire(&inputs, 3);
        bytes[flag_offset(1)] ^= 1;
        resign_over_private_part(&mut bytes, &inputs);
        let Ok(DecapsulationOutput::Incompleted {
            remaining_encapsulated_message,
            ..
        }) = decapsulate_wire(&bytes, 3, &keys[0], &NeverFailingProofsVerifier)
        else {
            panic!("Expected the innermost blending header to be released");
        };
        remaining_encapsulated_message.encode()[..SIGNATURE_OFFSET].to_vec()
    };

    let first = dummy_proof_of_quota();
    let second = dummy_proof_of_quota();
    assert_ne!(first[NULLIFIER], second[NULLIFIER]);
    assert_ne!(first[PROOF], second[PROOF]);

    let mut top_bytes = std::collections::BTreeSet::new();
    for _ in 0..400 {
        let nullifier = dummy_proof_of_quota()[NULLIFIER].to_vec();
        assert!(nullifier.iter().rev().lt(MODULUS_LE.iter().rev()));
        top_bytes.insert(nullifier[31]);
    }
    // The draw covers the field: its top byte takes most values up to 0x30.
    assert!(top_bytes.len() > 40, "{top_bytes:?}");
}

#[test]
fn the_reference_message_decapsulates_at_every_hop() {
    // Layer `i` (from `0`) of `three_layer_message` has the recipient key
    // `[1 + 3i; 32]`, so the hops use them from the outermost layer in.
    let recipient = |seed: u8| UnsecuredEd25519Key::from_bytes(&[seed; 32]).derive_x25519();
    let mut message =
        deserialize_encapsulated_message(&hex::decode(THREE_LAYER_MESSAGE).unwrap(), &layout(3))
            .unwrap()
            .verify_public_header(&NeverFailingProofsVerifier)
            .unwrap();
    for seed in [7, 4] {
        let Ok(DecapsulationOutput::Incompleted {
            remaining_encapsulated_message,
            ..
        }) = message.decapsulate(
            &recipient(seed),
            &RequiredProofOfSelectionVerificationInputs::default(),
            &NeverFailingProofsVerifier,
        )
        else {
            panic!("Expected the hop of key {seed} to release the message");
        };
        message = *remaining_encapsulated_message;
    }
    let Ok(DecapsulationOutput::Completed {
        fully_decapsulated_message,
        ..
    }) = message.decapsulate(
        &recipient(1),
        &RequiredProofOfSelectionVerificationInputs::default(),
        &NeverFailingProofsVerifier,
    )
    else {
        panic!("Expected the final hop to complete the message");
    };
    assert_eq!(
        fully_decapsulated_message.payload_type(),
        PayloadType::BlockProposal
    );
    assert_eq!(
        fully_decapsulated_message.payload_body(),
        [0xAA; PAYLOAD_BODY_SIZE as usize]
    );
}
