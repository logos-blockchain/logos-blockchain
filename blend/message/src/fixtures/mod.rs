use core::num::NonZeroUsize;

use lb_binary_codec::canonical::codec_fixtures;
use lb_blend_proofs::{
    quota::{PROOF_OF_QUOTA_SIZE, VerifiedProofOfQuota},
    selection::{PROOF_OF_SELECTION_SIZE, VerifiedProofOfSelection},
};
use lb_core::block::{BlockLimits, Proposal};
use lb_groth16::Fr;
use lb_key_management_system_keys::keys::{
    ED25519_PUBLIC_KEY_SIZE, ED25519_SIGNATURE_SIZE, Ed25519PublicKey, Ed25519Signature,
    UnsecuredEd25519Key,
};

use crate::{
    PaddedPayloadBody, PayloadType,
    encap::{
        encapsulated::{
            EncapsulatedBlendingHeader, EncapsulatedMessage, EncapsulatedPart, EncapsulatedPayload,
            EncapsulatedPrivateHeader,
        },
        validated::{
            EncapsulatedMessageWithVerifiedPublicHeader, EncapsulatedMessageWithVerifiedSignature,
        },
    },
    input::EncapsulationInput,
    message::{
        blending_header::BlendingHeader,
        payload::Payload,
        public_header::{PublicHeader, PublicHeaderWithVerifiedSignature, VerifiedPublicHeader},
    },
    reward::{BlendingToken, EpochRandomness},
};

// -- Payload ---------------------------------------------------------------

/// The payload body size of the fixtures: the largest block proposal of an era
/// under the limits below, which match the deployment templates.
/// It is currently `17_757` bytes.
const FIXTURE_PAYLOAD_BODY_SIZE: u16 = {
    let block_limits = BlockLimits {
        max_uncles: 4,
        max_transactions: 1024,
        max_transactions_size: 2 * 1024 * 1024,
    };
    let size = Proposal::max_encoded_size(block_limits);
    assert!(
        size <= u16::MAX as usize,
        "The largest proposal must fit a Blend payload."
    );
    #[expect(
        clippy::cast_possible_truncation,
        reason = "The assertion above bounds the size."
    )]
    {
        size as u16
    }
};

/// The layout of the fixture messages: three blending headers, and bodies of
/// [`FIXTURE_PAYLOAD_BODY_SIZE`].
///
/// One blending header fixes only the key streams of indices `0` and `1`.
/// Three fix every index a blending header takes.
#[cfg(test)]
const FIXTURE_LAYOUT: crate::encap::MessageLayout = crate::encap::MessageLayout {
    num_blend_layers: NonZeroUsize::new(3).unwrap(),
    payload_body_size: FIXTURE_PAYLOAD_BODY_SIZE,
};

/// Build a fixture body of exactly [`FIXTURE_PAYLOAD_BODY_SIZE`] bytes:
/// `prefix`, then `0xAA` to the end.
///
/// A shorter body would be padded out with random bytes, which no golden
/// fixture can pin. One that already fills the buffer leaves nothing to pad, so
/// the encoding is deterministic.
fn full_length_body(prefix: &[u8]) -> PaddedPayloadBody {
    let mut body = prefix.to_vec();
    body.resize(usize::from(FIXTURE_PAYLOAD_BODY_SIZE), 0xAA);
    PaddedPayloadBody::try_new(&body, FIXTURE_PAYLOAD_BODY_SIZE)
        .expect("body is exactly the body size")
}

codec_fixtures!(
    PayloadType,
    Self::Cover => "00",
    Self::BlockProposal => "01",
    Self::Transaction => "02"
);

codec_fixtures!(
    PaddedPayloadBody,
    context = FIXTURE_PAYLOAD_BODY_SIZE,
    full_length_body(&[1u8, 2, 3]) => include_str!("padded_payload_body.hex")
);

codec_fixtures!(
    Payload,
    context = FIXTURE_PAYLOAD_BODY_SIZE,
    Self::new(
        PayloadType::BlockProposal,
        full_length_body(&[4u8, 5, 6]),
    ) => include_str!("payload.hex")
);

codec_fixtures!(
    EncapsulatedPayload,
    context = FIXTURE_PAYLOAD_BODY_SIZE,
    Self::initialize(&Payload::new(
        PayloadType::BlockProposal,
        full_length_body(&[7u8, 8, 9]),
    )) => include_str!("encapsulated_payload.hex")
);

// -- Headers ---------------------------------------------------------------

codec_fixtures!(
    EncapsulatedPrivateHeader,
    context = NonZeroUsize::MIN,
    Self::try_initialize(
        &[EncapsulationInput::new(
            UnsecuredEd25519Key::from_bytes(&[1u8; 32]),
            &UnsecuredEd25519Key::from_bytes(&[2u8; 32]).public_key(),
            VerifiedProofOfQuota::from_bytes_unchecked([0u8; PROOF_OF_QUOTA_SIZE]),
            VerifiedProofOfSelection::from_bytes_unchecked([0u8; PROOF_OF_SELECTION_SIZE]),
        )], NonZeroUsize::MIN
    ).unwrap() => "4dae9924a82e556016ec8c8bdaed5c9a29f15a0416de425824af612aaca37d11dea380adda739239ab99e3e6f956a758bfb6a4ee0696fe1c51440e14eb187f18d83cb0ebec9110deb16dd5992b178558a2d3501e89114346ed0abb219bdcfd6c98d4930afa67d033bc1c88764fc821bd8ef23df822e34ac57bb6104c733d29ba4b06b93be7c9bbd3903fa67a3c082c1f1baf9e9601dd2508b5a0ea011abdff9dfccca8a9a3f9e5b7e39508e40e1c4672ce0f1911df0cfdcde1e40dc68a29dd62dda93d6eb0073cb1a5790697db3dfee897427383a047ae9dcd687efecc180ee172a390f0e098ea1e22f4a5adf7b77ccffcfade0b7907428e0c40aa29476b608e95688b8f24ea30631c099907359f978708ce5c7004cdd13ab3cc0c150178ebd1c7"
);

codec_fixtures!(
    EncapsulatedBlendingHeader,
    Self::initialize(&BlendingHeader::pseudo_random(&[1u8; 32])) => "60fc83e36a86f41f2aab9f027a459f11197167956e98ce4f058ce8b61770a33e428ccf9457b8e0ebcbb53306681ed551f6c9b5858a73bc4ab042267ec3dccb037d45d62adc3b96c7e9be0eaaec656122e540403466651d48b8831e62fd075d0ae9ed034c0f3c715f1f555f60eb52a81b85ba74615266daa42014ca92de139454222992c0a12b6b147c39a7d1eb012c0641abd10f22ad759ef4a4b0b31a067e70ea2bbb898937340b08e76c8fb9dffd2d52203ab0dd8cca727857f9bdc9bdbef60783c768b6466d420efcdad590337e06ce5e85fa534fa1891ded39b430fa62dd7ef62f6bb40dd20e075ba51983a912c51170ab2c4450b3884790a93cb0b2ff2f0a9ba3ee2a1bc09a93088331a1b6995dfde2904c4f61cbaf2e4f7f309ffafb1d00"
);

codec_fixtures!(
    BlendingHeader,
    Self {
        signing_pubkey: Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        proof_of_quota: VerifiedProofOfQuota::from_bytes_unchecked([2; PROOF_OF_QUOTA_SIZE])
            .into_inner(),
        signature: Ed25519Signature::from_bytes(&[3; ED25519_SIGNATURE_SIZE]),
        proof_of_selection: VerifiedProofOfSelection::from_bytes_unchecked(
            [4; PROOF_OF_SELECTION_SIZE],
        )
        .into_inner(),
        is_last: false,
    } => "01010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303040404040404040404040404040404040404040404040404040404040404040400"
);

/// The well-known bytes of a `PublicHeader` (the reconstructed signing key of
/// all `0x01`, a proof of quota of all `0x02`, and a signature of all `0x03`).
/// Shared by the `PublicHeader` fixture and the two verified wrappers, which
/// encode to the same bytes.
const PUBLIC_HEADER_HEX: &str = "01010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303";

codec_fixtures!(
    PublicHeader,
    Self::new(
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        &VerifiedProofOfQuota::from_bytes_unchecked([2; PROOF_OF_QUOTA_SIZE]).into_inner(),
        Ed25519Signature::from_bytes(&[3; ED25519_SIGNATURE_SIZE]),
    ) => PUBLIC_HEADER_HEX
);

codec_fixtures!(
    PublicHeaderWithVerifiedSignature,
    encode_only,
    Self::new(
        VerifiedProofOfQuota::from_bytes_unchecked([2; PROOF_OF_QUOTA_SIZE]).into_inner(),
        // A valid Ed25519 cannot be creates from an array of `2`s, so we use `1` here instead, and `2` for the PoQ above.
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        Ed25519Signature::from_bytes(&[3; ED25519_SIGNATURE_SIZE]),
    ) => PUBLIC_HEADER_HEX
);

codec_fixtures!(
    VerifiedPublicHeader,
    encode_only,
    Self::new(
        VerifiedProofOfQuota::from_bytes_unchecked([2; PROOF_OF_QUOTA_SIZE]),
        // A valid Ed25519 cannot be creates from an array of `2`s, so we use `1` here instead, and `2` for the PoQ above.
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        Ed25519Signature::from_bytes(&[3; ED25519_SIGNATURE_SIZE]),
    ) => PUBLIC_HEADER_HEX
);

// -- Encapsulated message --------------------------------------------------
//
// All three message types encode to the same bytes: a genuine, deterministic
// three-layer encapsulation built by [`wire_fixture_message`].
//
// The `.hex` files were built from the key stream rule of the Message
// Encapsulation specification by an implementation independent of this crate,
// taking the reconstructable blending headers as this crate builds them
// (`BlendingHeader::pseudo_random`). If they fail after a key stream change,
// fix the code: do not regenerate them from this crate's output, which accepts
// whatever the key stream code does.

/// Layer `i` (from `0`) has the recipient key `[1 + 3i; 32]`, the ephemeral
/// key `[2 + 3i; 32]`, the proof of quota `[0x11 + i; _]` and the proof of
/// selection `[0x21 + i; _]`. The outer sender has the key `[3; 32]` and the
/// proof of quota `[0x10; _]`.
///
/// Every proof has its own bytes, so moving one changes the encoding. Each
/// byte is below `0x30`, which keeps the key nullifiers and the selection
/// randomness below the BN254 modulus.
fn wire_fixture_message() -> EncapsulatedMessageWithVerifiedPublicHeader {
    let inputs = [0u8, 1, 2].map(|i| {
        EncapsulationInput::new(
            UnsecuredEd25519Key::from_bytes(&[2 + 3 * i; 32]),
            &UnsecuredEd25519Key::from_bytes(&[1 + 3 * i; 32]).public_key(),
            VerifiedProofOfQuota::from_bytes_unchecked([0x11 + i; PROOF_OF_QUOTA_SIZE]),
            VerifiedProofOfSelection::from_bytes_unchecked([0x21 + i; PROOF_OF_SELECTION_SIZE]),
        )
    });

    let payload_body = full_length_body(b"well-known blend message payload");

    let (part, signing_key, proof_of_quota) = inputs.iter().enumerate().fold(
        (
            EncapsulatedPart::try_initialize(
                &inputs,
                PayloadType::BlockProposal,
                payload_body,
                NonZeroUsize::new(inputs.len()).expect("inputs are non-empty"),
            )
            .expect("inputs are non-empty"),
            // Fixed stand-ins for `try_new`'s randomly-sampled outer-sender identity.
            UnsecuredEd25519Key::from_bytes(&[3u8; 32]),
            VerifiedProofOfQuota::from_bytes_unchecked([0x10; PROOF_OF_QUOTA_SIZE]),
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
}

codec_fixtures!(
    EncapsulatedMessage,
    decode_only,
    context = FIXTURE_LAYOUT,
    EncapsulatedMessage::from(wire_fixture_message())
        => include_str!("encapsulated_message.hex")
);

codec_fixtures!(
    EncapsulatedPart,
    context = FIXTURE_LAYOUT,
    EncapsulatedMessage::from(wire_fixture_message())
        .into_components()
        .1 => include_str!("encapsulated_part.hex")
);

codec_fixtures!(
    EncapsulatedMessageWithVerifiedSignature,
    encode_only,
    EncapsulatedMessageWithVerifiedSignature::from(wire_fixture_message())
        => include_str!("encapsulated_message.hex")
);

codec_fixtures!(
    EncapsulatedMessageWithVerifiedPublicHeader,
    encode_only,
    wire_fixture_message() => include_str!("encapsulated_message.hex")
);

// -- Rewards ---------------------------------------------------------------

// The reward lottery only hashes these encodings, so they have no decoder.
codec_fixtures!(
    BlendingToken,
    encode_only,
    Self::new(
        Ed25519PublicKey::from_bytes(&[1; ED25519_PUBLIC_KEY_SIZE]).unwrap(),
        VerifiedProofOfQuota::from_bytes_unchecked([2; PROOF_OF_QUOTA_SIZE]),
        VerifiedProofOfSelection::from_bytes_unchecked([3; PROOF_OF_SELECTION_SIZE]),
    ) => "0101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020303030303030303030303030303030303030303030303030303030303030303"
);

codec_fixtures!(
    EpochRandomness,
    encode_only,
    Self::from(Fr::from(0x0102_0304_0506_0708u64))
        => "0807060504030201000000000000000000000000000000000000000000000000"
);
