use core::num::NonZeroUsize;

use educe::Educe;
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError, take};
use lb_blend_crypto::{
    ZkHash,
    cipher::{Cipher, Keystream},
    pseudo_random_sized_bytes, random_sized_bytes,
};
use lb_blend_proofs::{
    quota::{self, VerifiedProofOfQuota},
    selection::{self, VerifiedProofOfSelection, inputs::VerifyInputs},
};
use lb_key_management_system_keys::keys::{
    Ed25519PublicKey, Ed25519Signature, SharedKey, UnsecuredEd25519Key,
};
use lb_log_targets::blend;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_with::{DeserializeAs as _, serde_as};

use crate::{
    Error, PayloadType,
    crypto::{domains, key_ext::SharedKeyExt as _},
    encap::{
        MessageLayout, ProofsVerifier,
        decapsulated::{PartDecapsulationOutput, PrivateHeaderDecapsulationOutput},
        validated::{
            EncapsulatedMessageWithVerifiedPublicHeader, EncapsulatedMessageWithVerifiedSignature,
        },
    },
    input::EncapsulationInput,
    message::{
        BlendingHeader, Payload, PublicHeader,
        blending_header::BLENDING_HEADER_ENCODED_SIZE,
        payload::{PAYLOAD_HEADER_SIZE, PaddedPayloadBody, payload_encoded_size},
        public_header::{PublicHeaderWithVerifiedSignature, VerifiedPublicHeader},
    },
};

const LOG_TARGET: &str = blend::message::ROOT;

pub type MessageIdentifier = ZkHash;

/// An unverified encapsulated message that is received from a peer.
#[derive(Educe, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, BinaryDecode)]
// Encoding (and sending) of unverified messages should not be done outside of
// tests, so this impl is only available in tests.
#[cfg_attr(test, derive(BinaryEncode))]
#[educe(Debug)]
pub struct EncapsulatedMessage {
    /// A public header that is not encapsulated.
    public_header: PublicHeader,
    /// Encapsulated parts
    #[educe(Debug(ignore))] // too long
    #[context]
    encapsulated_part: EncapsulatedPart,
}

impl EncapsulatedMessage {
    #[must_use]
    pub const fn from_components(
        public_header: PublicHeader,
        encapsulated_part: EncapsulatedPart,
    ) -> Self {
        Self {
            public_header,
            encapsulated_part,
        }
    }

    /// Consume the message to return its components.
    #[must_use]
    pub fn into_components(self) -> (PublicHeader, EncapsulatedPart) {
        (self.public_header, self.encapsulated_part)
    }

    /// Verify the message public header signature.
    pub fn verify_header_signature(
        self,
    ) -> Result<EncapsulatedMessageWithVerifiedSignature, Error> {
        let public_header_with_verified_signature =
            self.public_header.verify_signature(&signing_body(
                &self.encapsulated_part.private_header,
                &self.encapsulated_part.payload,
            ))?;
        Ok(EncapsulatedMessageWithVerifiedSignature::from_components(
            public_header_with_verified_signature,
            self.encapsulated_part,
        ))
    }

    /// Verify the message public header.
    pub fn verify_public_header<Verifier>(
        self,
        verifier: &Verifier,
    ) -> Result<EncapsulatedMessageWithVerifiedPublicHeader, Error>
    where
        Verifier: ProofsVerifier,
    {
        // Verify signature according to the Blend spec: <https://lip.logos.co/blockchain/raw/blend-protocol.html#processing>.
        self.public_header.verify_signature(&signing_body(
            &self.encapsulated_part.private_header,
            &self.encapsulated_part.payload,
        ))?;
        let (signing_key, proof_of_quota, signature) = self.public_header.into_components();
        // Verify the Proof of Quota according to the Blend spec: <https://lip.logos.co/blockchain/raw/blend-protocol.html#processing>.
        let verified_proof_of_quota = verifier
            .verify_proof_of_quota(proof_of_quota, &signing_key)
            .map_err(|_| Error::ProofOfQuotaVerificationFailed(quota::Error::InvalidProof))?;
        let verified_public_header =
            VerifiedPublicHeader::new(verified_proof_of_quota, signing_key, signature);
        Ok(
            EncapsulatedMessageWithVerifiedPublicHeader::from_components(
                verified_public_header,
                self.encapsulated_part,
            ),
        )
    }

    #[must_use]
    pub const fn id(&self) -> MessageIdentifier {
        self.public_header.proof_of_quota().key_nullifier()
    }

    #[cfg(any(test, feature = "unsafe-test-functions"))]
    #[must_use]
    pub const fn public_header_mut(&mut self) -> &mut PublicHeader {
        &mut self.public_header
    }
}

/// Part of the message that should be encapsulated.
// TODO: Consider having `InitializedPart` that just finished the initialization step and doesn't
// have `decapsulate` method.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash, BinaryEncode)]
pub struct EncapsulatedPart {
    private_header: EncapsulatedPrivateHeader,
    payload: EncapsulatedPayload,
}

impl EncapsulatedPart {
    #[cfg(test)]
    #[must_use]
    pub fn new_unchecked(
        inputs: &[EncapsulationInput],
        payload_type: PayloadType,
        payload_body: PaddedPayloadBody,
        num_layers: NonZeroUsize,
    ) -> Self {
        Self {
            private_header: EncapsulatedPrivateHeader::new_unchecked(inputs, num_layers),
            payload: EncapsulatedPayload::initialize(&Payload::new(payload_type, payload_body)),
        }
    }

    /// Initializes the encapsulated part as preparation for actual
    /// encapsulations.
    ///
    /// `num_layers` is `ß_max`, the layer count every message on the wire
    /// carries regardless of how many times it is actually encapsulated.
    ///
    /// It returns an error if the slice of inputs is empty or holds more than
    /// `num_layers` inputs.
    pub(crate) fn try_initialize(
        inputs: &[EncapsulationInput],
        payload_type: PayloadType,
        payload_body: PaddedPayloadBody,
        num_layers: NonZeroUsize,
    ) -> Result<Self, Error> {
        Ok(Self {
            private_header: EncapsulatedPrivateHeader::try_initialize(inputs, num_layers)?,
            payload: EncapsulatedPayload::initialize(&Payload::new(payload_type, payload_body)),
        })
    }

    /// Add a layer of encapsulation.
    pub(crate) fn encapsulate(
        self,
        shared_key: &SharedKey,
        signing_key: &UnsecuredEd25519Key,
        proof_of_quota: &VerifiedProofOfQuota,
        proof_of_selection: VerifiedProofOfSelection,
        is_last: bool,
    ) -> Self {
        // Compute the signature of the current encapsulated part.
        let signature = self.sign(signing_key);

        // Encapsulate the private header.
        let private_header = self.private_header.encapsulate(
            shared_key,
            signing_key.public_key(),
            proof_of_quota,
            signature,
            proof_of_selection,
            is_last,
        );

        // Encapsulate the payload.
        let encapsulated_payload = self
            .payload
            .encapsulate(&mut shared_key.cipher(domains::PAYLOAD));

        Self {
            private_header,
            payload: encapsulated_payload,
        }
    }

    /// Decapsulate a layer.
    pub(super) fn decapsulate<Verifier>(
        self,
        key: &SharedKey,
        posel_verification_input: &VerifyInputs,
        verifier: &Verifier,
    ) -> Result<PartDecapsulationOutput, Error>
    where
        Verifier: ProofsVerifier,
    {
        match self
            .private_header
            .decapsulate(key, posel_verification_input, verifier)?
        {
            PrivateHeaderDecapsulationOutput::Incompleted {
                encapsulated_private_header,
                public_header,
                verified_proof_of_selection,
            } => {
                let decapsulated_payload =
                    self.payload.decapsulate(&mut key.cipher(domains::PAYLOAD));
                let public_header = verify_intermediate_reconstructed_public_header(
                    &public_header,
                    &encapsulated_private_header,
                    &decapsulated_payload,
                    verifier,
                )?;
                Ok(PartDecapsulationOutput::Incompleted {
                    encapsulated_part: Self {
                        private_header: encapsulated_private_header,
                        payload: decapsulated_payload,
                    },
                    public_header: Box::new(public_header),
                    verified_proof_of_selection,
                })
            }
            PrivateHeaderDecapsulationOutput::Completed {
                encapsulated_private_header,
                public_header,
                verified_proof_of_selection,
            } => {
                let decapsulated_payload =
                    self.payload.decapsulate(&mut key.cipher(domains::PAYLOAD));
                verify_last_reconstructed_public_header(
                    &public_header,
                    &encapsulated_private_header,
                    &decapsulated_payload,
                )?;
                Ok(PartDecapsulationOutput::Completed {
                    payload: decapsulated_payload.try_deserialize()?,
                    verified_proof_of_selection,
                })
            }
        }
    }

    /// Signs the encapsulated part using the provided key.
    pub(crate) fn sign(&self, key: &UnsecuredEd25519Key) -> Ed25519Signature {
        key.sign_payload(&signing_body(&self.private_header, &self.payload))
    }
}

impl BinaryDecode for EncapsulatedPart {
    type Context = MessageLayout;

    fn decode<'input>(
        input: &'input [u8],
        layout: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (input, private_header) =
            EncapsulatedPrivateHeader::decode(input, &layout.num_blend_layers)?;
        let (input, payload) = EncapsulatedPayload::decode(input, &layout.payload_body_size)?;
        Ok((
            input,
            Self {
                private_header,
                payload,
            },
        ))
    }
}

/// Verify the public header reconstructed when decapsulating all but the very
/// last private header.
///
/// Verification includes everything that is verified in
/// [`verify_last_reconstructed_public_header`], plus the `PoQ` of the
/// reconstructed header. The verified header is returned, so that processing
/// does not verify it again.
fn verify_intermediate_reconstructed_public_header<Verifier>(
    public_header: &PublicHeader,
    private_header: &EncapsulatedPrivateHeader,
    payload: &EncapsulatedPayload,
    verifier: &Verifier,
) -> Result<VerifiedPublicHeader, Error>
where
    Verifier: ProofsVerifier,
{
    let public_header =
        verify_last_reconstructed_public_header(public_header, private_header, payload)?;
    // Verify the proof of quota in the reconstructed public header
    tracing::trace!(target: LOG_TARGET, "Verifying proof of quota of intermediate reconstructed public header.");
    public_header.verify_proof_of_quota(verifier)
}

/// Verify the public header reconstructed when decapsulating the last private
/// header _only_.
///
/// Verification includes the signature over the private header and the
/// decapsulated payload, using the verification key included in the outer
/// public header.
fn verify_last_reconstructed_public_header(
    public_header: &PublicHeader,
    private_header: &EncapsulatedPrivateHeader,
    payload: &EncapsulatedPayload,
) -> Result<PublicHeaderWithVerifiedSignature, Error> {
    // Verify the signature in the reconstructed public header
    public_header.verify_signature(&signing_body(private_header, payload))
}

/// Returns the body that should be signed: the canonical encodings of the
/// private header and of the payload.
fn signing_body(
    private_header: &EncapsulatedPrivateHeader,
    payload: &EncapsulatedPayload,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(
        private_header
            .encoded_length()
            .checked_add(payload.encoded_length())
            .unwrap(),
    );
    private_header.encode_into(&mut body);
    payload.encode_into(&mut body);
    body
}

/// An encapsulated private header, which is a set of encapsulated blending
/// headers.
// TODO: Consider having `InitializedPrivateHeader`
// that just finished the initialization step and doesn't have `decapsulate` method.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub(crate) struct EncapsulatedPrivateHeader(Box<[EncapsulatedBlendingHeader]>);

impl EncapsulatedPrivateHeader {
    #[cfg(test)]
    pub fn new_unchecked(inputs: &[EncapsulationInput], num_layers: NonZeroUsize) -> Self {
        Self::from_inputs(inputs, num_layers)
    }

    /// Initializes the private header as preparation for actual encapsulations.
    ///
    /// It returns an error if the slice of inputs is empty or holds more than
    /// `num_layers` inputs.
    pub(crate) fn try_initialize(
        inputs: &[EncapsulationInput],
        num_layers: NonZeroUsize,
    ) -> Result<Self, Error> {
        if inputs.is_empty() {
            return Err(Error::EmptyEncapsulationInputs);
        }
        if inputs.len() > num_layers.get() {
            return Err(Error::EncapsulationCountExceeded);
        }

        Ok(Self::from_inputs(inputs, num_layers))
    }

    // Randomize the private header, then fill the last `inputs.len()` blending
    // headers in the reconstructable way, so that the corresponding signatures
    // can be verified later. Plus, encapsulate those last `inputs.len()`
    // headers.
    //
    // The private header always holds `num_layers` (`ß_max`) blending headers,
    // however many times the message is actually encapsulated. When the sender
    // encapsulates fewer times, the leading `ß_max - inputs.len()` headers are
    // filled with non-reconstructable random bytes, so the encapsulation count
    // leaks neither through the message size (constant) nor through the header
    // contents. This follows steps 2-4 of the Message Initialization section of
    // the spec: <https://github.com/logos-co/logos-lips/blob/master/docs/blockchain/raw/message-encapsulation.md>.
    //
    // Blending headers are indexed from `0`, so index `x` is the spec's
    // position `x + 1`. The blending header that layer `i` (from `0`) removes
    // sits at index `ß_max - i - 1`. Each earlier layer `j < i` encrypts it at
    // index `ß_max - i + j`, the index it occupies at that layer, and layer `i`
    // reconstructs it at index `ß_max`. Pre-encrypting it with those same key
    // streams cancels them.
    //
    // Example: for `num_layers` 3 and 2 inputs,
    // BlendingHeaders[0]: RANDOM
    // BlendingHeaders[1]: RND(inputs[1]) ^ s_3(inputs[1]) ^ s_2(inputs[0])
    // BlendingHeaders[2]: RND(inputs[0]) ^ s_3(inputs[0])
    //
    // Notation:
    // - RANDOM: Pseudo-random bytes generated from fresh entropy,
    //   reconstructable by nobody
    // - RND(seed): Pseudo-random bytes generated from `seed` with the
    //   `INITIALIZATION` DST
    // - s_x(key): The key stream of index `x` under `key` ([`HeaderKeystream`])
    fn from_inputs(inputs: &[EncapsulationInput], num_layers: NonZeroUsize) -> Self {
        let num_layers = num_layers.get();
        // `headers[i]` is the blending header that layer `i` reconstructs.
        let mut headers = inputs
            .iter()
            .map(|input| {
                EncapsulatedBlendingHeader::initialize(&BlendingHeader::pseudo_random(
                    input.ephemeral_encryption_key().as_slice(),
                ))
            })
            .collect::<Vec<_>>();
        // Each layer's key stream is drawn from its own input, and applied to
        // the blending header it reconstructs and to those of every later
        // layer.
        for (input_index, input) in inputs.iter().enumerate() {
            let keystream = HeaderKeystream::new(input.ephemeral_encryption_key(), num_layers);
            headers[input_index].encapsulate(&keystream, num_layers);
            for (remaining_header_index, remaining_header) in
                headers.iter_mut().enumerate().skip(input_index + 1)
            {
                remaining_header.encapsulate(
                    &keystream,
                    num_layers - remaining_header_index + input_index,
                );
            }
        }
        let unused_layers = num_layers.saturating_sub(inputs.len());
        Self(
            core::iter::repeat_with(EncapsulatedBlendingHeader::random)
                .take(unused_layers)
                .chain(headers.into_iter().rev())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        )
    }

    /// Encapsulates the private header.
    // TODO: Use two different types for encapsulated and unencapsulated
    // blending headers?
    fn encapsulate(
        mut self,
        shared_key: &SharedKey,
        signing_pubkey: Ed25519PublicKey,
        proof_of_quota: &VerifiedProofOfQuota,
        signature: Ed25519Signature,
        proof_of_selection: VerifiedProofOfSelection,
        is_last: bool,
    ) -> Self {
        // Shift blending headers by one rightward.
        self.shift_right();

        // Replace the first blending header with the new one.
        // We don't distinguish between locally-generated (valid)
        // `BlendingHeader`s and received (unverified) ones, so we use regular
        // `PoQ` and `PoSel` instead of their verified counterparts.
        self.replace_first(EncapsulatedBlendingHeader::initialize(&BlendingHeader {
            signing_pubkey,
            proof_of_quota: *proof_of_quota.as_ref(),
            signature,
            proof_of_selection: *proof_of_selection.as_ref(),
            is_last,
        }));

        // Encrypt each blending header with the key stream of its index.
        let keystream = HeaderKeystream::new(shared_key, self.0.len());
        for (index, header) in self.0.iter_mut().enumerate() {
            header.encapsulate(&keystream, index);
        }

        self
    }

    fn decapsulate<Verifier>(
        mut self,
        key: &SharedKey,
        posel_verification_input: &VerifyInputs,
        verifier: &Verifier,
    ) -> Result<PrivateHeaderDecapsulationOutput, Error>
    where
        Verifier: ProofsVerifier,
    {
        // We call a bunch of `.expect()`s in the following code, so we need to
        // check we are dealing with a message with at least one layer.
        if self.0.is_empty() {
            return Err(Error::EmptyEncapsulationInputs);
        }

        // Decrypt each blending header with the key stream of its index.
        let num_layers = self.0.len();
        let keystream = HeaderKeystream::new(key, num_layers);
        for (index, header) in self.0.iter_mut().enumerate() {
            header.decapsulate(&keystream, index);
        }

        // Check if the first blending header which was correctly decrypted
        // by verifying the decrypted proof of selection.
        // If the `private_key` is not correct, the proof of selection is
        // badly decrypted and verification will fail.
        let BlendingHeader {
            is_last,
            proof_of_quota,
            proof_of_selection,
            signature,
            signing_pubkey,
        } = self.first().try_deserialize()?;
        // Verify PoSel according to the Blend spec: <https://lip.logos.co/blockchain/raw/blend-protocol.html#processing>.
        let verified_proof_of_selection = verifier
            .verify_proof_of_selection(proof_of_selection, posel_verification_input)
            .map_err(|_| {
                Error::ProofOfSelectionVerificationFailed(selection::Error::Verification)
            })?;

        // Build a new public header with the values in the first blending
        // header.
        let public_header = PublicHeader::new(signing_pubkey, &proof_of_quota, signature);

        // Shift blending headers one leftward.
        self.shift_left();

        // Reconstruct the last blending header, and encrypt it with the key
        // stream of index `ß_max`, which no blending header of the private
        // header uses.
        let mut last_blending_header =
            EncapsulatedBlendingHeader::initialize(&BlendingHeader::pseudo_random(key.as_slice()));
        last_blending_header.encapsulate(&keystream, num_layers);
        self.replace_last(last_blending_header);

        if is_last {
            Ok(PrivateHeaderDecapsulationOutput::Completed {
                encapsulated_private_header: self,
                public_header,
                verified_proof_of_selection,
            })
        } else {
            Ok(PrivateHeaderDecapsulationOutput::Incompleted {
                encapsulated_private_header: self,
                public_header,
                verified_proof_of_selection,
            })
        }
    }

    fn shift_right(&mut self) {
        self.0.rotate_right(1);
    }

    fn shift_left(&mut self) {
        self.0.rotate_left(1);
    }

    fn first(&self) -> &EncapsulatedBlendingHeader {
        self.0
            .first()
            .expect("Private header always has at least one blending header.")
    }

    fn replace_first(&mut self, header: EncapsulatedBlendingHeader) {
        *self
            .0
            .first_mut()
            .expect("Private header always has at least one blending header.") = header;
    }

    fn replace_last(&mut self, header: EncapsulatedBlendingHeader) {
        *self
            .0
            .last_mut()
            .expect("Private header always has at least one blending header.") = header;
    }
}

impl BinaryEncode for EncapsulatedPrivateHeader {
    fn encoded_length(&self) -> usize {
        self.0.iter().map(BinaryEncode::encoded_length).sum()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        for layer in &self.0 {
            layer.encode_into(out);
        }
    }
}

impl BinaryDecode for EncapsulatedPrivateHeader {
    type Context = NonZeroUsize;

    fn decode<'input>(
        mut input: &'input [u8],
        context: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let mut layers = Vec::with_capacity(context.get());
        for _ in 0..context.get() {
            let (remaining, layer) = EncapsulatedBlendingHeader::decode(input, &())?;
            layers.push(layer);
            input = remaining;
        }
        Ok((input, Self(layers.into_boxed_slice())))
    }
}

/// A blending header encapsulated zero or more times.
///
/// Always exactly [`BLENDING_HEADER_ENCODED_SIZE`] bytes (the cipher is
/// length-preserving), so it is a fixed-size array — stored inline, so a whole
/// [`EncapsulatedPrivateHeader`] is one contiguous allocation.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub(crate) struct EncapsulatedBlendingHeader(
    #[serde_as(as = "serde_with::Bytes")] [u8; BLENDING_HEADER_ENCODED_SIZE],
);

impl EncapsulatedBlendingHeader {
    /// Build a [`EncapsulatedBlendingHeader`] by serializing a
    /// [`BlendingHeader`] without any encapsulation.
    pub(crate) fn initialize(header: &BlendingHeader) -> Self {
        let mut bytes = Vec::with_capacity(BLENDING_HEADER_ENCODED_SIZE);
        header.encode_into(&mut bytes);
        Self(
            bytes
                .try_into()
                .expect("A BlendingHeader always encodes to BLENDING_HEADER_ENCODED_SIZE bytes."),
        )
    }

    /// Build a filler [`EncapsulatedBlendingHeader`] out of fresh entropy.
    ///
    /// Used for the `ß_max - h` layers of a message that is encapsulated fewer
    /// than `ß_max` times. Unlike the reconstructable filler of the last `h`
    /// layers, these bytes are derived from local entropy rather than from a
    /// shared key, so no party — not even the sender, after the fact — can
    /// reproduce them. They are never decrypted into a [`BlendingHeader`], they
    /// only ride along so that the layer count is not observable.
    fn random() -> Self {
        Self(pseudo_random_sized_bytes::<BLENDING_HEADER_ENCODED_SIZE>(
            domains::RANDOM_FILLER_HEADER,
            &random_sized_bytes::<32>(),
        ))
    }

    /// Try to deserialize into a [`BlendingHeader`].
    /// If there is no encapsulation left, and if the bytes are valid,
    /// the deserialization will succeed.
    fn try_deserialize(&self) -> Result<BlendingHeader, Error> {
        let (_remaining, header) = BlendingHeader::decode(&self.0, &())
            .map_err(|_| Error::PrivateHeaderDeserializationFailed)?;
        Ok(header)
    }

    /// Add a layer of encapsulation, with the key stream of the index the
    /// blending header occupies.
    fn encapsulate(&mut self, keystream: &HeaderKeystream, index: usize) {
        keystream.apply(index, &mut self.0[..]);
    }

    /// Remove a layer of encapsulation, with the key stream of the index the
    /// blending header occupies.
    fn decapsulate(&mut self, keystream: &HeaderKeystream, index: usize) {
        self.encapsulate(keystream, index); // encryption and decryption are symmetric.
    }
}

/// One layer's key stream over the private header: `ß_max + 1` blending
/// headers long, sliced by index from `0`. Index `x` is the spec's position
/// `x + 1`. Indices `0..ß_max` encrypt the private header, and index `ß_max`
/// encrypts the blending header reconstructed during decapsulation.
struct HeaderKeystream(Keystream);

impl HeaderKeystream {
    fn new(shared_key: &SharedKey, num_layers: usize) -> Self {
        Self(
            shared_key
                .cipher(domains::HEADER)
                .keystream((num_layers + 1) * BLENDING_HEADER_ENCODED_SIZE),
        )
    }

    /// Encrypts or decrypts a blending header with the key stream of `index`.
    fn apply(&self, index: usize, blending_header: &mut [u8]) {
        self.0
            .apply_at(index * BLENDING_HEADER_ENCODED_SIZE, blending_header);
    }
}

// The encapsulated leaves already hold their raw ciphered bytes, so encoding is
// the identity and decoding takes a fixed-size slice of the layer/payload size.
// No length checks: the network-side size gate guarantees the input is large
// enough (`split_at`/`try_into` therefore never fail).
impl BinaryEncode for EncapsulatedBlendingHeader {
    fn encoded_length(&self) -> usize {
        BLENDING_HEADER_ENCODED_SIZE
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl BinaryDecode for EncapsulatedBlendingHeader {
    type Context = ();

    fn decode<'input>(
        input: &'input [u8],
        (): &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (bytes, remaining) = take::<Self>(input, BLENDING_HEADER_ENCODED_SIZE)?;
        Ok((
            remaining,
            Self(bytes.try_into().expect("Take guarantees the length")),
        ))
    }
}

/// A payload encapsulated zero or more times.
///
/// Always exactly the bytes of the [`Payload`] it was initialized from (the
/// cipher is length-preserving), [`payload_encoded_size`] of its body size;
/// boxed because a body is padded to the largest block proposal of its era
/// and must not be stored inline in
/// [`EncapsulatedPart`]/[`EncapsulatedMessage`].
#[serde_as]
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Hash)]
pub(crate) struct EncapsulatedPayload(#[serde_as(as = "serde_with::Bytes")] Box<[u8]>);

impl EncapsulatedPayload {
    /// Build a [`EncapsulatedPayload`] by serializing a [`Payload`]
    /// without any encapsulation.
    pub(crate) fn initialize(payload: &Payload) -> Self {
        Self(payload.encode())
    }

    /// The size the body of the payload is padded to.
    fn body_size(&self) -> u16 {
        u16::try_from(self.0.len().strict_sub(PAYLOAD_HEADER_SIZE))
            .expect("An encapsulated payload holds the bytes of a payload.")
    }

    /// Try to deserialize into a [`Payload`].
    /// If there is no encapsulation left, and if the bytes are valid,
    /// the deserialization will succeed.
    fn try_deserialize(&self) -> Result<Payload, Error> {
        let (_remaining, payload) = Payload::decode(&self.0, &self.body_size())
            .map_err(|_| Error::PayloadDeserializationFailed)?;
        Ok(payload)
    }

    /// Add a layer of encapsulation.
    fn encapsulate(mut self, cipher: &mut Cipher) -> Self {
        cipher.encrypt(&mut self.0[..]);
        self
    }

    /// Remove a layer of encapsulation.
    fn decapsulate(mut self, cipher: &mut Cipher) -> Self {
        cipher.decrypt(&mut self.0[..]);
        self
    }
}

// Serde reads are trusted (the node's own recovery state): the payload keeps
// the size it was stored with, as long as it holds the bytes of a payload.
impl<'de> Deserialize<'de> for EncapsulatedPayload {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes: Box<[u8]> = serde_with::Bytes::deserialize_as(deserializer)?;
        if !(PAYLOAD_HEADER_SIZE..=payload_encoded_size(u16::MAX)).contains(&bytes.len()) {
            return Err(D::Error::custom(Error::PayloadDeserializationFailed));
        }

        Ok(Self(bytes))
    }
}

impl BinaryEncode for EncapsulatedPayload {
    fn encoded_length(&self) -> usize {
        self.0.len()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0[..]);
    }
}

impl BinaryDecode for EncapsulatedPayload {
    /// The size the body of the payload is padded to.
    type Context = u16;

    fn decode<'input>(
        input: &'input [u8],
        body_size: &Self::Context,
    ) -> Result<(&'input [u8], Self), DecodeError> {
        let (bytes, remaining) = take::<Self>(input, payload_encoded_size(*body_size))?;
        Ok((remaining, Self(bytes.into())))
    }
}

#[cfg(test)]
mod tests {
    use lb_key_management_system_keys::keys::UnsecuredEd25519Key;

    use super::{BLENDING_HEADER_ENCODED_SIZE, HeaderKeystream};

    /// The key stream of index `3` (the spec's position `4`) for `ß_max = 3`,
    /// bytes `[867, 1156)` of the stream, under the shared key of the sender
    /// key `[1; 32]` and the recipient key `[2; 32]`, computed independently
    /// from the spec.
    const REFERENCE_INDEX_3: &str = "5e1c463a22c57f2de58c582ccf7803fca0329ea69f50ad2a929da5fa6527ae65e11de89e17e308fcb72ce6335e26a6bc7508e35035b65e63f8b3b63e3ade84c9c716b6331b621e799ab06a52c69b940ea15df3cb25ec7316c1a3a6ccadab5d2707613567897208dd60df7d04dda56fd05b56df2c7ecb8192218f4b5eed2fa48e22a8caae7b37fb622e81330d74c84e3d9aae877e149f7bda9ddc989dfdffaaabb0ecb27a9cd4b678919c3291fec2223de5164b63f928d314367099d000b6d4830f1625097dc8ce63bb5cb7c76698af5187c36a3a90fe8f2862088b7a0477805824dce79861dc29964469051ed31bfce822b63903666423b1aab1f2a9b582d70e8599158915325f28c7a45caa8df2e9fb8d019d672be7873f31bc380181efd866b3";

    #[test]
    fn header_keystream_index_matches_reference() {
        let shared_key = UnsecuredEd25519Key::from_bytes(&[1; 32])
            .derive_x25519()
            .derive_shared_key(
                &UnsecuredEd25519Key::from_bytes(&[2; 32])
                    .public_key()
                    .derive_x25519(),
            );
        assert_eq!(
            hex::encode({
                let mut zeros = [0u8; BLENDING_HEADER_ENCODED_SIZE];
                HeaderKeystream::new(&shared_key, 3).apply(3, &mut zeros);
                zeros
            }),
            REFERENCE_INDEX_3
        );
    }
}
