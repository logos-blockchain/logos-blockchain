use core::fmt::{self, Debug, Formatter};

use ed25519_dalek::{PUBLIC_KEY_LENGTH, SignatureError, VerifyingKey};
use lb_binary_codec::{bincode::BoundedSerializeOp, canonical::BinaryDecode};
use lb_utils::serde::{deserialize_bytes_array, serialize_bytes_array};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

use crate::keys::{Ed25519Signature, UnverifiedX25519PublicKey, ed25519::x25519::X25519PublicKey};

pub const KEY_SIZE: usize = PUBLIC_KEY_LENGTH;

/// An Ed25519 public key that has not been checked to be of prime order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, BinaryDecode)]
#[decode(try_from = "[u8; KEY_SIZE]")]
pub struct UnverifiedPublicKey(VerifyingKey);

impl Serialize for UnverifiedPublicKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_bytes_array::<KEY_SIZE, _>(self.0.to_bytes(), serializer)
    }
}

impl Debug for UnverifiedPublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex::encode(self.0.as_bytes()))
    }
}

impl<'de> Deserialize<'de> for UnverifiedPublicKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = deserialize_bytes_array::<KEY_SIZE, _>(deserializer)?;
        Ok(Self(VerifyingKey::from_bytes(&bytes).map_err(|_| {
            Error::custom("Invalid Ed25519 public key bytes.")
        })?))
    }
}

impl UnverifiedPublicKey {
    pub fn from_bytes(bytes: &[u8; KEY_SIZE]) -> Result<Self, SignatureError> {
        Ok(Self(VerifyingKey::from_bytes(bytes)?))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        self.0.as_bytes()
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; KEY_SIZE] {
        *self.as_bytes()
    }

    /// Verifies `signature` on `message` (Common Cryptographic Components,
    /// EdDSA): the key must be of prime order, and the signature must pass
    /// `verify_strict`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), SignatureError> {
        if !self.is_torsion_free() {
            return Err(SignatureError::new());
        }
        self.0.verify_strict(message, signature.as_inner())
    }

    /// Checks if the public key is weak (i.e., has small order).
    #[must_use]
    pub fn is_weak(&self) -> bool {
        self.0.is_weak()
    }

    /// Checks if the public key has no component of small order. A key is of
    /// prime order when it is torsion-free and not weak.
    #[must_use]
    pub fn is_torsion_free(&self) -> bool {
        self.0.to_edwards().is_torsion_free()
    }

    #[must_use]
    pub const fn into_inner(self) -> VerifyingKey {
        self.0
    }

    #[must_use]
    pub const fn as_inner(&self) -> &VerifyingKey {
        &self.0
    }

    #[must_use]
    pub fn derive_x25519(&self) -> UnverifiedX25519PublicKey {
        self.0.to_montgomery().to_bytes().into()
    }
}

impl BoundedSerializeOp for UnverifiedPublicKey {
    type Bytes = [u8; KEY_SIZE];
}

impl TryFrom<[u8; KEY_SIZE]> for UnverifiedPublicKey {
    type Error = SignatureError;

    fn try_from(bytes: [u8; KEY_SIZE]) -> Result<Self, Self::Error> {
        Self::from_bytes(&bytes)
    }
}

impl From<VerifyingKey> for UnverifiedPublicKey {
    fn from(value: VerifyingKey) -> Self {
        Self(value)
    }
}

impl From<UnverifiedPublicKey> for VerifyingKey {
    fn from(value: UnverifiedPublicKey) -> Self {
        value.0
    }
}

impl AsRef<[u8]> for UnverifiedPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, BinaryDecode)]
#[serde(try_from = "UnverifiedPublicKey")]
#[decode(try_from = "UnverifiedPublicKey")]
pub struct PublicKey(UnverifiedPublicKey);

#[derive(thiserror::Error, Debug)]
pub enum KeyError {
    #[error(transparent)]
    Signature(#[from] SignatureError),
    #[error("Small order Ed255109 public key.")]
    SmallOrder,
    #[error("Mixed order Ed25519 public key.")]
    MixedOrder,
}

impl TryFrom<UnverifiedPublicKey> for PublicKey {
    type Error = KeyError;

    fn try_from(value: UnverifiedPublicKey) -> Result<Self, Self::Error> {
        if value.is_weak() {
            return Err(KeyError::SmallOrder);
        }
        if !value.is_torsion_free() {
            return Err(KeyError::MixedOrder);
        }

        Ok(Self(value))
    }
}

impl TryFrom<VerifyingKey> for PublicKey {
    type Error = KeyError;

    fn try_from(value: VerifyingKey) -> Result<Self, Self::Error> {
        UnverifiedPublicKey::from(value).try_into()
    }
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8; KEY_SIZE]) -> Result<Self, KeyError> {
        Self::try_from(UnverifiedPublicKey::from_bytes(bytes)?)
    }

    /// The public key of a secret key, built without checking its order.
    ///
    /// The key is `[s]B`, where `s` is the clamped secret scalar: bits 0 to 2
    /// cleared and bit 254 set, so `s = 8a'` with `2^251 <= a' < 2^252 < l`.
    /// `B` is of order `l`, and `s` is not a multiple of `l`, so `[s]B` is of
    /// order `l`: not weak, and torsion-free.
    pub(super) fn from_secret_key_unchecked(key: VerifyingKey) -> Self {
        let key = UnverifiedPublicKey(key);
        debug_assert!(
            !key.is_weak() && key.is_torsion_free(),
            "the public key of a secret key is of prime order"
        );
        Self(key)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        self.0.as_bytes()
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; KEY_SIZE] {
        *self.0.as_bytes()
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), SignatureError> {
        // The key was checked to be of prime order when it was built.
        self.0.0.verify_strict(message, signature.as_inner())
    }

    #[must_use]
    pub const fn as_unverified(&self) -> &UnverifiedPublicKey {
        &self.0
    }

    #[must_use]
    pub const fn into_unverified(self) -> UnverifiedPublicKey {
        self.0
    }

    #[must_use]
    pub const fn into_inner(self) -> VerifyingKey {
        self.0.into_inner()
    }

    #[must_use]
    pub const fn as_inner(&self) -> &VerifyingKey {
        self.0.as_inner()
    }

    #[must_use]
    pub fn derive_x25519(&self) -> X25519PublicKey {
        // A X25519 public key derived from a non-weak Ed25519 public key is
        // never weak, i.e., it always derives a contributory shared
        // secret with any other key derived the same way.
        X25519PublicKey::from_x25519_public_key_unchecked(self.0.derive_x25519())
    }
}

impl BoundedSerializeOp for PublicKey {
    type Bytes = [u8; KEY_SIZE];
}

impl From<PublicKey> for VerifyingKey {
    fn from(value: PublicKey) -> Self {
        value.0.into()
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{
        Scalar,
        constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION},
    };
    use ed25519_dalek::{
        Sha512, VerifyingKey,
        hazmat::{ExpandedSecretKey, raw_sign},
    };
    use lb_binary_codec::{
        bincode::{BoundedSerializeOp as _, SerializeOp},
        canonical::{BinaryDecode as _, BinaryEncode as _},
    };

    use super::{KEY_SIZE, KeyError, PublicKey, UnverifiedPublicKey};
    use crate::keys::{Ed25519Key, Ed25519Signature, X25519PrivateKey};

    /// The canonical encodings of the eight points whose order divides the
    /// cofactor. Taken from the curve constants rather than written out, so the
    /// vectors cannot silently drift from what the curve actually defines.
    fn small_order_keys() -> [[u8; KEY_SIZE]; 8] {
        EIGHT_TORSION.map(|point| point.compress().to_bytes())
    }

    /// Guards the vectors above: if these were not small order, every rejection
    /// test below would pass vacuously.
    #[test]
    fn the_torsion_vectors_really_are_small_order() {
        for bytes in small_order_keys() {
            let key = UnverifiedPublicKey::from_bytes(&bytes)
                .expect("a torsion point is a well-formed curve point");
            assert!(key.as_inner().is_weak(), "{}", hex::encode(bytes));
        }
    }

    #[test]
    fn small_order_keys_are_rejected_on_every_route_in() {
        for bytes in small_order_keys() {
            let unverified = UnverifiedPublicKey::from_bytes(&bytes).unwrap();
            let hex = hex::encode(bytes);

            assert!(
                matches!(PublicKey::from_bytes(&bytes), Err(KeyError::SmallOrder)),
                "from_bytes accepted {hex}"
            );
            assert!(
                matches!(PublicKey::try_from(unverified), Err(KeyError::SmallOrder)),
                "TryFrom<UnverifiedPublicKey> accepted {hex}"
            );
            assert!(
                matches!(
                    PublicKey::try_from(VerifyingKey::from_bytes(&bytes).unwrap()),
                    Err(KeyError::SmallOrder)
                ),
                "TryFrom<VerifyingKey> accepted {hex}"
            );

            // Deserialization, in both the human-readable and the binary form.
            let json = serde_json::to_string(&unverified).unwrap();
            assert!(
                serde_json::from_str::<PublicKey>(&json).is_err(),
                "JSON deserialization accepted {hex}"
            );
            let encoded = unverified.encode();
            assert!(
                PublicKey::decode(&encoded, &()).is_err(),
                "binary decoding accepted {hex}"
            );
        }
    }

    /// The unverified type is the escape hatch, so it has to keep accepting
    /// what the checked one turns away -- the genesis placeholder is one of
    /// these points.
    #[test]
    fn the_unverified_key_still_accepts_them() {
        for bytes in small_order_keys() {
            let key = UnverifiedPublicKey::from_bytes(&bytes).unwrap();
            assert_eq!(key.to_bytes(), bytes);

            let json = serde_json::to_string(&key).unwrap();
            assert_eq!(
                serde_json::from_str::<UnverifiedPublicKey>(&json).unwrap(),
                key
            );
            let encoded = key.encode();
            let (rest, decoded) = UnverifiedPublicKey::decode(&encoded, &()).unwrap();
            assert_eq!(rest, b"");
            assert_eq!(decoded, key);
        }
    }

    /// Clamping forces every secret scalar to a multiple of the cofactor that
    /// stays below the group order, so a derived key always has full order.
    /// This is what lets `Ed25519Key::public_key` skip the check.
    #[test]
    fn keys_derived_from_a_secret_are_never_small_order() {
        for seed in 0..=u8::MAX {
            let derived = Ed25519Key::from_bytes(&[seed; 32]).public_key();
            assert!(!derived.as_inner().is_weak(), "seed {seed}");
            assert!(derived.as_unverified().is_torsion_free(), "seed {seed}");
            // ...and so the checked constructor agrees with the unchecked one.
            PublicKey::from_bytes(&derived.to_bytes())
                .unwrap_or_else(|error| panic!("seed {seed} was rejected: {error}"));
        }
    }

    /// `verify_strict` turns a small-order key down before it looks at the
    /// signature, which is why an accredited key of this shape leaves a channel
    /// unpostable instead of forgeable.
    #[test]
    fn a_small_order_key_verifies_nothing() {
        let signing_key = Ed25519Key::from_bytes(&[4; 32]);
        let message = b"logos";
        let genuine = signing_key.sign_payload(message);

        for bytes in small_order_keys() {
            let key = UnverifiedPublicKey::from_bytes(&bytes).unwrap();
            assert!(key.verify(message, &genuine).is_err());
            assert!(
                key.verify(message, &Ed25519Signature::from_bytes(&[0; _]))
                    .is_err()
            );
        }
    }

    /// The reason `derive_shared_key` can be infallible: a small-order
    /// key derives a Montgomery point that makes the exchange non-contributory,
    /// and a checked key cannot be one.
    #[test]
    fn only_a_checked_key_guarantees_a_contributory_exchange() {
        let secret = X25519PrivateKey::from([7u8; 32]);

        for bytes in small_order_keys() {
            let weak = UnverifiedPublicKey::from_bytes(&bytes).unwrap();
            assert!(
                secret
                    .try_derive_shared_key(&weak.derive_x25519())
                    .is_none(),
                "{} produced a contributory exchange",
                hex::encode(bytes)
            );
        }

        for seed in [0u8, 1, 42, 255] {
            let checked = Ed25519Key::from_bytes(&[seed; 32]).public_key();
            // Would panic if the exchange were non-contributory.
            drop(secret.derive_shared_key(&checked.derive_x25519()));
        }
    }

    /// The key of the secret `[7; 64]` plus the point of small order
    /// `torsion`, with a signature on `message` that `verify_strict` accepts.
    ///
    /// `verify_strict` accepts such a signature when the challenge scalar times
    /// `torsion` is the neutral element, so the nonce is ground until it is.
    fn mixed_order_key_and_signature(
        torsion: usize,
        message: &[u8],
    ) -> (UnverifiedPublicKey, Ed25519Signature) {
        let mut secret = ExpandedSecretKey::from_bytes(&[7; 64]);
        let point = ED25519_BASEPOINT_POINT * secret.scalar + EIGHT_TORSION[torsion];
        let key = VerifyingKey::from_bytes(&point.compress().to_bytes()).unwrap();
        for prefix in 0u32.. {
            secret.hash_prefix[..4].copy_from_slice(&prefix.to_le_bytes());
            let signature = raw_sign::<Sha512>(&secret, message, &key);
            if key.verify_strict(message, &signature).is_ok() {
                return (key.into(), signature.into());
            }
        }
        unreachable!("the challenge cancels the torsion for one nonce in eight on average")
    }

    /// The canonical encodings of seven keys of mixed order: a key of prime
    /// order plus each point of small order but the neutral one.
    fn mixed_order_keys() -> Vec<[u8; KEY_SIZE]> {
        let prime_order = Ed25519Key::from_bytes(&[3; 32]).public_key();
        EIGHT_TORSION[1..]
            .iter()
            .map(|torsion| {
                (prime_order.as_inner().to_edwards() + torsion)
                    .compress()
                    .to_bytes()
            })
            .collect()
    }

    /// The constructor for keys of a secret checks their order in debug builds.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "the public key of a secret key is of prime order")]
    fn the_unchecked_constructor_asserts_the_order_in_debug_builds() {
        let bytes = mixed_order_keys()[0];
        let _key = PublicKey::from_secret_key_unchecked(VerifyingKey::from_bytes(&bytes).unwrap());
    }

    /// The neutral element is torsion-free and weak: the assertion refuses it
    /// too.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "the public key of a secret key is of prime order")]
    fn the_unchecked_constructor_asserts_the_key_is_not_weak_in_debug_builds() {
        let neutral = EIGHT_TORSION[0].compress().to_bytes();
        let _key =
            PublicKey::from_secret_key_unchecked(VerifyingKey::from_bytes(&neutral).unwrap());
    }

    #[test]
    fn mixed_order_keys_are_rejected_on_every_route_in() {
        for bytes in mixed_order_keys() {
            let unverified = UnverifiedPublicKey::from_bytes(&bytes).unwrap();
            let hex = hex::encode(bytes);
            assert!(!unverified.is_weak(), "{hex} is of small order");
            assert!(!unverified.is_torsion_free(), "{hex} is torsion-free");

            assert!(
                matches!(PublicKey::from_bytes(&bytes), Err(KeyError::MixedOrder)),
                "from_bytes accepted {hex}"
            );
            assert!(
                matches!(PublicKey::try_from(unverified), Err(KeyError::MixedOrder)),
                "TryFrom<UnverifiedPublicKey> accepted {hex}"
            );
            assert!(
                matches!(
                    PublicKey::try_from(VerifyingKey::from_bytes(&bytes).unwrap()),
                    Err(KeyError::MixedOrder)
                ),
                "TryFrom<VerifyingKey> accepted {hex}"
            );
            let json = serde_json::to_string(&unverified).unwrap();
            assert!(
                serde_json::from_str::<PublicKey>(&json).is_err(),
                "JSON deserialization accepted {hex}"
            );
            assert!(
                PublicKey::decode(&unverified.encode(), &()).is_err(),
                "binary decoding accepted {hex}"
            );

            // The unverified type still decodes it.
            let encoded = unverified.encode();
            let (rest, decoded) = UnverifiedPublicKey::decode(&encoded, &()).unwrap();
            assert_eq!(rest, b"");
            assert_eq!(decoded.to_bytes(), bytes);
        }
    }

    #[test]
    fn a_mixed_order_key_verifies_nothing() {
        let message = b"logos";
        for torsion in 1..EIGHT_TORSION.len() {
            let (key, signature) = mixed_order_key_and_signature(torsion, message);
            // Only the key's order refuses the signature.
            assert!(
                key.as_inner()
                    .verify_strict(message, signature.as_inner())
                    .is_ok()
            );
            assert!(
                key.verify(message, &signature).is_err(),
                "torsion {torsion}"
            );
        }
    }

    /// The check refuses no key of prime order, whether or not it comes from a
    /// clamped secret.
    #[test]
    fn every_key_of_prime_order_is_accepted() {
        let multiples = (1u64..=64)
            .chain([u64::MAX])
            .map(|n| ED25519_BASEPOINT_POINT * Scalar::from(n))
            .chain([ED25519_BASEPOINT_POINT * -Scalar::ONE]);
        for point in multiples {
            let bytes = point.compress().to_bytes();
            let key = UnverifiedPublicKey::from_bytes(&bytes).unwrap();
            assert!(key.is_torsion_free(), "{}", hex::encode(bytes));
            PublicKey::from_bytes(&bytes)
                .unwrap_or_else(|error| panic!("{} was rejected: {error}", hex::encode(bytes)));
        }

        let signing_key = Ed25519Key::from_bytes(&[5; 32]);
        let signature = signing_key.sign_payload(b"logos");
        let key = signing_key.public_key();
        assert!(key.verify(b"logos", &signature).is_ok());
        assert!(key.as_unverified().verify(b"logos", &signature).is_ok());
    }

    /// A signature whose `R` is the neutral element and whose `S` is the
    /// challenge times the secret scalar satisfies the verification equation,
    /// and the non-strict `verify` of the library accepts it. Verification
    /// refuses an `R` of small order, so both key types refuse it.
    #[test]
    fn a_signature_with_a_small_order_r_is_refused() {
        use ed25519_dalek::{Digest as _, Verifier as _};

        let message = b"logos";
        let secret = ExpandedSecretKey::from_bytes(&[7; 64]);
        let key = VerifyingKey::from(&secret);
        let neutral = EIGHT_TORSION[0].compress().to_bytes();
        let challenge = Scalar::from_hash(
            Sha512::new()
                .chain_update(neutral)
                .chain_update(key.as_bytes())
                .chain_update(message),
        );
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&neutral);
        bytes[32..].copy_from_slice((challenge * secret.scalar).as_bytes());
        let signature = Ed25519Signature::from_bytes(&bytes);

        // Only the order of `R` refuses the signature.
        assert!(key.verify(message, signature.as_inner()).is_ok());
        let checked = PublicKey::try_from(key).unwrap();
        assert!(checked.verify(message, &signature).is_err());
        assert!(checked.as_unverified().verify(message, &signature).is_err());
    }

    #[test]
    fn public_key_has_exact_bincode_size() {
        let key = UnverifiedPublicKey::from_bytes(&[0x11; 32]).unwrap();
        let ordinary = <UnverifiedPublicKey as SerializeOp>::to_bytes(&key).unwrap();
        let bounded = key.to_bounded_bytes().unwrap();

        assert_eq!(ordinary.len(), 32);
        assert_eq!(bounded.as_ref(), ordinary.as_ref());
    }
}
