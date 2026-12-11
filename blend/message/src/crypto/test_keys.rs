use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use ed25519_dalek::{
    Sha512, VerifyingKey,
    hazmat::{ExpandedSecretKey, raw_sign},
};
use lb_key_management_system_keys::keys::{Ed25519PublicKey, Ed25519Signature};

/// A public key of mixed order, the prime-order key of a fixed secret plus a
/// point of order 8, with a signature over `body` that `verify_strict`
/// accepts.
///
/// The verification equation holds for such a key only when the challenge
/// scalar cancels the torsion component, so the signature is ground by varying
/// the nonce prefix until it does.
#[must_use]
pub fn mixed_order_key_and_signature(body: &[u8]) -> (Ed25519PublicKey, Ed25519Signature) {
    let mut secret = ExpandedSecretKey::from_bytes(&[7; 64]);
    let point = ED25519_BASEPOINT_POINT * secret.scalar + EIGHT_TORSION[1];
    let verifying_key = VerifyingKey::from_bytes(&point.compress().to_bytes())
        .expect("A point plus torsion decompresses.");
    let public_key = Ed25519PublicKey::try_from(verifying_key)
        .expect("A mixed-order key is not of small order.");
    for prefix in 0u32.. {
        secret.hash_prefix[..4].copy_from_slice(&prefix.to_le_bytes());
        let signature = raw_sign::<Sha512>(&secret, body, &verifying_key);
        if verifying_key.verify_strict(body, &signature).is_ok() {
            return (public_key, signature.into());
        }
    }
    unreachable!("One prefix in eight on average gives an accepted signature.")
}
