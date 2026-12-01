pub mod errors;
pub mod secured_key;

mod ed25519;
mod zk;

use std::borrow::Cow;

use lb_key_management_system_macros::KmsEnumKey;
use serde::Deserialize;
use zeroize::ZeroizeOnDrop;

use crate::keys::secured_key::FromKeyEnum;
pub use crate::keys::{
    ed25519::{
        ED25519_PUBLIC_KEY_SIZE, ED25519_SECRET_KEY_SIZE, ED25519_SIGNATURE_SIZE, Ed25519Key,
        PublicKey as Ed25519PublicKey, SharedKey, Signature as Ed25519Signature,
        UnsecuredEd25519Key, UnverifiedPublicKey as UnverifiedEd25519PublicKey,
        UnverifiedX25519PublicKey, X25519PrivateKey,
    },
    zk::{
        PK0, PublicKey as ZkPublicKey, UnsecuredZkKey, ZkKey, ZkRawKey, ZkTransferPayload,
        kdf_public_key,
    },
};

/// Entity that gathers all keys provided by the KMS crate.
///
/// Works as a [`SecuredKey`] over [`Encoding`], delegating requests to the
/// appropriate key.
#[derive(Deserialize, ZeroizeOnDrop, PartialEq, Eq, Clone, Debug, KmsEnumKey)]
#[cfg_attr(feature = "unsafe", derive(serde::Serialize))]
pub enum Key {
    Ed25519(Ed25519Key),
    Zk(ZkKey),
    ZkRaw(ZkRawKey),
}

impl From<Ed25519Key> for Key {
    fn from(value: Ed25519Key) -> Self {
        Self::Ed25519(value)
    }
}

impl From<ZkKey> for Key {
    fn from(value: ZkKey) -> Self {
        Self::Zk(value)
    }
}

impl From<ZkRawKey> for Key {
    fn from(value: ZkRawKey) -> Self {
        Self::ZkRaw(value)
    }
}

impl FromKeyEnum<Key> for Ed25519Key {
    fn from_key_enum(key: &Key) -> Option<Cow<'_, Self>> {
        match key {
            Key::Ed25519(key) => Some(Cow::Borrowed(key)),
            _ => None,
        }
    }
}

impl FromKeyEnum<Key> for ZkKey {
    fn from_key_enum(key: &Key) -> Option<Cow<'_, Self>> {
        match key {
            Key::Zk(key) => Some(Cow::Borrowed(key)),
            _ => None,
        }
    }
}

impl FromKeyEnum<Key> for ZkRawKey {
    fn from_key_enum(key: &Key) -> Option<Cow<'_, Self>> {
        match key {
            Key::ZkRaw(key) => Some(Cow::Borrowed(key)),
            // A spending key can act as its nullifier key.
            Key::Zk(key) => Some(Cow::Owned(key.raw_key())),
            Key::Ed25519(_) => None,
        }
    }
}
