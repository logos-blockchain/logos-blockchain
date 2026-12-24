use std::ptr;

use lb_api_common::bodies::wallet::known_addresses::{
    KnownAddressKind as KnownAddressKindBody, KnownAddressResponseBody,
};
use lb_groth16::fr_to_bytes;

#[repr(C)]
pub struct KnownAddresses {
    /// When the list is empty this pointer is not null, but it points to
    /// nothing: check the length before reading through it.
    pub addresses: *mut *mut u8,
    pub len: usize,
}

impl Default for KnownAddresses {
    fn default() -> Self {
        Self {
            addresses: ptr::null_mut(),
            len: 0,
        }
    }
}

/// What a key of the wallet is for.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownAddressKind {
    /// A key from the node's settings.
    Account,
    /// A key that proof-of-work rewards are paid to.
    PowReward,
}

impl From<KnownAddressKindBody> for KnownAddressKind {
    fn from(kind: KnownAddressKindBody) -> Self {
        match kind {
            KnownAddressKindBody::Account => Self::Account,
            KnownAddressKindBody::PowReward => Self::PowReward,
        }
    }
}

/// A key the wallet holds, with what it is for.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownAddressLabeled {
    /// The public key, as 32 little-endian bytes.
    pub public_key: [u8; 32],
    pub kind: KnownAddressKind,
}

impl From<KnownAddressResponseBody> for KnownAddressLabeled {
    fn from(address: KnownAddressResponseBody) -> Self {
        Self {
            public_key: fr_to_bytes(address.public_key.as_fr()),
            kind: address.kind.into(),
        }
    }
}

#[repr(C)]
pub struct KnownAddressesLabeled {
    pub addresses: *mut KnownAddressLabeled,
    pub len: usize,
}

impl KnownAddressesLabeled {
    pub const fn zero() -> Self {
        Self {
            addresses: ptr::null_mut(),
            len: 0,
        }
    }
}

impl Default for KnownAddressesLabeled {
    fn default() -> Self {
        Self::zero()
    }
}

#[cfg(test)]
mod tests {
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::ZkPublicKey;

    use super::*;

    #[test]
    fn known_address_kind_maps_each_body_kind() {
        assert_eq!(
            KnownAddressKind::from(KnownAddressKindBody::Account),
            KnownAddressKind::Account
        );
        assert_eq!(
            KnownAddressKind::from(KnownAddressKindBody::PowReward),
            KnownAddressKind::PowReward
        );
    }

    #[test]
    fn known_address_labeled_holds_the_little_endian_key_and_its_kind() {
        let address = KnownAddressLabeled::from(KnownAddressResponseBody {
            public_key: ZkPublicKey::new(Fr::from(0x0102u64)),
            kind: KnownAddressKindBody::PowReward,
        });

        let mut public_key = [0u8; 32];
        public_key[0] = 0x02;
        public_key[1] = 0x01;
        assert_eq!(
            address,
            KnownAddressLabeled {
                public_key,
                kind: KnownAddressKind::PowReward,
            }
        );
    }
}
