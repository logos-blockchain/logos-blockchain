use std::fmt;

use serde::{Deserialize, Serialize};

/// Wallet-local capability used to identify a reservation group.
///
/// The bytes serialize transparently as the previous byte-array
/// representation, but are intentionally omitted from debug output. A caller
/// can present this identifier to the issuing wallet to request release or
/// transfer; the wallet still checks the group's live ownership. Use it only
/// with that wallet, since another wallet cannot act on its reservation state.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReservationId([u8; 32]);

impl ReservationId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ReservationId {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl From<ReservationId> for [u8; 32] {
    fn from(id: ReservationId) -> Self {
        id.into_bytes()
    }
}

impl fmt::Debug for ReservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReservationId(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::ReservationId;

    #[test]
    fn reservation_id_serializes_as_its_existing_byte_array() {
        let id = ReservationId::from_bytes([0x5a; 32]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<ReservationId>(&json).unwrap(), id);
        assert_eq!(json, serde_json::to_string(&[0x5a; 32]).unwrap());
    }

    #[test]
    fn debug_output_redacts_reservation_capability() {
        let id = ReservationId::from_bytes([0xa7; 32]);
        let debug = format!("{id:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("a7"));
    }

    #[test]
    fn identifiers_compare_and_hash_by_their_bytes() {
        let first = ReservationId::from_bytes([1; 32]);
        let same = ReservationId::from_bytes([1; 32]);
        let other = ReservationId::from_bytes([2; 32]);
        assert_eq!(first, same);
        assert_ne!(first, other);
        assert_eq!(HashSet::from([first, same, other]).len(), 2);
    }
}
