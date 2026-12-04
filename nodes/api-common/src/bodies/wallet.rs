pub mod balance {
    use std::collections::{HashMap, HashSet};

    use axum::{
        http::StatusCode,
        response::{IntoResponse, Response},
    };
    use lb_core::{
        header::HeaderId,
        mantle::{Value, notes::NoteCommitment},
    };
    use lb_key_management_system_keys::keys::ZkPublicKey;
    use lb_log_targets::api;
    use serde::{Deserialize, Serialize};
    use tracing::error;

    const LOG_TARGET: &str = api::http::wallet::BALANCE;

    #[derive(Serialize, Deserialize)]
    pub struct WalletBalanceResponseBody {
        pub tip: HeaderId,
        pub balance: Value,
        pub notes: HashMap<NoteCommitment, Value>,
        /// The ones of `notes` younger than the root a spend from `tip` names,
        /// which no spend can use yet. They count in `balance`. A note reserved
        /// for an in-flight transaction is not listed.
        pub pending_notes: HashSet<NoteCommitment>,
        pub address: ZkPublicKey,
    }

    impl IntoResponse for WalletBalanceResponseBody {
        fn into_response(self) -> Response {
            let json = serde_json::to_string(&self).unwrap_or_else(|e| {
                error!(
                    target: LOG_TARGET,
                    "WalletBalanceResponseBody serialization error: {e}"
                );
                // We panic here because this should never happen, and if it
                // does, it's a critical error that we want to
                // be immediately visible during development and
                // testing.
                panic!("WalletBalanceResponseBody serialization failed: {e}")
            });

            (StatusCode::OK, json).into_response()
        }
    }
}

pub mod aged_notes {
    use axum::{
        http::StatusCode,
        response::{IntoResponse, Response},
    };
    use lb_core::{
        header::HeaderId,
        mantle::{Value, note_set::NoteSetIndex, notes::NoteCommitment},
    };
    use lb_key_management_system_keys::keys::ZkPublicKey;
    use lb_log_targets::api;
    use serde::{Deserialize, Serialize};
    use tracing::error;

    const LOG_TARGET: &str = api::http::wallet::AGED_NOTES;

    /// One wallet-owned note old enough to take part in the leadership
    /// lottery.
    #[derive(Serialize, Deserialize)]
    pub struct LeaderAgedNoteResponseBody {
        pub commitment: NoteCommitment,
        /// The note set holding the note.
        pub note_set: NoteSetIndex,
        pub value: Value,
        /// The wallet address holding the note.
        pub public_key: ZkPublicKey,
    }

    /// The wallet's UTXOs that are eligible to lead at `tip`.
    ///
    /// A note is eligible when it is present in the epoch's aged UTXO
    /// snapshot — the same stake distribution the leadership proof is built
    /// against — and its public key is one the wallet holds a key for. An
    /// empty `notes` means this node cannot win a slot at `tip`: either it
    /// owns no notes, or none of them have aged into the current epoch's
    /// snapshot yet.
    #[derive(Serialize, Deserialize)]
    pub struct LeaderAgedNotesResponseBody {
        pub tip: HeaderId,
        pub notes: Vec<LeaderAgedNoteResponseBody>,
        /// Number of eligible notes. `notes.len()`, repeated so a caller can
        /// answer "am I eligible?" without walking the list.
        pub count: usize,
        /// Total value staked across `notes`, saturating.
        pub total_value: Value,
    }

    impl IntoResponse for LeaderAgedNotesResponseBody {
        fn into_response(self) -> Response {
            let json = serde_json::to_string(&self).unwrap_or_else(|e| {
                error!(
                    target: LOG_TARGET,
                    "LeaderAgedNotesResponseBody serialization failed: {e}"
                );
                // We panic here because this should never happen, and if it
                // does, it's a critical error that we want to
                // be immediately visible during development and
                // testing.
                panic!("LeaderAgedNotesResponseBody serialization failed: {e}")
            });

            (StatusCode::OK, json).into_response()
        }
    }
}

pub mod transfer_funds {
    use lb_core::{
        header::HeaderId,
        mantle::{
            Note, SignedOps, TxHash, Value,
            ledger::verification_mode::StandardMode,
            transactions::{ReservationId, states::Unverified},
        },
    };
    use lb_key_management_system_keys::keys::ZkPublicKey;
    use serde::{Deserialize, Serialize};

    /// Unknown fields are rejected, so a misspelled field fails the request
    /// instead of being silently ignored.
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct WalletTransferFundsRequestBody {
        /// Block whose ledger state funds the transfer. Defaults to the
        /// current chain tip.
        pub tip: Option<HeaderId>,
        /// Key that receives the change output, if any. A wallet-owned key
        /// included in `funding_public_keys`.
        pub change_public_key: ZkPublicKey,
        /// Keys whose notes may be spent to fund the transfer.
        pub funding_public_keys: Vec<ZkPublicKey>,
        /// Key that receives `amount`.
        pub recipient_public_key: ZkPublicKey,
        /// Value sent to `recipient_public_key`.
        pub amount: Value,
    }

    /// A signed transfer that has not been submitted.
    ///
    /// Persist this whole response before publishing `transaction` through
    /// `/mempool/add/tx`. If submission needs retrying, submit the same saved
    /// transaction again.
    /// Release capabilities only when permanently abandoning an unsubmitted
    /// transaction. Retain them after successful or uncertain submission.
    /// Response construction does not guarantee client receipt. LIB-based
    /// expiry is the fallback, by default after 10 immutable blocks.
    #[derive(Serialize, Deserialize)]
    pub struct WalletPrepareTransferResponseBody<Tx = SignedOps<Unverified, StandardMode>> {
        pub hash: TxHash,
        pub transaction: Tx,
        /// Wallet-local capabilities for abandoning this prepared transfer's
        /// reservations. Use them only with the wallet that prepared it.
        #[serde(default)]
        pub reservation_ids: Vec<ReservationId>,
        /// The note paid to the recipient. A recipient whose wallet is not this
        /// node's imports it to spend it.
        pub recipient_note: Note,
    }

    #[cfg(test)]
    mod tests {
        use serde_json::{Value as JsonValue, json};

        use super::*;

        fn valid_request_json() -> JsonValue {
            serde_json::to_value(WalletTransferFundsRequestBody {
                tip: None,
                change_public_key: ZkPublicKey::zero(),
                funding_public_keys: vec![ZkPublicKey::zero()],
                recipient_public_key: ZkPublicKey::zero(),
                amount: 1000,
            })
            .unwrap()
        }

        #[test]
        fn request_body_accepts_its_own_fields() {
            serde_json::from_value::<WalletTransferFundsRequestBody>(valid_request_json()).unwrap();
        }

        #[test]
        fn request_body_rejects_unknown_fields() {
            let mut request = valid_request_json();
            request["value"] = json!(1000);

            let error = serde_json::from_value::<WalletTransferFundsRequestBody>(request).err();

            assert!(
                error.is_some_and(|error| error.to_string().contains("unknown field `value`")),
                "an unknown field must be rejected, not silently ignored"
            );
        }
    }
}

pub mod fund {
    use lb_core::{
        header::HeaderId,
        mantle::{
            OpProof,
            gas::GasCost,
            transactions::{Ops, ReservationId, builder::MantleTxBuilder},
        },
    };
    use lb_key_management_system_keys::keys::ZkPublicKey;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    pub struct WalletFundRequestBody {
        pub tip: Option<HeaderId>,
        /// Reservation capabilities in this builder must have been issued by
        /// the wallet receiving this request. Include externally prepared
        /// channel steps without the other wallet's capabilities.
        pub tx_builder: MantleTxBuilder,
        /// A wallet-owned key included in `funding_public_keys`.
        pub change_public_key: ZkPublicKey,
        pub funding_public_keys: Vec<ZkPublicKey>,
        /// Absolute hard cap on the final funded transaction fee. The priority
        /// reserve is cut down to stay within it, so only a mandatory fee above
        /// it refuses the request.
        pub max_tx_fee: GasCost,
        /// Percentage of the final mandatory fee reserved as a priority fee.
        /// The percentage applies to the complete mandatory fee (execution
        /// plus storage), not to storage alone. Only the unused reserve is an
        /// effective priority tip. The default used by the Zone SDK and TUI
        /// is 12%, a practical reserve intended to absorb normal fee movement,
        /// including approximately one storage-market epoch increase at
        /// normal price levels. It is not a protocol guarantee at very low
        /// prices or when execution fees also rise materially. Storage prices
        /// use integer arithmetic, so a low price can jump proportionally more
        /// (for example, 1 to 2). `0` funds exactly to the mandatory fee; the
        /// value is not capped at 100.
        #[serde(default)]
        pub priority_fee_percent: u64,
    }

    #[derive(Serialize, Deserialize)]
    pub struct WalletFundResponseBody {
        /// Tip the transaction was funded against.
        pub tip: HeaderId,
        /// The funded transaction, with the fee transfer appended as the last
        /// op. All ops are still unsigned.
        pub funded_tx: Ops,
        /// `ZkTransfer` proof for the appended fee transfer, bound to the
        /// funded transaction hash. `None` if funding required no transfer
        /// (zero fee and no inputs pulled in).
        pub transfer_proof: Option<OpProof>,
        /// Wallet-local capabilities for abandoning this funded transaction's
        /// reservations. Use them only with the wallet that funded it.
        /// Release only upon permanent abandonment before submission. Retain
        /// them after successful or uncertain submission. Response construction
        /// does not guarantee receipt. LIB-based expiry is the fallback.
        #[serde(default)]
        pub reservation_ids: Vec<ReservationId>,
    }

    /// Permanently abandon a capability issued by this wallet.
    ///
    /// Do not release it after successful submission or while the submission
    /// outcome is uncertain. Release cannot cancel a submitted transaction.
    /// Reservations otherwise expire after LIB progress (10 immutable blocks
    /// by default).
    #[derive(Serialize, Deserialize)]
    pub struct WalletReleaseReservationRequestBody {
        pub reservation_id: ReservationId,
    }
}

pub mod sign {
    use lb_core::mantle::transactions::hash::TxHash;
    use lb_key_management_system_keys::keys::{Ed25519Key, secured_key::SecuredKey};
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    pub struct WalletSignTxEd25519RequestBody {
        pub tx_hash: TxHash,
        pub pk: <Ed25519Key as SecuredKey>::PublicKey,
    }

    #[derive(Serialize, Deserialize)]
    pub struct WalletSignTxEd25519ResponseBody {
        pub sig: <Ed25519Key as SecuredKey>::Signature,
    }
}

pub mod import {
    use lb_core::mantle::{Note, note_set::NoteSetIndex};
    use serde::{Deserialize, Serialize};

    /// A note paid to this node's wallet by a transaction it did not build.
    /// The wallet learns its opening and follows it in `note_set`.
    #[derive(Serialize, Deserialize)]
    pub struct WalletImportNoteRequestBody {
        pub note: Note,
        pub note_set: NoteSetIndex,
    }
}

#[cfg(test)]
mod tests {
    use lb_core::mantle::{Note, note_set::NoteSetIndex};
    use lb_groth16::Fr;
    use lb_key_management_system_keys::keys::ZkPublicKey;

    use super::import::WalletImportNoteRequestBody;

    #[test]
    fn import_note_body_round_trips() {
        let body = WalletImportNoteRequestBody {
            note: Note::new(5, Fr::from(3u64), ZkPublicKey::new(Fr::from(7u64))),
            note_set: NoteSetIndex::Ledger,
        };
        let decoded: WalletImportNoteRequestBody =
            serde_json::from_str(&serde_json::to_string(&body).unwrap()).unwrap();
        assert_eq!((decoded.note, decoded.note_set), (body.note, body.note_set));
    }
}
