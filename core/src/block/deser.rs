#[cfg(test)]
mod tests {
    use lb_cryptarchia_engine::Slot;

    use crate::{
        block::{
            Block, BlockTransactions, UncleHeaders,
            tests::{TEST_MAX_TRANSACTIONS_SIZE, TEST_SCHEDULE_FINGERPRINT, create_proof},
        },
        mantle::transactions::Ops,
    };

    fn make_empty_block() -> Block<Ops> {
        Block::create(
            [0u8; 32].into(),
            Slot::from(1u64),
            TEST_SCHEDULE_FINGERPRINT,
            UncleHeaders::empty(),
            create_proof(),
            BlockTransactions::empty(),
            TEST_MAX_TRANSACTIONS_SIZE,
        )
        .expect("block creation should succeed")
    }

    #[test]
    fn test_json_round_trip() {
        let block = make_empty_block();
        let json = serde_json::to_string(&block).expect("JSON serialization should succeed");
        let restored: Block<Ops> =
            serde_json::from_str(&json).expect("JSON deserialization should succeed");
        assert_eq!(block.header().id(), restored.header().id());
    }

    #[test]
    fn test_json_proof_is_hex() {
        let block = make_empty_block();
        let json = serde_json::to_string(&block).expect("JSON serialization should succeed");
        let value: serde_json::Value = serde_json::from_str(&json).expect("should parse as JSON");
        let proof = value["header"]["proof_of_leadership"]["proof"]
            .as_str()
            .expect("proof should be a string");
        assert_eq!(proof.len(), 256, "PoLProof hex should be 256 chars");
        assert!(
            proof.chars().all(|c| c.is_ascii_hexdigit()),
            "proof should be hex"
        );
    }

    #[test]
    fn test_bincode_round_trip() {
        let block = make_empty_block();
        let bytes = bincode::serialize(&block).expect("bincode serialization should succeed");
        let restored: Block<Ops> =
            bincode::deserialize(&bytes).expect("bincode deserialization should succeed");
        assert_eq!(block.header().id(), restored.header().id());
    }

    #[test]
    fn test_bincode_fixed_size_fields_have_no_length_prefix() {
        const PARENT_BLOCK: usize = 32;
        const SLOT: usize = 8;
        const SCHEDULE_FINGERPRINT: usize = 2;
        const BODY_ROOT: usize = 32;
        const POL_PROOF: usize = 128;
        const ENTROPY_CONTRIBUTION: usize = 32;
        const REWARD_COMMITMENT: usize = 32;
        const REWARD_VALUE: usize = 8;
        const TX_COUNT: usize = 8; // u64 Vec length (genuinely variable)
        // bincode uses 8-byte for a length prefix, unlike the wire codec.
        const UNCLE_HEADERS_COUNT: usize = 8;
        const EXPECTED: usize = PARENT_BLOCK
            + SLOT
            + SCHEDULE_FINGERPRINT
            + BODY_ROOT
            + UNCLE_HEADERS_COUNT
            + POL_PROOF
            + ENTROPY_CONTRIBUTION
            + REWARD_COMMITMENT
            + REWARD_VALUE
            + TX_COUNT;

        let block = make_empty_block();
        let bytes = bincode::serialize(&block).expect("bincode serialization should succeed");
        assert_eq!(
            bytes.len(),
            EXPECTED,
            "empty block encoding must contain no length prefixes for fixed-size fields"
        );
    }
}
