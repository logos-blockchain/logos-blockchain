use std::borrow::Cow;

use lb_binary_codec::canonical::{
    CodecExamples, CodecFixture, CodecFixtures, codec_fixtures, decode_fixture_hex, sealed,
};
use lb_cryptarchia_engine::Slot;
use lb_groth16::Fr;

use crate::{
    block::{
        Block, BlockLimits, BlockTransactionReferences, BlockTransactions, Proposal, References,
        UncleReference, Uncles,
    },
    era::ForkFingerprint,
    header::{ContentId, Header, HeaderId},
    mantle::{
        TxHash,
        notes::NoteCommitment,
        traits::{Hashable, StorageSize},
    },
    proofs::leader_proof::Groth16LeaderProof,
};

/// The three real references every reference fixture below is built from.
fn three_references() -> BlockTransactionReferences {
    BlockTransactionReferences::try_new(
        vec![
            TxHash([0x01u8; 32]).prefix(),
            TxHash([0x02u8; 32]).prefix(),
            TxHash([0x03u8; 32]).prefix(),
        ],
        FIXTURE_LIMITS.max_transactions,
    )
    .unwrap()
}

/// The uncle maximum the fixtures are built and decoded under.
const FIXTURE_MAX_UNCLES: u8 = 4;
/// The limits the fixtures are built and decoded under.
const FIXTURE_LIMITS: BlockLimits = BlockLimits {
    max_uncles: FIXTURE_MAX_UNCLES,
    max_transactions: 1024,
    max_transactions_size: 2 * 1024 * 1024,
};

fn three_uncles() -> Uncles {
    Uncles::try_new(
        vec![uncle(0x66), uncle(0x77), uncle(0x88)],
        FIXTURE_MAX_UNCLES,
    )
    .unwrap()
}

fn uncle(id: u8) -> UncleReference {
    UncleReference::new(HeaderId::from([id; 32]), Slot::from(u64::from(id)))
}

/// A header built from `id`, whose schedule fingerprint is the two bytes that
/// follow `id`.
fn header(id: u8) -> Header {
    Header::new(
        HeaderId::from([id; 32]),
        ContentId::from([0x22u8; 32]),
        Slot::from(42u64),
        ForkFingerprint::new([id + 1, id + 2]),
        Groth16LeaderProof::from_parts(
            lb_pol::PoLProof::from_bytes(&[0x22u8; _]),
            Fr::from(0x5555u64),
            NoteCommitment(Fr::from(0x4444u64)),
            0x6666,
        ),
    )
}

codec_fixtures!(
    References,
    context = FIXTURE_LIMITS.max_transactions,
    Self { mempool_transactions: three_references() } => "0300010101010101010101010101010101010202020202020202020202020202020203030303030303030303030303030303"
);

// Layout: `block_id (32B) || slot (8B LE)`.
codec_fixtures!(UncleReference, uncle(0x66) => "66666666666666666666666666666666666666666666666666666666666666666600000000000000");

// Layout: `count (1B LE) || count × entry (40B)`.
codec_fixtures!(
    Uncles,
    context = FIXTURE_MAX_UNCLES,
    Self::empty() => "00",
    three_uncles() => "03666666666666666666666666666666666666666666666666666666666666666666000000000000007777777777777777777777777777777777777777777777777777777777777777770000000000000088888888888888888888888888888888888888888888888888888888888888888800000000000000"
);

// `header (274B) || uncles (1B count + count * 40B) || references (50B)`,
// 445 bytes with three uncles.
//
// `references` is a `BoundedVec` capped at 1024, so it carries a 2-byte
// little-endian length prefix ahead of its 3 * 16-byte hash prefixes.
codec_fixtures!(
    Proposal,
    context = FIXTURE_LIMITS,
    Self {
        header: header(0x00),
        uncles: three_uncles(),
        references: References { mempool_transactions: three_references() },
    } => "2a000000000000000102000000000000000000000000000000000000000000000000000000000000000022222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222555500000000000000000000000000000000000000000000000000000000000044440000000000000000000000000000000000000000000000000000000000006666000000000000036666666666666666666666666666666666666666666666666666666666666666660000000000000077777777777777777777777777777777777777777777777777777777777777777700000000000000888888888888888888888888888888888888888888888888888888888888888888000000000000000300010101010101010101010101010101010202020202020202020202020202020203030303030303030303030303030303"
);

/// A block of slot 42 referencing three uncles and carrying no transactions, so
/// that it decodes and checks out whatever its transaction type.
fn block<Tx>() -> Block<Tx>
where
    Tx: Hashable<Hash = TxHash> + StorageSize,
{
    let proof = Groth16LeaderProof::from_parts(
        lb_pol::PoLProof::from_bytes(&[0x22u8; _]),
        Fr::from(0x5555u64),
        NoteCommitment(Fr::from(0x4444u64)),
        0x6666,
    );
    Block::create(
        HeaderId::from([0x00u8; 32]),
        Slot::from(42u64),
        ForkFingerprint::new([0x01, 0x02]),
        three_uncles(),
        proof,
        BlockTransactions::empty(),
        FIXTURE_LIMITS.max_transactions_size,
    )
    .expect("The fixture block is valid.")
}

// `header (274B) || uncles (1B count + 3 * 40B) || transactions (2B count)`,
// 397 bytes.
const BLOCK_HEX: &str = "2a0000000000000001020000000000000000000000000000000000000000000000000000000000000000ec36fbf1935e957f002e9d10685d31f5c74eb805311c1e2486288c4ab688d17c2222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222555500000000000000000000000000000000000000000000000000000000000044440000000000000000000000000000000000000000000000000000000000006666000000000000036666666666666666666666666666666666666666666666666666666666666666660000000000000077777777777777777777777777777777777777777777777777777777777777777700000000000000888888888888888888888888888888888888888888888888888888888888888888000000000000000000";

impl<Tx> sealed::Sealed for Block<Tx> {}

impl<Tx> CodecExamples for Block<Tx>
where
    Tx: Hashable<Hash = TxHash> + StorageSize,
{
    fn fixtures() -> CodecFixtures<Self> {
        [CodecFixture {
            value: block(),
            bytes: Cow::Owned(decode_fixture_hex(BLOCK_HEX)),
        }]
        .into()
    }
}

#[cfg(test)]
mod tests {
    use lb_binary_codec::canonical::{
        BinaryDecode as _, CodecExamples as _, DecodeError, assert_codec_fixtures_with,
    };

    use super::FIXTURE_LIMITS;
    use crate::{
        block::{Block, BlockLimits, Proposal},
        mantle::{
            ledger::verification_mode::StandardMode,
            transactions::{SignedOps, states::Preverified},
        },
    };

    #[test]
    fn block_fixtures_round_trip() {
        assert_codec_fixtures_with::<Block<SignedOps<Preverified, StandardMode>>, _>(|| {
            (
                FIXTURE_LIMITS.max_uncles,
                FIXTURE_LIMITS.max_transactions_size,
                (FIXTURE_LIMITS.max_transactions, u32::MAX),
            )
        });
    }

    #[test]
    fn proposal_decoding_enforces_era_limits_on_uncles_and_references() {
        let fixture = Proposal::fixtures().into_iter().next().unwrap();
        let at_limit = BlockLimits {
            max_uncles: 3,
            max_transactions: 3,
            ..FIXTURE_LIMITS
        };
        assert_eq!(
            Proposal::decode_all(&fixture.bytes, &at_limit).unwrap(),
            fixture.value,
        );
        for limits in [
            BlockLimits {
                max_uncles: 2,
                ..at_limit
            },
            BlockLimits {
                max_transactions: 2,
                ..at_limit
            },
        ] {
            assert!(matches!(
                Proposal::decode_all(&fixture.bytes, &limits),
                Err(DecodeError::LengthOutOfBounds { len: 3, max: 2, .. })
            ));
        }
    }
}
