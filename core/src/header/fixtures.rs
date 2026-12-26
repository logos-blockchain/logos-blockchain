use lb_binary_codec::canonical::codec_fixtures;
use lb_cryptarchia_engine::Slot;
use lb_groth16::Fr;

use crate::{
    era::ForkFingerprint,
    header::{BlockIdPreimage, ContentId, Header, HeaderId},
    mantle::notes::NoteCommitment,
    proofs::leader_proof::Groth16LeaderProof,
};

codec_fixtures!(HeaderId, Self::from([0x11u8; 32]) => "1111111111111111111111111111111111111111111111111111111111111111");

// The preimage of the block ID vector of the Cryptarchia protocol
// specification, after `BLOCK_ID_V1`: `parent_block (32B) || slot (8B LE) ||
// schedule_fingerprint (2B) || body_root (32B) || reward_commitment (32B) ||
// reward_value (8B LE) || entropy_contribution (32B)`, 146 bytes.
codec_fixtures!(
    BlockIdPreimage,
    encode_only,
    Self {
        parent_block: HeaderId::from([0x11u8; 32]),
        slot: Slot::from(42u64),
        schedule_fingerprint: ForkFingerprint::new([0x88, 0x99]),
        body_root: ContentId::from([
            0x42, 0x87, 0x95, 0x0a, 0x06, 0xe4, 0x72, 0x9b, 0x6e, 0x31, 0x21, 0x24, 0xf9, 0x84,
            0x3d, 0xd3, 0x79, 0x9a, 0x47, 0xfa, 0x0d, 0xdd, 0x6e, 0x37, 0x43, 0x4d, 0x4a, 0x34,
            0x0b, 0x71, 0x5b, 0x48,
        ]),
        reward_commitment: NoteCommitment(Fr::from(0x4444u64)),
        reward_value: 0x6666,
        entropy_contribution: Fr::from(0x5555u64),
    } => "11111111111111111111111111111111111111111111111111111111111111112a0000000000000088994287950a06e4729b6e312124f9843dd3799a47fa0ddd6e37434d4a340b715b48444400000000000000000000000000000000000000000000000000000000000066660000000000005555000000000000000000000000000000000000000000000000000000000000"
);

codec_fixtures!(ContentId, Self::from([0x22u8; 32]) => "2222222222222222222222222222222222222222222222222222222222222222");

// Layout: `slot (8B LE) || schedule_fingerprint (2B) || parent_block (32B) ||
// body_root (32B) || proof_of_leadership (200B)`, 274 bytes.
codec_fixtures!(
    Header,
    Self::new(
        HeaderId::from([0x11u8; 32]),
        ContentId::from([0x22u8; 32]),
        Slot::from(42u64),
        ForkFingerprint::new([0x88, 0x99]),
        Groth16LeaderProof::from_parts(
            lb_pol::PoLProof::from_bytes(&[0x22u8; _]),
            Fr::from(0x5555u64),
            NoteCommitment(Fr::from(0x4444u64)),
            0x6666,
        ),
    ) => "2a000000000000008899111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222555500000000000000000000000000000000000000000000000000000000000044440000000000000000000000000000000000000000000000000000000000006666000000000000"
);
