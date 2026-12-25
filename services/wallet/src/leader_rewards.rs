use lb_chain_service::Slot;
use lb_core::{
    header::{Header, HeaderId},
    mantle::{Value, notes::NoteCommitment},
    proofs::leader_proof::LeaderProof as _,
};
use serde::Serialize;

/// The leader reward of a block, as its header states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LeaderReward {
    pub block_id: HeaderId,
    pub slot: Slot,
    pub value: Value,
    pub commitment: NoteCommitment,
}

impl From<&Header> for LeaderReward {
    fn from(header: &Header) -> Self {
        Self {
            block_id: header.id(),
            slot: header.slot(),
            value: header.reward_value(),
            commitment: header.reward_commitment(),
        }
    }
}

#[cfg(test)]
mod tests {
    use lb_core::{
        era::ForkFingerprint, header::ContentId, proofs::leader_proof::Groth16LeaderProof,
    };
    use lb_groth16::Fr;

    use super::*;

    #[test]
    fn leader_reward_from_header_reads_the_header() {
        let header = Header::new(
            HeaderId::from([1; 32]),
            ContentId::from([2; 32]),
            Slot::from(7),
            ForkFingerprint::GENESIS,
            Groth16LeaderProof::genesis(),
        );

        assert_eq!(
            LeaderReward::from(&header),
            LeaderReward {
                block_id: header.id(),
                slot: Slot::from(7),
                value: 0,
                commitment: NoteCommitment(Fr::from(0u64)),
            }
        );
    }
}
