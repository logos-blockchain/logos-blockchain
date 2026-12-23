use lb_binary_codec::canonical::codec_fixtures;
use lb_groth16::{COMPRESSED_PROOF_SIZE, CompressedGroth16Proof};

use crate::mantle::{
    fixtures::ops::op_values::{
        ZK_CHANNEL_CREATE, ZK_CHANNEL_CREATE_PAYLOAD_HEX, ZK_CHANNEL_DEPOSIT,
        ZK_CHANNEL_DEPOSIT_PAYLOAD_HEX, ZK_CHANNEL_INSCRIBE, ZK_CHANNEL_INSCRIBE_PAYLOAD_HEX,
        ZK_CHANNEL_KEY, ZK_CHANNEL_KEY_HEX, ZK_CHANNEL_PROVE, ZK_CHANNEL_PROVE_PAYLOAD_HEX,
    },
    ops::{
        ZkTransferProof,
        zk_channel::{
            create::ZkChannelCreateOp,
            deposit::ZkChannelDepositOp,
            inscribe::ZkChannelInscribeOp,
            prove::{ZkChannelProveOp, ZkChannelProveProof, ZkChannelTransfer},
        },
    },
    zk_channel::{StfProof, ZkChannelConfig, ZkChannelVerificationKey},
};

// The key, the configuration and the payload of the `ZK_CHANNEL_CREATE` vector
// of Mantle: the configuration follows the parent, and the state root ends it.
codec_fixtures!(
    ZkChannelVerificationKey,
    ZK_CHANNEL_KEY.clone() => ZK_CHANNEL_KEY_HEX,
);

codec_fixtures!(
    ZkChannelConfig,
    ZK_CHANNEL_CREATE.config.clone() => ZK_CHANNEL_CREATE_PAYLOAD_HEX.get(128..ZK_CHANNEL_CREATE_PAYLOAD_HEX.len().strict_sub(64)).unwrap(),
);

codec_fixtures!(
    ZkChannelCreateOp,
    ZK_CHANNEL_CREATE.clone() => ZK_CHANNEL_CREATE_PAYLOAD_HEX,
);

codec_fixtures!(
    ZkChannelInscribeOp,
    context = u32::MAX,
    ZK_CHANNEL_INSCRIBE.clone() => ZK_CHANNEL_INSCRIBE_PAYLOAD_HEX,
);

codec_fixtures!(
    ZkChannelDepositOp,
    context = u32::MAX,
    ZK_CHANNEL_DEPOSIT.clone() => ZK_CHANNEL_DEPOSIT_PAYLOAD_HEX,
);

// The transfer of the `ZK_CHANNEL_PROVE` vector, after its ZK channel,
// inscription id, deposit ids and transfer count.
codec_fixtures!(
    ZkChannelTransfer,
    ZK_CHANNEL_PROVE.transfers[0].clone() => ZK_CHANNEL_PROVE_PAYLOAD_HEX.get(200..398).unwrap(),
);

codec_fixtures!(
    ZkChannelProveOp,
    ZK_CHANNEL_PROVE.clone() => ZK_CHANNEL_PROVE_PAYLOAD_HEX,
);

// The transfer proofs, then the STF proof.
codec_fixtures!(
    ZkChannelProveProof,
    context = 1,
    ZkChannelProveProof {
        transfer_proofs: vec![zero_proof()],
        stf_proof: StfProof::new(*zero_proof().as_proof()),
    } => &"00".repeat(2 * COMPRESSED_PROOF_SIZE),
);

// Encoded as a `ZkTransfer` proof is.
codec_fixtures!(
    StfProof,
    StfProof::new(*zero_proof().as_proof()) => &"00".repeat(COMPRESSED_PROOF_SIZE),
);

fn zero_proof() -> ZkTransferProof {
    ZkTransferProof::new(CompressedGroth16Proof::from_bytes(
        &[0; COMPRESSED_PROOF_SIZE],
    ))
}
