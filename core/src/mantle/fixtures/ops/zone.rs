use lb_binary_codec::canonical::codec_fixtures;
use lb_groth16::{COMPRESSED_PROOF_SIZE, CompressedGroth16Proof};

use crate::mantle::{
    fixtures::ops::op_values::{
        ZONE_CREATE, ZONE_CREATE_PAYLOAD_HEX, ZONE_DEPOSIT, ZONE_DEPOSIT_PAYLOAD_HEX,
        ZONE_INSCRIBE, ZONE_INSCRIBE_PAYLOAD_HEX, ZONE_KEY, ZONE_KEY_HEX, ZONE_PROVE,
        ZONE_PROVE_PAYLOAD_HEX,
    },
    ops::{
        ZkTransferProof,
        zone::{
            create::ZoneCreateOp,
            deposit::ZoneDepositOp,
            inscribe::ZoneInscribeOp,
            prove::{ZoneProveOp, ZoneProveProof, ZoneTransfer},
        },
    },
    zone::{ZoneConfig, ZoneVerificationKey},
};

// The key, the configuration and the payload of the `ZONE_CREATE` vector of
// Mantle: the configuration follows the parent, and the state root ends it.
codec_fixtures!(
    ZoneVerificationKey,
    ZONE_KEY.clone() => ZONE_KEY_HEX,
);

codec_fixtures!(
    ZoneConfig,
    ZONE_CREATE.config.clone() => ZONE_CREATE_PAYLOAD_HEX.get(128..ZONE_CREATE_PAYLOAD_HEX.len() - 64).unwrap(),
);

codec_fixtures!(
    ZoneCreateOp,
    ZONE_CREATE.clone() => ZONE_CREATE_PAYLOAD_HEX,
);

codec_fixtures!(
    ZoneInscribeOp,
    context = u32::MAX,
    ZONE_INSCRIBE.clone() => ZONE_INSCRIBE_PAYLOAD_HEX,
);

codec_fixtures!(
    ZoneDepositOp,
    context = u32::MAX,
    ZONE_DEPOSIT.clone() => ZONE_DEPOSIT_PAYLOAD_HEX,
);

// The transfer of the `ZONE_PROVE` vector, after its zone, inscription id,
// deposit ids and transfer count.
codec_fixtures!(
    ZoneTransfer,
    ZONE_PROVE.transfers[0].clone() => ZONE_PROVE_PAYLOAD_HEX.get(200..398).unwrap(),
);

codec_fixtures!(
    ZoneProveOp,
    ZONE_PROVE.clone() => ZONE_PROVE_PAYLOAD_HEX,
);

// The transfer proofs, then the STF proof.
codec_fixtures!(
    ZoneProveProof,
    context = 1,
    ZoneProveProof {
        transfer_proofs: vec![zero_proof()],
        stf_proof: zero_proof(),
    } => &"00".repeat(2 * COMPRESSED_PROOF_SIZE),
);

fn zero_proof() -> ZkTransferProof {
    ZkTransferProof::new(CompressedGroth16Proof::from_bytes(
        &[0; COMPRESSED_PROOF_SIZE],
    ))
}
