use lb_binary_codec::canonical::codec_fixtures;

use crate::mantle::{
    fixtures::ops::op_values::{
        ZK_CHANNEL_CREATE, ZK_CHANNEL_CREATE_PAYLOAD_HEX, ZK_CHANNEL_DEPOSIT,
        ZK_CHANNEL_DEPOSIT_PAYLOAD_HEX, ZK_CHANNEL_INSCRIBE, ZK_CHANNEL_INSCRIBE_PAYLOAD_HEX,
        ZK_CHANNEL_KEY, ZK_CHANNEL_KEY_HEX,
    },
    ops::zk_channel::{
        create::ZkChannelCreateOp, deposit::ZkChannelDepositOp, inscribe::ZkChannelInscribeOp,
    },
    zk_channel::{ZkChannelConfig, ZkChannelVerificationKey},
};

// The key, the configuration and the payload of the `ZK_CHANNEL_CREATE` vector
// of Mantle: the configuration follows the parent, and the state root ends it.
codec_fixtures!(
    ZkChannelVerificationKey,
    ZK_CHANNEL_KEY.clone() => ZK_CHANNEL_KEY_HEX,
);

codec_fixtures!(
    ZkChannelConfig,
    ZK_CHANNEL_CREATE.config.clone() => ZK_CHANNEL_CREATE_PAYLOAD_HEX.get(128..ZK_CHANNEL_CREATE_PAYLOAD_HEX.len() - 64).unwrap(),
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
