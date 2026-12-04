use lb_binary_codec::canonical::codec_fixtures;

use crate::mantle::{
    fixtures::ops::op_values::{
        ZONE_CREATE, ZONE_CREATE_PAYLOAD_HEX, ZONE_DEPOSIT, ZONE_DEPOSIT_PAYLOAD_HEX,
        ZONE_INSCRIBE, ZONE_INSCRIBE_PAYLOAD_HEX, ZONE_KEY, ZONE_KEY_HEX,
    },
    ops::zone::{create::ZoneCreateOp, deposit::ZoneDepositOp, inscribe::ZoneInscribeOp},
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
