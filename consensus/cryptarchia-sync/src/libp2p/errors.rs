use libp2p::PeerId;
use thiserror::Error;
use tokio::time::error::Elapsed;

use crate::{BlocksUnavailableReason, TipResponseFailureReason, libp2p::packing::PackingError};

#[derive(Debug, Error)]
pub enum ChainSyncErrorKind {
    #[error("Failed to start blocks download: {0}")]
    RequestBlocksDownloadError(String),

    #[error("Failed to request tip: {0}")]
    RequestTipError(TipResponseFailureReason),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Stream error: {0}")]
    OpenStreamError(#[from] libp2p_stream::OpenStreamError),

    #[error("Packing error: {0}")]
    PackingError(#[from] PackingError),

    #[error("Failed to receive data from channel: {0}")]
    ChannelReceiveError(String),

    #[error("Failed to send data to channel: {0}")]
    ChannelSendError(String),

    #[error("Block provider error: {0}")]
    BlockProviderError(String),

    #[error("Block provider unavailable: {0}")]
    BlockProviderUnavailable(BlocksUnavailableReason),

    #[error("Timeout waiting response from peer: {0}")]
    Timeout(#[from] Elapsed),
}
#[derive(Debug, Error, Clone)]
#[error("Peer {peer}: {kind}")]
pub struct ChainSyncError {
    pub peer: PeerId,
    #[source]
    pub kind: ChainSyncErrorKind,
}

impl ChainSyncError {
    #[must_use]
    pub const fn new(peer: PeerId, kind: ChainSyncErrorKind) -> Self {
        Self { peer, kind }
    }

    /// Whether a block response ended before its next frame could be read.
    ///
    /// Era-transition expiry drops the old response stream, which surfaces as
    /// `UnexpectedEof`. Other packing, provider, and protocol errors are not
    /// classified as transition interruptions.
    #[must_use]
    pub fn is_unexpected_response_eof(&self) -> bool {
        matches!(
            &self.kind,
            ChainSyncErrorKind::PackingError(PackingError::Io(error))
                | ChainSyncErrorKind::IoError(error)
                if error.kind() == std::io::ErrorKind::UnexpectedEof
        )
    }
}

impl From<(PeerId, std::io::Error)> for ChainSyncError {
    fn from((peer, err): (PeerId, std::io::Error)) -> Self {
        Self {
            peer,
            kind: err.into(),
        }
    }
}

impl From<(PeerId, libp2p_stream::OpenStreamError)> for ChainSyncError {
    fn from((peer, err): (PeerId, libp2p_stream::OpenStreamError)) -> Self {
        Self {
            peer,
            kind: err.into(),
        }
    }
}

impl From<(PeerId, PackingError)> for ChainSyncError {
    fn from((peer, err): (PeerId, PackingError)) -> Self {
        Self {
            peer,
            kind: err.into(),
        }
    }
}

// Implement Clone manually because some variants contain non-cloneable types
impl Clone for ChainSyncErrorKind {
    fn clone(&self) -> Self {
        match self {
            Self::IoError(e) => Self::IoError(std::io::Error::new(e.kind(), e.to_string())),
            Self::OpenStreamError(e) => match e {
                libp2p_stream::OpenStreamError::UnsupportedProtocol(p) => Self::OpenStreamError(
                    libp2p_stream::OpenStreamError::UnsupportedProtocol(p.clone()),
                ),
                libp2p_stream::OpenStreamError::Io(e) => {
                    Self::OpenStreamError(libp2p_stream::OpenStreamError::Io(std::io::Error::new(
                        e.kind(),
                        e.to_string(),
                    )))
                }
                err => Self::OpenStreamError(libp2p_stream::OpenStreamError::Io(
                    std::io::Error::other(err.to_string()),
                )),
            },
            Self::PackingError(e) => match e {
                PackingError::MessageTooLarge { max, actual } => {
                    Self::PackingError(PackingError::MessageTooLarge {
                        max: *max,
                        actual: *actual,
                    })
                }
                PackingError::Io(e) => Self::PackingError(PackingError::Io(std::io::Error::new(
                    e.kind(),
                    e.to_string(),
                ))),
                PackingError::Decode(e) => Self::PackingError(PackingError::Decode(e.clone())),
            },
            Self::RequestBlocksDownloadError(s) => Self::RequestBlocksDownloadError(s.clone()),
            Self::RequestTipError(s) => Self::RequestTipError(*s),
            Self::ChannelReceiveError(s) => Self::ChannelReceiveError(s.clone()),
            Self::ChannelSendError(s) => Self::ChannelSendError(s.clone()),
            Self::BlockProviderError(s) => Self::BlockProviderError(s.clone()),
            Self::BlockProviderUnavailable(reason) => {
                Self::BlockProviderUnavailable(reason.clone())
            }
            Self::Timeout(_e) => Self::RequestBlocksDownloadError("timeout".to_owned()),
        }
    }
}

impl From<(PeerId, Elapsed)> for ChainSyncError {
    fn from((peer, err): (PeerId, Elapsed)) -> Self {
        Self {
            peer,
            kind: err.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::*;

    #[test]
    fn only_unexpected_response_eof_is_a_truncated_response() {
        let packing_eof = ChainSyncError::from((
            PeerId::random(),
            PackingError::Io(Error::from(ErrorKind::UnexpectedEof)),
        ));
        let other_io = ChainSyncError::from((
            PeerId::random(),
            PackingError::Io(Error::from(ErrorKind::ConnectionReset)),
        ));
        let provider_error = ChainSyncError::new(
            PeerId::random(),
            ChainSyncErrorKind::BlockProviderError("rejected response".to_owned()),
        );

        assert!(packing_eof.is_unexpected_response_eof());
        assert!(!other_io.is_unexpected_response_eof());
        assert!(!provider_error.is_unexpected_response_eof());
    }
}
