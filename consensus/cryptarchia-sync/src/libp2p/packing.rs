use std::io;

use futures::{AsyncReadExt, AsyncWriteExt};
use lb_binary_codec::canonical::{BinaryDecode, BinaryEncode, DecodeError};
use thiserror::Error;

type Result<T> = std::result::Result<T, PackingError>;

type LenType = u32;
// Chain Sync frames each message with this little-endian length prefix.
const LENGTH_PREFIX_BYTES: usize = size_of::<LenType>();

#[derive(Debug, Error)]
pub enum PackingError {
    #[error("Message too large. Maximum size is {max}, actual size is {actual}")]
    MessageTooLarge { max: usize, actual: usize },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Decoding error: {0}")]
    Decode(Box<DecodeError>),
}

/// Packs a message of at most `max_bytes` bytes.
pub async fn pack_to_writer<Message, Writer>(
    message: &Message,
    max_bytes: usize,
    writer: &mut Writer,
) -> Result<()>
where
    Message: BinaryEncode + Sync,
    Writer: AsyncWriteExt + Send + Unpin,
{
    let message_size = message.encoded_length();
    if message_size > max_bytes {
        return Err(PackingError::MessageTooLarge {
            max: max_bytes,
            actual: message_size,
        });
    }
    write_frame(&message.encode(), writer).await
}

async fn write_frame<Writer>(packed_message: &[u8], writer: &mut Writer) -> Result<()>
where
    Writer: AsyncWriteExt + Send + Unpin,
{
    let length_prefix =
        LenType::try_from(packed_message.len()).map_err(|_| PackingError::MessageTooLarge {
            max: LenType::MAX as usize,
            actual: packed_message.len(),
        })?;

    writer
        .write_all(&length_prefix.to_le_bytes())
        .await
        .map_err(Into::<PackingError>::into)?;

    writer.write_all(packed_message).await.map_err(Into::into)
}

async fn read_data_length<R>(reader: &mut R) -> Result<usize>
where
    R: AsyncReadExt + Unpin,
{
    let mut length_prefix = [0u8; LENGTH_PREFIX_BYTES];
    reader.read_exact(&mut length_prefix).await?;
    Ok(LenType::from_le_bytes(length_prefix) as usize)
}

/// Unpacks a message of at most `max_bytes` bytes.
pub async fn unpack_from_reader<Message, R>(reader: &mut R, max_bytes: usize) -> Result<Message>
where
    Message: BinaryDecode<Context = ()>,
    R: AsyncReadExt + Unpin,
{
    let data_length = read_data_length(reader).await?;
    // The message's bound is the admission and allocation limit. The length
    // prefix is read before this check, but no payload is allocated or read
    // until the peer-controlled length has passed it.
    if data_length > max_bytes {
        return Err(PackingError::MessageTooLarge {
            max: max_bytes,
            actual: data_length,
        });
    }
    let mut data = vec![0u8; data_length];
    reader.read_exact(&mut data).await?;
    <Message as BinaryDecode>::decode_all(&data, &())
        .map_err(|error| PackingError::Decode(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use bytes::Bytes;
    use lb_utils::bounded::UpperBoundedBTreeSet;

    use super::*;
    use crate::libp2p::{
        messages::{BlocksRequest, BlocksResponse, RequestMessage, max_blocks_response_size},
        provider::MAX_ADDITIONAL_BLOCKS,
    };

    fn length_prefix(length: usize) -> [u8; LENGTH_PREFIX_BYTES] {
        LenType::try_from(length)
            .expect("Test messages fit in the length prefix.")
            .to_le_bytes()
    }

    struct PrefixOnlyReader {
        prefix: [u8; LENGTH_PREFIX_BYTES],
        offset: usize,
        payload_requested: bool,
    }

    impl PrefixOnlyReader {
        fn new(length: usize) -> Self {
            Self {
                prefix: length_prefix(length),
                offset: 0,
                payload_requested: false,
            }
        }
    }

    impl futures::AsyncRead for PrefixOnlyReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.offset < self.prefix.len() {
                let remaining = &self.prefix[self.offset..];
                let count = remaining.len().min(buffer.len());
                buffer[..count].copy_from_slice(&remaining[..count]);
                self.offset = self.offset.strict_add(count);
                Poll::Ready(Ok(count))
            } else {
                self.payload_requested = true;
                Poll::Ready(Err(io::Error::other("payload was requested")))
            }
        }
    }

    #[tokio::test]
    async fn sender_rejects_messages_above_message_limit() {
        const MAX_BLOCK_SIZE: usize = 1_024;
        let max = max_blocks_response_size(MAX_BLOCK_SIZE);
        let message = BlocksResponse::Block(Bytes::from(vec![0u8; MAX_BLOCK_SIZE + 1]));
        let mut writer = futures::io::Cursor::new(Vec::new());

        let error = pack_to_writer(&message, max, &mut writer)
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            PackingError::MessageTooLarge { max: limit, actual } if limit == max && actual == max + 1
        ));
        assert_eq!(writer.into_inner(), b"");
    }

    #[tokio::test]
    async fn receiver_rejects_message_oversize_before_reading_payload() {
        let mut reader = PrefixOnlyReader::new(RequestMessage::MAX_ENCODED_SIZE + 1);
        let error =
            unpack_from_reader::<RequestMessage, _>(&mut reader, RequestMessage::MAX_ENCODED_SIZE)
                .await
                .unwrap_err();

        assert!(matches!(
            error,
            PackingError::MessageTooLarge { max, .. } if max == RequestMessage::MAX_ENCODED_SIZE
        ));
        assert!(!reader.payload_requested);
    }

    #[tokio::test]
    async fn receiver_accepts_a_valid_frame() {
        let request = RequestMessage::Blocks(BlocksRequest::new(
            [0; 32].into(),
            [1; 32].into(),
            [2; 32].into(),
            UpperBoundedBTreeSet::try_from_iter(
                (3u8..)
                    .take(MAX_ADDITIONAL_BLOCKS)
                    .map(|index| [index; 32].into()),
            )
            .unwrap(),
        ));
        let bytes = request.encode();
        let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES + bytes.len());
        frame.extend_from_slice(&length_prefix(bytes.len()));
        frame.extend_from_slice(bytes.as_ref());

        let decoded = unpack_from_reader::<RequestMessage, _>(
            &mut futures::io::Cursor::new(frame),
            RequestMessage::MAX_ENCODED_SIZE,
        )
        .await
        .unwrap();
        assert!(matches!(decoded, RequestMessage::Blocks(_)));
    }
}
