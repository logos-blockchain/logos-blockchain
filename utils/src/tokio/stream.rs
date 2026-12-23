use core::{
    pin::Pin,
    task::{Context, Poll},
};
use std::collections::VecDeque;

use futures::{
    Stream, StreamExt as _,
    stream::{
        BufferUnordered as BufferUnorderedStream, Buffered as BufferedStream, Fuse,
        FusedStream as _,
    },
    task::noop_waker_ref,
};

mod sealed {
    pub trait Sealed {}
}

pub trait BufferType<InputStream>: sealed::Sealed
where
    InputStream: Stream<Item: Future>,
{
    type OutputStream: Stream<Item = <InputStream::Item as Future>::Output>;

    fn buffer_stream(stream: InputStream, buffer_size: usize) -> Self::OutputStream;
}

/// Outputs are yielded in the order their futures were pulled from the
/// source.
#[derive(Debug, Clone, Copy)]
pub struct Ordered;

impl sealed::Sealed for Ordered {}

impl<InputStream> BufferType<InputStream> for Ordered
where
    InputStream: Stream<Item: Future>,
{
    type OutputStream = BufferedStream<InputStream>;

    fn buffer_stream(stream: InputStream, buffer_size: usize) -> Self::OutputStream {
        stream.buffered(buffer_size)
    }
}

/// Outputs are yielded in the order their futures complete.
#[derive(Debug, Clone, Copy)]
pub struct Unordered;

impl sealed::Sealed for Unordered {}

impl<InputStream> BufferType<InputStream> for Unordered
where
    InputStream: Stream<Item: Future>,
{
    type OutputStream = BufferUnorderedStream<InputStream>;

    fn buffer_stream(stream: InputStream, buffer_size: usize) -> Self::OutputStream {
        stream.buffer_unordered(buffer_size)
    }
}

/// A stream wrapper that pre-polls the wrapped stream once, so that buffered
/// futures can begin executing before the first consumer poll.
///
/// The pre-poll uses a no-op waker, so it only gets as far as the wrapped
/// stream and its futures go without being woken. Work they hand off to run on
/// its own, like a spawned task, carries on; a source or future that waits on a
/// wakeup stays where it is until the consumer polls.
///
/// `BufferLogic` picks the adapter, and with it the order in which outputs are
/// yielded: see [`Buffered`] and [`BufferedUnordered`].
pub struct Buffered<WrappedStream, BufferLogic>
where
    WrappedStream: Stream<Item: Future<Output: Unpin>>,
    BufferLogic: BufferType<WrappedStream>,
{
    stream: Pin<Box<BufferLogic::OutputStream>>,
    peeked: Option<<WrappedStream::Item as Future>::Output>,
}

impl<WrappedStream, BufferLogic> Buffered<WrappedStream, BufferLogic>
where
    WrappedStream: Stream<Item: Future<Output: Unpin>>,
    BufferLogic: BufferType<WrappedStream>,
{
    /// Creates a new `Buffered` stream that wraps the given `wrapped_stream`
    /// and buffers up to `buffer_size` futures, pre-polling it once: see
    /// [`Buffered`] for how far that gets.
    pub fn new(wrapped_stream: WrappedStream, buffer_size: usize) -> Self {
        let mut stream = Box::pin(BufferLogic::buffer_stream(wrapped_stream, buffer_size));
        // Pre-poll once, pulling in what the wrapped stream has ready and
        // polling those futures once. `Poll::Ready` means an item arrived
        // immediately and is saved so it isn't lost. The waker is a no-op, so
        // whatever returned `Poll::Pending` is not polled again until the
        // consumer polls, with a real waker.
        let mut cx = Context::from_waker(noop_waker_ref());
        let peeked = match stream.as_mut().poll_next(&mut cx) {
            Poll::Ready(item) => item,
            Poll::Pending => None,
        };

        Self { stream, peeked }
    }
}

impl<WrappedStream, BufferLogic> Stream for Buffered<WrappedStream, BufferLogic>
where
    WrappedStream: Stream<Item: Future<Output: Unpin>>,
    BufferLogic: BufferType<WrappedStream>,
{
    type Item = <WrappedStream::Item as Future>::Output;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(item) = this.peeked.take() {
            return Poll::Ready(Some(item));
        }
        this.stream.as_mut().poll_next(cx)
    }
}

/// An [`Buffered`] stream yielding outputs in source order: see
/// [`Ordered`].
pub type BufferedOrdered<WrappedStream> = Buffered<WrappedStream, Ordered>;

/// An [`Buffered`] stream yielding outputs in completion order: see
/// [`Unordered`].
pub type BufferedUnordered<WrappedStream> = Buffered<WrappedStream, Unordered>;

/// The number of bytes an item takes up in a [`ReadAhead`] buffer.
pub trait BufferedBytes {
    fn buffered_bytes(&self) -> usize;
}

/// Errors are counted as empty: they carry no payload worth bounding.
impl<T: AsRef<[u8]>, E> BufferedBytes for Result<T, E> {
    fn buffered_bytes(&self) -> usize {
        self.as_ref().map_or(0, |bytes| bytes.as_ref().len())
    }
}

/// A stream wrapper that reads ahead of its consumer.
///
/// Each poll takes every item the wrapped stream has ready, up to
/// `BUFFER_BYTES` of payload and `MAX_ITEMS` items (and always at least one
/// item, however large), and yields the oldest one. The item bound keeps
/// items with little or no payload from piling up under the byte bound. The
/// wrapped stream is only polled from the consumer's polls, so no work happens
/// elsewhere. For a stream over a transport that keeps receiving between polls,
/// this lets the sender go at network speed while the consumer is still busy
/// with earlier items.
pub struct ReadAhead<WrappedStream, const BUFFER_BYTES: usize, const MAX_ITEMS: usize>
where
    WrappedStream: Stream,
{
    stream: Fuse<WrappedStream>,
    buffer: VecDeque<(WrappedStream::Item, usize)>,
    buffered_bytes: usize,
}

impl<WrappedStream, const BUFFER_BYTES: usize, const MAX_ITEMS: usize>
    ReadAhead<WrappedStream, BUFFER_BYTES, MAX_ITEMS>
where
    WrappedStream: Stream,
{
    pub fn new(wrapped_stream: WrappedStream) -> Self {
        Self {
            stream: wrapped_stream.fuse(),
            buffer: VecDeque::new(),
            buffered_bytes: 0,
        }
    }
}

// Buffered items are only ever moved, never pinned, so they don't need to be
// `Unpin` themselves.
impl<WrappedStream, const BUFFER_BYTES: usize, const MAX_ITEMS: usize> Unpin
    for ReadAhead<WrappedStream, BUFFER_BYTES, MAX_ITEMS>
where
    WrappedStream: Stream,
{
}

impl<WrappedStream, const BUFFER_BYTES: usize, const MAX_ITEMS: usize> Stream
    for ReadAhead<WrappedStream, BUFFER_BYTES, MAX_ITEMS>
where
    WrappedStream: Stream<Item: BufferedBytes> + Unpin,
{
    type Item = WrappedStream::Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        while this.buffer.is_empty()
            || (this.buffered_bytes < BUFFER_BYTES && this.buffer.len() < MAX_ITEMS)
        {
            match this.stream.poll_next_unpin(cx) {
                Poll::Ready(Some(item)) => {
                    let size = item.buffered_bytes();
                    this.buffered_bytes = this.buffered_bytes.strict_add(size);
                    this.buffer.push_back((item, size));
                }
                Poll::Ready(None) | Poll::Pending => break,
            }
        }

        match this.buffer.pop_front() {
            Some((item, size)) => {
                this.buffered_bytes = this.buffered_bytes.strict_sub(size);
                Poll::Ready(Some(item))
            }
            None if this.stream.is_terminated() => Poll::Ready(None),
            None => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use std::sync::Arc;

    use futures::{FutureExt as _, Stream, StreamExt as _, stream};
    use tokio::{
        sync::oneshot,
        time::{sleep, timeout},
    };

    use crate::tokio::stream::{BufferedBytes, BufferedOrdered, BufferedUnordered, ReadAhead};

    const BUFFER_SIZE: usize = 5;

    async fn async_id(n: usize) -> usize {
        sleep(Duration::from_millis(n as u64)).await;
        n
    }

    /// Polls the next item, failing rather than hanging the test if the
    /// stream holds it back.
    async fn next_or_fail<S>(stream: &mut S) -> Option<S::Item>
    where
        S: Stream + Unpin + Send,
    {
        timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("Stream should yield its next item rather than hold it back.")
    }

    fn ending_source() -> impl Stream<Item = impl Future<Output = usize>> {
        stream::iter([async_id(1), async_id(2), async_id(3)])
    }

    async fn assert_none_when_source_ends<S>(buffered: &mut S)
    where
        S: Stream<Item = usize> + Unpin + Send,
    {
        let mut items = Vec::new();
        for _ in 0..3 {
            items.push(next_or_fail(buffered).await.unwrap());
        }
        items.sort_unstable();
        assert_eq!(items, [1, 2, 3]);

        // After exhaustion, should return `None`
        assert_eq!(next_or_fail(buffered).await, None);
    }

    #[tokio::test]
    async fn ordered_none_when_source_ends() {
        let mut buffered = BufferedOrdered::new(ending_source(), 10);
        assert_none_when_source_ends(&mut buffered).await;
    }

    #[tokio::test]
    async fn unordered_none_when_source_ends() {
        let mut buffered = BufferedUnordered::new(ending_source(), 10);
        assert_none_when_source_ends(&mut buffered).await;
    }

    /// An endless source that counts, in `produced`, how many futures have
    /// been pulled from it.
    fn counting_source(
        produced: Arc<AtomicUsize>,
    ) -> impl Stream<Item = impl Future<Output = usize>> {
        stream::unfold(0usize, move |state| {
            let produced = Arc::clone(&produced);
            async move {
                produced.fetch_add(1, Ordering::SeqCst);
                Some((state, state.strict_add(1)))
            }
        })
        .map(async_id)
    }

    /// Checks that buffering happens without polling (i.e., prefetch works).
    async fn assert_prefetched_up_to_buffer_capacity<S>(buffered: &mut S, produced: &AtomicUsize)
    where
        S: Stream<Item = usize> + Unpin + Send,
    {
        // Wait that the stream pre-buffers the elements without being polled.
        sleep(Duration::from_millis(100)).await;

        let count = produced.load(Ordering::SeqCst);

        // The pre-poll should have filled the buffer
        assert!(
            count >= BUFFER_SIZE,
            "Expected at least {BUFFER_SIZE} prefetched items, got {count}",
        );
        // Now consume them and ensure they are immediately available
        let mut items = Vec::new();
        for _ in 0..BUFFER_SIZE {
            items.push(next_or_fail(buffered).await.unwrap());
        }
        items.sort_unstable();
        assert_eq!(items, (0..BUFFER_SIZE).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn ordered_prefetches_up_to_buffer_capacity() {
        let produced = Arc::new(AtomicUsize::new(0));
        let mut buffered =
            BufferedOrdered::new(counting_source(Arc::clone(&produced)), BUFFER_SIZE);
        assert_prefetched_up_to_buffer_capacity(&mut buffered, &produced).await;
    }

    #[tokio::test]
    async fn unordered_prefetches_up_to_buffer_capacity() {
        let produced = Arc::new(AtomicUsize::new(0));
        let mut buffered =
            BufferedUnordered::new(counting_source(Arc::clone(&produced)), BUFFER_SIZE);
        assert_prefetched_up_to_buffer_capacity(&mut buffered, &produced).await;
    }

    async fn awaited(receiver: oneshot::Receiver<char>) -> char {
        receiver.await.unwrap()
    }

    /// Three futures whose completion the test controls, all in flight at
    /// once.
    fn controlled_source() -> (
        [oneshot::Sender<char>; 3],
        impl Stream<Item = impl Future<Output = char>>,
    ) {
        let (sender_a, receiver_a) = oneshot::channel();
        let (sender_b, receiver_b) = oneshot::channel();
        let (sender_c, receiver_c) = oneshot::channel();
        let source = stream::iter([receiver_a, receiver_b, receiver_c]).map(awaited);
        ([sender_a, sender_b, sender_c], source)
    }

    /// The ordered buffer holds a completed future's output back until every
    /// future pulled before it has completed too.
    #[tokio::test]
    async fn ordered_yields_in_source_order() {
        let ([sender_a, sender_b, sender_c], source) = controlled_source();
        let mut buffered = BufferedOrdered::new(source, 3);

        // `c` is done, but `a` and `b` before it are not, so nothing is
        // yielded.
        sender_c.send('c').unwrap();
        assert_eq!(buffered.next().now_or_never(), None);

        sender_a.send('a').unwrap();
        assert_eq!(next_or_fail(&mut buffered).await, Some('a'));
        // `c` is still held back behind `b`.
        assert_eq!(buffered.next().now_or_never(), None);

        sender_b.send('b').unwrap();
        assert_eq!(next_or_fail(&mut buffered).await, Some('b'));
        assert_eq!(next_or_fail(&mut buffered).await, Some('c'));
        assert_eq!(next_or_fail(&mut buffered).await, None);
    }

    /// The unordered buffer yields each output as soon as its future
    /// completes, whatever position that future had in the source.
    #[tokio::test]
    async fn unordered_yields_in_completion_order() {
        let ([sender_a, sender_b, sender_c], source) = controlled_source();
        let mut buffered = BufferedUnordered::new(source, 3);

        // `c` is done while `a` and `b` before it are not: it is not held back.
        sender_c.send('c').unwrap();
        assert_eq!(next_or_fail(&mut buffered).await, Some('c'));
        // Nothing else has completed yet.
        assert_eq!(buffered.next().now_or_never(), None);

        sender_a.send('a').unwrap();
        assert_eq!(next_or_fail(&mut buffered).await, Some('a'));

        sender_b.send('b').unwrap();
        assert_eq!(next_or_fail(&mut buffered).await, Some('b'));
        assert_eq!(next_or_fail(&mut buffered).await, None);
    }

    type Chunk = Result<Vec<u8>, ()>;

    /// A source of `count` ready chunks of `size` bytes that counts, in
    /// `pulled`, how many have been taken from it.
    fn counting_chunks(
        count: usize,
        size: usize,
        pulled: Arc<AtomicUsize>,
    ) -> impl Stream<Item = Chunk> + Unpin {
        stream::iter((0..count).map(move |i| Ok(vec![u8::try_from(i).unwrap(); size]))).inspect(
            move |_| {
                pulled.fetch_add(1, Ordering::SeqCst);
            },
        )
    }

    /// One poll drains every ready item until the buffer reaches its byte
    /// bound.
    #[tokio::test]
    async fn read_ahead_drains_ready_items_up_to_buffer_bytes() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let mut read_ahead =
            ReadAhead::<_, 25, 1024>::new(counting_chunks(10, 10, Arc::clone(&pulled)));

        assert_eq!(next_or_fail(&mut read_ahead).await, Some(Ok(vec![0; 10])));
        // 10 + 10 bytes is under the bound, so a third chunk was read too.
        assert_eq!(pulled.load(Ordering::SeqCst), 3);

        assert_eq!(next_or_fail(&mut read_ahead).await, Some(Ok(vec![1; 10])));
        // 2 chunks left buffered (20 bytes), so one more was read.
        assert_eq!(pulled.load(Ordering::SeqCst), 4);
    }

    /// An item larger than the whole buffer is still read and yielded.
    #[tokio::test]
    async fn read_ahead_yields_items_larger_than_buffer_bytes() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let mut read_ahead =
            ReadAhead::<_, 5, 1024>::new(counting_chunks(2, 10, Arc::clone(&pulled)));

        assert_eq!(next_or_fail(&mut read_ahead).await, Some(Ok(vec![0; 10])));
        assert_eq!(pulled.load(Ordering::SeqCst), 1);
        assert_eq!(next_or_fail(&mut read_ahead).await, Some(Ok(vec![1; 10])));
        assert_eq!(next_or_fail(&mut read_ahead).await, None);
    }

    /// Items with no payload don't count towards the byte bound, so the item
    /// bound is what stops them from piling up.
    #[tokio::test]
    async fn read_ahead_bounds_items_without_payload() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let mut read_ahead =
            ReadAhead::<_, 1024, 4>::new(counting_chunks(100, 0, Arc::clone(&pulled)));

        assert_eq!(next_or_fail(&mut read_ahead).await, Some(Ok(vec![])));
        assert_eq!(pulled.load(Ordering::SeqCst), 4);

        // 3 left buffered, so one more is read to get back to the bound.
        assert_eq!(next_or_fail(&mut read_ahead).await, Some(Ok(vec![])));
        assert_eq!(pulled.load(Ordering::SeqCst), 5);
    }

    /// Items, errors included, come out in source order, and the stream ends
    /// once both the source and the buffer are empty.
    #[tokio::test]
    async fn read_ahead_keeps_source_order_and_ends() {
        let source: Vec<Chunk> = vec![Ok(vec![1]), Err(()), Ok(vec![2, 2])];
        let read_ahead = ReadAhead::<_, 1024, 1024>::new(stream::iter(source.clone()));

        let items = timeout(Duration::from_secs(5), read_ahead.collect::<Vec<_>>())
            .await
            .expect("Stream should end once the source ends.");

        assert_eq!(items, source);
    }

    /// An item that reports the size its shared cell holds when asked.
    #[derive(Debug)]
    struct Resizing(Arc<AtomicUsize>);

    impl BufferedBytes for Resizing {
        fn buffered_bytes(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// An item is uncounted by the size it was counted at, whatever it reports
    /// once it leaves the buffer.
    #[tokio::test]
    async fn read_ahead_uncounts_the_size_an_item_was_counted_at() {
        let size = Arc::new(AtomicUsize::new(5));
        let source = std::iter::repeat_with(|| Resizing(Arc::clone(&size))).take(3);
        let mut read_ahead = ReadAhead::<_, 1024, 1024>::new(stream::iter(source));

        assert!(next_or_fail(&mut read_ahead).await.is_some());
        size.store(100, Ordering::SeqCst);
        assert!(next_or_fail(&mut read_ahead).await.is_some());
        assert!(next_or_fail(&mut read_ahead).await.is_some());
        assert!(next_or_fail(&mut read_ahead).await.is_none());
    }
}
