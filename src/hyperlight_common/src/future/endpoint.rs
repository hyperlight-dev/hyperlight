// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Future readers and writers.
//!
//! A future's ends share a slot. The writer puts the value in the slot, and the reader takes it.
//! A reader that crosses a call becomes the reader of a stream that carries the value's bytes.
//! The slot then holds the stream's pipe, and the write encodes the value to it.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::{fmt, mem};

use bytes::Bytes;

use super::{FutureValue, MAX_VALUE};
use crate::stream::sync::Mutex;
use crate::stream::{EndState, Pipe, StreamError, StreamReader};

const _: () = {
    const fn send_sync<T: Send + Sync>() {}

    send_sync::<FutureReader<()>>();
    send_sync::<FutureRead<()>>();
    send_sync::<FutureWriter<()>>();
};

/// Encodes a value to the bytes that carry it across a call, or returns `None` when the value
/// cannot reach the reader.
type Encode<T> = Box<dyn FnOnce(T) -> Option<Bytes> + Send>;

/// Decodes a value from the bytes that carried it across a call, or returns `None` when they
/// hold no valid value.
type Decode<T> = Box<dyn FnOnce(Bytes) -> Option<T> + Send + Sync>;

/// Create a future and return its reader and writer.
pub fn new<T>() -> (FutureReader<T>, FutureWriter<T>) {
    let slot = Arc::new(Mutex::new(State::Waiting(None)));

    let reader = FutureReader {
        inner: Reader::Local(LocalReader(Arc::clone(&slot))),
    };

    (reader, FutureWriter { slot })
}

/// The state of a future's slot.
enum State<T> {
    /// The writer has not written. Holds the waker of a pending read.
    Waiting(Option<Waker>),
    /// The writer wrote a value that the reader has not taken.
    Ready(T),
    /// The writer dropped without writing.
    Aborted,
    /// The reader took the value or closed, or the value went to a stream.
    Closed,
    /// The reader crossed a call before the write. The write encodes the value to `pipe`, whose
    /// writer end the slot owns.
    Forwarding { pipe: Arc<Pipe>, encode: Encode<T> },
}

/// The read end of a future. Awaiting it reads the value, and dropping it closes it.
pub struct FutureReader<T> {
    inner: Reader<T>,
}

/// Where a [`FutureReader`] reads the value.
enum Reader<T> {
    /// The future's slot.
    Local(LocalReader<T>),
    /// A stream that carries the value's bytes from the peer.
    Stream {
        /// The payload type that the stream's bytes encode.
        ty: PayloadType,
        /// The read end of the stream, which crosses again when the future crosses as `ty`.
        reader: StreamReader<u8>,
        /// Decodes the value from the stream's bytes.
        decode: Decode<T>,
    },
}

/// The payload type of a future that crosses a call, named in WIT syntax.
///
/// A received [`FutureReader`] crosses again only as the payload type that it arrived as, since
/// its stream carries the bytes that the peer encoded. Bindings name resources by their table
/// index, so payload types that share a Rust type, such as two resources with the same host
/// type, get different names.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadType(&'static str);

impl PayloadType {
    /// Names the payload types that cross as their [`FutureValue`] encoding.
    pub const RAW: Self = Self("");

    /// Name a payload type, such as `own<3>` for the resource with table index 3.
    pub const fn named(name: &'static str) -> Self {
        Self(name)
    }

    /// Return a codec that encodes or decodes values of this payload type with `op`.
    pub fn with<F>(self, op: F) -> Codec<F> {
        Codec { ty: self, op }
    }
}

/// An encoder or decoder of a future's value, and the payload type that it encodes.
#[doc(hidden)]
pub struct Codec<F> {
    ty: PayloadType,
    op: F,
}

impl<T: FutureValue + 'static> FutureReader<T> {
    /// Create a reader of the value that `reader`'s stream carries.
    pub(crate) fn from_stream(reader: StreamReader<u8>) -> Self {
        Self::from_stream_with(reader, PayloadType::RAW.with(T::decode))
    }

    /// Return the reader of a stream that carries the value.
    pub(crate) fn into_stream(self) -> StreamReader<u8> {
        self.into_stream_with(PayloadType::RAW.with(T::encode))
    }
}

impl<T> FutureReader<T> {
    /// Create a reader of the value that `reader`'s stream carries, which `codec` decodes.
    ///
    /// Call parameters, returns and generated bindings carry a future as its stream.
    #[doc(hidden)]
    pub fn from_stream_with(
        reader: StreamReader<u8>,
        codec: Codec<impl FnOnce(Bytes) -> Option<T> + Send + Sync + 'static>,
    ) -> Self {
        Self {
            inner: Reader::Stream {
                reader,
                ty: codec.ty,
                decode: Box::new(codec.op),
            },
        }
    }

    /// Return the reader of a stream that carries the value, which `codec` encodes.
    ///
    /// A reader from [`from_stream_with`](Self::from_stream_with) with the same [`PayloadType`]
    /// returns its stream, which carries the bytes that the peer encoded. A reader with another
    /// [`PayloadType`] closes, and the returned stream aborts.
    #[doc(hidden)]
    pub fn into_stream_with(
        self,
        codec: Codec<impl FnOnce(T) -> Bytes + Clone + Send + 'static>,
    ) -> StreamReader<u8> {
        let Codec { ty, op: encode } = codec;

        self.into_stream_split(ty.with((encode.clone(), move |value| Some(encode(value)))))
    }

    /// Return the reader of a stream that carries the value, which `codec` encodes.
    ///
    /// `codec` holds `ready`, which encodes a value written before this call, and `pending`,
    /// which encodes a later one. `pending` returns `None` when the value cannot reach the
    /// reader, which fails the write with [`StreamError::ReaderClosed`].
    ///
    /// A reader from [`from_stream_with`](Self::from_stream_with) with the same [`PayloadType`]
    /// returns its stream, which carries the bytes that the peer encoded. A reader with another
    /// [`PayloadType`] closes, and the returned stream aborts.
    #[doc(hidden)]
    pub fn into_stream_split(
        self,
        codec: Codec<(
            impl FnOnce(T) -> Bytes,
            impl FnOnce(T) -> Option<Bytes> + Send + 'static,
        )>,
    ) -> StreamReader<u8> {
        let (ready, pending) = codec.op;

        match self.inner {
            Reader::Local(local) => local.into_stream_split(ready, Box::new(pending)),
            Reader::Stream { reader, ty, .. } if ty == codec.ty => reader,
            Reader::Stream { reader: other, .. } => {
                // The peer encoded the bytes as another payload type with the same Rust type,
                // such as another resource with the same host type.
                other.close();

                let reader = StreamReader::local();
                reader.pipe().abort_writer();
                reader
            }
        }
    }

    /// Return `encode`, which encodes this reader's value with the table `table`.
    ///
    /// Bindings cannot name the types of the value and the table, so this call infers the types
    /// of `encode`'s parameters.
    #[doc(hidden)]
    pub fn encoder<R, F>(&self, _table: &R, encode: F) -> F
    where
        F: Fn(&mut R, T) -> Bytes + Copy,
    {
        encode
    }

    /// Return `encode`, which encodes this reader's value.
    ///
    /// Bindings cannot name the type of the value, so this call infers the type of `encode`'s
    /// parameter. [`PayloadType::with`] does not, since it takes any `op`.
    #[doc(hidden)]
    pub fn value_encoder<F>(&self, encode: F) -> F
    where
        F: FnOnce(T) -> Bytes,
    {
        encode
    }
}

impl<T> IntoFuture for FutureReader<T> {
    type Output = Result<T, StreamError>;
    type IntoFuture = FutureRead<T>;

    fn into_future(self) -> Self::IntoFuture {
        let inner = match self.inner {
            Reader::Local(local) => Read::Local(local),
            Reader::Stream { reader, decode, .. } => {
                let state = ReadState {
                    reader,
                    buffer: ValueBuffer::Chunk(Bytes::new()),
                    decode,
                };

                Read::Stream(StreamRead { state: Some(state) })
            }
        };

        FutureRead { inner }
    }
}

/// The read of a future's value, which awaiting a [`FutureReader`] runs.
///
/// A writer dropped without writing fails the read with [`StreamError::Aborted`]. A reader from
/// the peer decodes the value from a stream:
///
/// * An aborted stream fails with [`StreamError::Aborted`].
/// * More than [`MAX_VALUE`] bytes fail with [`StreamError::ValueTooLarge`] before the end.
/// * Bytes that do not decode fail with [`StreamError::InvalidValue`].
///
/// Completing or dropping the read closes the future.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct FutureRead<T> {
    inner: Read<T>,
}

/// How a [`FutureRead`] reads the value.
enum Read<T> {
    /// Take it from the future's slot.
    Local(LocalReader<T>),
    /// Decode it from a stream.
    Stream(StreamRead<T>),
}

impl<T> Future for FutureRead<T> {
    type Output = Result<T, StreamError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.get_mut().inner {
            Read::Local(local) => local.poll_read(cx),
            Read::Stream(stream) => stream.poll_read(cx),
        }
    }
}

/// A reader of a future's slot. Dropping it closes the future.
struct LocalReader<T>(Arc<Mutex<State<T>>>);

impl<T> LocalReader<T> {
    /// Take the value, or store the task's waker until the writer writes or drops.
    ///
    /// A stored waker that wakes the same task stays. A replaced waker drops after the lock is
    /// released, since dropping it can run code that takes the lock.
    fn poll_read(&self, cx: &mut Context<'_>) -> Poll<Result<T, StreamError>> {
        let mut state = self.0.lock();

        match mem::replace(&mut *state, State::Closed) {
            State::Ready(value) => Poll::Ready(Ok(value)),
            State::Waiting(Some(waker)) if waker.will_wake(cx.waker()) => {
                *state = State::Waiting(Some(waker));
                Poll::Pending
            }
            State::Waiting(stale) => {
                *state = State::Waiting(Some(cx.waker().clone()));
                drop(state);
                drop(stale);
                Poll::Pending
            }
            // The writer dropped without writing, or the read already took the value.
            old => {
                *state = old;
                Poll::Ready(Err(StreamError::Aborted))
            }
        }
    }

    /// Return the reader of a stream that carries the value.
    ///
    /// * Before the write, the slot holds the stream's pipe and `pending`, and the write goes
    ///   to the stream.
    /// * A written value goes to the stream at once, encoded with `ready`.
    /// * A writer dropped without writing aborts the stream.
    ///
    /// A value over [`MAX_VALUE`] bytes aborts the stream.
    fn into_stream_split(
        self,
        ready: impl FnOnce(T) -> Bytes,
        pending: Encode<T>,
    ) -> StreamReader<u8> {
        let reader = StreamReader::local();
        let pipe = Arc::clone(reader.pipe());
        let mut state = self.0.lock();

        match mem::replace(&mut *state, State::Closed) {
            State::Waiting(_) => {
                *state = State::Forwarding {
                    pipe,
                    encode: pending,
                };
            }
            State::Ready(value) => {
                drop(state);
                // The stream's reader sees an oversized value as an abort.
                let _ = forward(&pipe, |value| Some(ready(value)), value);
            }
            _ => {
                drop(state);
                pipe.abort_writer();
            }
        }

        reader
    }
}

impl<T> Drop for LocalReader<T> {
    /// Close the future. An unread value drops after the lock is released.
    ///
    /// A slot that holds a stream's writer stays, since the reader went to the stream.
    fn drop(&mut self) {
        let mut state = self.0.lock();

        if let State::Forwarding { .. } = *state {
            return;
        }

        let old = mem::replace(&mut *state, State::Closed);
        drop(state);
        drop(old);
    }
}

/// A read that decodes a value from a stream.
///
/// It takes each chunk out of the stream as it arrives. A peer sends at most a window of unread
/// bytes, and a value can exceed the window. Taking the chunks lets the peer send the rest.
struct StreamRead<T> {
    state: Option<ReadState<T>>,
}

/// The reader, buffered value and decoder retained between polls.
struct ReadState<T> {
    reader: StreamReader<u8>,
    buffer: ValueBuffer,
    decode: Decode<T>,
}

impl<T> StreamRead<T> {
    /// Take chunks until the stream ends, then close the reader and decode them.
    ///
    /// The reader also closes when the read fails. A read that completed fails with
    /// [`StreamError::ReaderClosed`].
    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<T, StreamError>> {
        let Some(mut state) = self.state.take() else {
            return Poll::Ready(Err(StreamError::ReaderClosed));
        };

        loop {
            match state.reader.pipe().poll_read_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => state.buffer.push(chunk)?,
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    self.state = Some(state);
                    return Poll::Pending;
                }
            }
        }

        drop(state.reader);
        let value = (state.decode)(state.buffer.into_bytes());
        Poll::Ready(value.ok_or(StreamError::InvalidValue))
    }
}

/// A single chunk keeps its storage. Fragmented values share one bounded allocation.
enum ValueBuffer {
    Chunk(Bytes),
    Coalesced(Vec<u8>),
}

impl ValueBuffer {
    /// Number of encoded bytes received so far.
    fn len(&self) -> usize {
        match self {
            Self::Chunk(first) => first.len(),
            Self::Coalesced(bytes) => bytes.len(),
        }
    }

    /// Retain the first chunk, then grow a contiguous buffer up to the value limit.
    fn push(&mut self, chunk: Bytes) -> Result<(), StreamError> {
        let len = self.len() + chunk.len();

        if len > MAX_VALUE {
            return Err(StreamError::ValueTooLarge);
        }

        let capacity = || len.next_power_of_two().min(MAX_VALUE);

        match self {
            Self::Chunk(first) if first.is_empty() => *first = chunk,
            Self::Chunk(first) => {
                let mut bytes = Vec::with_capacity(capacity());
                bytes.extend_from_slice(first);
                bytes.extend_from_slice(&chunk);
                *self = Self::Coalesced(bytes);
            }
            Self::Coalesced(bytes) => {
                if len > bytes.capacity() {
                    bytes.reserve_exact(capacity() - bytes.len());
                }

                bytes.extend_from_slice(&chunk);
            }
        }

        Ok(())
    }

    /// Transfer the encoded value to its decoder without copying it.
    fn into_bytes(self) -> Bytes {
        match self {
            Self::Chunk(first) => first,
            Self::Coalesced(bytes) => Bytes::from(bytes),
        }
    }
}

/// The write end of a future. Dropping it unwritten aborts it.
///
/// The reader of an aborted future fails with [`StreamError::Aborted`].
pub struct FutureWriter<T> {
    slot: Arc<Mutex<State<T>>>,
}

impl<T> FutureWriter<T> {
    /// Write `value` and end the future.
    ///
    /// The write never waits. When the reader crossed a call, the write encodes the value and
    /// appends its bytes to the stream whatever the stream's capacity.
    ///
    /// * A closed reader fails the write with [`StreamError::ReaderClosed`]. A crossed value drops
    ///   unencoded.
    /// * A crossing value over [`MAX_VALUE`] bytes fails the write with
    ///   [`StreamError::ValueTooLarge`] and aborts the future.
    pub fn write(self, value: T) -> Result<(), StreamError> {
        let mut state = self.slot.lock();

        match mem::replace(&mut *state, State::Closed) {
            State::Waiting(waker) => {
                *state = State::Ready(value);
                drop(state);

                if let Some(waker) = waker {
                    waker.wake();
                }

                Ok(())
            }
            State::Forwarding { pipe, encode } => {
                drop(state);
                forward(&pipe, encode, value)
            }
            _ => Err(StreamError::ReaderClosed),
        }
    }
}

impl<T> Drop for FutureWriter<T> {
    /// Abort the future unless the write ended it.
    fn drop(&mut self) {
        let mut state = self.slot.lock();

        match mem::replace(&mut *state, State::Closed) {
            State::Waiting(waker) => {
                *state = State::Aborted;
                drop(state);

                if let Some(waker) = waker {
                    waker.wake();
                }
            }
            State::Forwarding { pipe, .. } => {
                drop(state);
                pipe.abort_writer();
            }
            old => {
                *state = old;
            }
        }
    }
}

/// Encode `value` with `encode`, append its bytes to `pipe`, and end its writer end.
///
/// Every outcome ends the writer end once, since each end notifies the reader.
///
/// * A closed reader fails before the encode. The value drops here, so its resources never
///   enter a table.
/// * An encode that returns `None` fails like a closed reader.
/// * Bytes over [`MAX_VALUE`] abort the stream, since its reader would reject them.
fn forward<T>(
    pipe: &Pipe,
    encode: impl FnOnce(T) -> Option<Bytes>,
    value: T,
) -> Result<(), StreamError> {
    if pipe.state().reader != EndState::Open {
        pipe.abort_writer();
        return Err(StreamError::ReaderClosed);
    }

    let Some(mut bytes) = encode(value) else {
        pipe.abort_writer();
        return Err(StreamError::ReaderClosed);
    };

    if bytes.len() > MAX_VALUE {
        pipe.abort_writer();
        return Err(StreamError::ValueTooLarge);
    }

    pipe.write_last(&mut bytes)
        .inspect_err(|_| pipe.abort_writer())
}

impl<T> fmt::Debug for FutureReader<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("FutureReader");

        match &self.inner {
            Reader::Local(local) => debug.field("slot", &Arc::as_ptr(&local.0)),
            Reader::Stream { reader, .. } => debug.field("reader", reader),
        };

        debug.finish()
    }
}

impl<T> fmt::Debug for FutureRead<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("FutureRead");

        match &self.inner {
            Read::Local(local) => debug.field("slot", &Arc::as_ptr(&local.0)),
            Read::Stream(StreamRead { state: Some(state) }) => debug
                .field("reader", &state.reader)
                .field("len", &state.buffer.len()),
            Read::Stream(StreamRead { state: None }) => &mut debug,
        };

        debug.finish()
    }
}

impl<T> fmt::Debug for FutureWriter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FutureWriter")
            .field("slot", &Arc::as_ptr(&self.slot))
            .finish()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::task::Wake;
    use core::pin::pin;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::stream;

    /// Poll `future` once with a waker that does nothing.
    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    /// Carry `reader` across a call as its stream.
    fn cross<T: FutureValue + 'static>(reader: FutureReader<T>) -> FutureReader<T> {
        FutureReader::from_stream(reader.into_stream())
    }

    /// A waker that counts its wakes.
    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Counter {
        fn waker() -> (Arc<Self>, Waker) {
            let counter = Arc::new(Self::default());
            let waker = Waker::from(Arc::clone(&counter));

            (counter, waker)
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn local_value_reads() {
        let (reader, writer) = new::<u32>();

        assert_eq!(writer.write(7), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(7)));
    }

    #[test]
    fn read_wakes_on_the_write() {
        let (reader, writer) = new::<u32>();
        let (counter, waker) = Counter::waker();
        let mut cx = Context::from_waker(&waker);
        let mut read = reader.into_future();

        assert_eq!(Pin::new(&mut read).poll(&mut cx), Poll::Pending);
        assert_eq!(writer.write(7), Ok(()));
        assert_eq!(counter.count(), 1);
        assert_eq!(Pin::new(&mut read).poll(&mut cx), Poll::Ready(Ok(7)));
    }

    #[test]
    fn writer_drop_wakes_and_aborts_the_read() {
        let (reader, writer) = new::<u32>();
        let (counter, waker) = Counter::waker();
        let mut cx = Context::from_waker(&waker);
        let mut read = reader.into_future();

        assert_eq!(Pin::new(&mut read).poll(&mut cx), Poll::Pending);
        drop(writer);
        assert_eq!(counter.count(), 1);
        assert_eq!(
            Pin::new(&mut read).poll(&mut cx),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }

    #[test]
    fn reader_close_fails_the_write() {
        let (reader, writer) = new::<u32>();

        drop(reader);
        assert_eq!(writer.write(7), Err(StreamError::ReaderClosed));
    }

    #[test]
    fn reader_close_drops_the_unread_value() {
        let (reader, writer) = new();
        let value = Arc::new(());

        assert_eq!(writer.write(Arc::clone(&value)), Ok(()));
        assert_eq!(Arc::strong_count(&value), 2);

        drop(reader);
        assert_eq!(Arc::strong_count(&value), 1);
    }

    #[test]
    fn local_value_has_no_size_bound() {
        let (reader, writer) = new::<Vec<u8>>();
        let value = vec![7; MAX_VALUE + 1];

        assert_eq!(writer.write(value.clone()), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(value)));
    }

    #[test]
    fn value_written_before_crossing_crosses() {
        let (reader, writer) = new::<String>();

        assert_eq!(writer.write(String::from("ab")), Ok(()));
        assert_eq!(
            poll_once(cross(reader).into_future()),
            Poll::Ready(Ok(String::from("ab")))
        );
    }

    #[test]
    fn value_written_after_crossing_crosses() {
        let (reader, writer) = new::<String>();
        let reader = cross(reader);

        assert_eq!(writer.write(String::from("ab")), Ok(()));
        assert_eq!(
            poll_once(reader.into_future()),
            Poll::Ready(Ok(String::from("ab")))
        );
    }

    #[test]
    fn unit_value_crosses() {
        let (reader, writer) = new::<()>();
        let reader = cross(reader);

        assert_eq!(writer.write(()), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(())));
    }

    #[test]
    fn bytes_value_crosses() {
        let (reader, writer) = new::<Bytes>();
        let reader = cross(reader);
        let bytes = Bytes::from_static(b"ab");
        let start = bytes.as_ptr();

        assert_eq!(writer.write(bytes), Ok(()));
        let Poll::Ready(Ok(value)) = poll_once(reader.into_future()) else {
            panic!("expected the written value");
        };

        assert_eq!(value, b"ab"[..]);
        assert_eq!(value.as_ptr(), start);
    }

    #[test]
    fn writer_drop_before_crossing_aborts() {
        let (reader, writer) = new::<()>();

        drop(writer);
        assert_eq!(
            poll_once(cross(reader).into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }

    #[test]
    fn writer_drop_after_crossing_aborts() {
        let (reader, writer) = new::<()>();
        let reader = cross(reader);

        drop(writer);
        assert_eq!(
            poll_once(reader.into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }

    #[test]
    fn stream_close_fails_a_forwarded_write_before_the_encode() {
        let (reader, writer) = new::<u32>();
        let encodes = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&encodes);

        drop(reader.into_stream_with(U32.with(move |value| {
            counted.fetch_add(1, Ordering::SeqCst);
            encode_u32(value)
        })));

        assert_eq!(writer.write(7), Err(StreamError::ReaderClosed));
        assert_eq!(encodes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn value_at_the_bound_crosses() {
        let (reader, writer) = new::<Vec<u8>>();
        let reader = cross(reader);
        let value = vec![7; MAX_VALUE];

        assert_eq!(writer.write(value.clone()), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(value)));
    }

    #[test]
    fn oversized_forwarded_write_fails_and_aborts() {
        let (reader, writer) = new::<Vec<u8>>();
        let reader = cross(reader);

        assert_eq!(
            writer.write(vec![7; MAX_VALUE + 1]),
            Err(StreamError::ValueTooLarge)
        );
        assert_eq!(
            poll_once(reader.into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }

    #[test]
    fn oversized_local_value_aborts_the_crossing() {
        let (reader, writer) = new::<Vec<u8>>();

        assert_eq!(writer.write(vec![7; MAX_VALUE + 1]), Ok(()));
        assert_eq!(
            poll_once(cross(reader).into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }

    #[test]
    fn received_reader_crosses_as_its_stream() {
        let (reader, _writer) = stream::new();
        let pipe = Arc::clone(reader.pipe());

        let reader = FutureReader::<String>::from_stream(reader);
        let out = reader.into_stream();

        assert!(Arc::ptr_eq(out.pipe(), &pipe));
    }

    #[test]
    fn received_reader_crossing_as_another_payload_type_aborts() {
        let (reader, mut writer) = stream::new();

        let reader =
            FutureReader::from_stream_with(reader, PayloadType::named("own<0>").with(decode_u32));
        let out = reader.into_stream_with(U32.with(encode_u32));
        let out = FutureReader::from_stream_with(out, U32.with(decode_u32));

        assert_eq!(
            poll_once(out.into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
        assert_eq!(
            poll_once(writer.write(b"a")),
            Poll::Ready(Err(StreamError::ReaderClosed))
        );
    }

    #[test]
    fn read_fails_past_the_bound_before_the_end() {
        let (reader, mut writer) = stream::new();
        let mut read = FutureReader::<Bytes>::from_stream(reader).into_future();

        // The stream's window holds the whole bound.
        assert_eq!(
            poll_once(writer.write_all(&[7; MAX_VALUE])),
            Poll::Ready(Ok(()))
        );
        assert_eq!(poll_once(&mut read), Poll::Pending);
        assert_eq!(poll_once(writer.write(b"a")), Poll::Ready(Ok(1)));
        assert_eq!(
            poll_once(&mut read),
            Poll::Ready(Err(StreamError::ValueTooLarge))
        );
        assert_eq!(
            poll_once(writer.write(b"b")),
            Poll::Ready(Err(StreamError::ReaderClosed))
        );
    }

    #[test]
    fn invalid_utf8_fails_the_read() {
        let (reader, mut writer) = stream::new();

        assert_eq!(poll_once(writer.write(&[0xff])), Poll::Ready(Ok(1)));
        writer.close();

        let read = FutureReader::<String>::from_stream(reader).into_future();
        assert_eq!(poll_once(read), Poll::Ready(Err(StreamError::InvalidValue)));
    }

    #[test]
    fn trailing_bytes_fail_a_unit_read() {
        let (reader, mut writer) = stream::new();

        assert_eq!(poll_once(writer.write(b"a")), Poll::Ready(Ok(1)));
        writer.close();

        let read = FutureReader::<()>::from_stream(reader).into_future();
        assert_eq!(poll_once(read), Poll::Ready(Err(StreamError::InvalidValue)));
    }

    #[test]
    fn abort_after_bytes_fails_the_read() {
        let (reader, mut writer) = stream::new();
        let mut read = FutureReader::<Bytes>::from_stream(reader).into_future();
        let chunk = Bytes::from(b"ab".to_vec());

        assert_eq!(
            poll_once(writer.write_chunk(chunk.clone())),
            Poll::Ready(Ok(()))
        );
        assert_eq!(poll_once(&mut read), Poll::Pending);

        writer.abort();

        assert_eq!(poll_once(&mut read), Poll::Ready(Err(StreamError::Aborted)));
        assert!(chunk.is_unique());
    }

    #[test]
    fn fragmented_read_releases_chunk_owners_before_eof() {
        let (reader, mut writer) = stream::new();
        let mut read = FutureReader::<String>::from_stream(reader).into_future();
        let first = Bytes::from(b"ab".to_vec());
        let second = Bytes::from(b"cd".to_vec());

        assert_eq!(
            poll_once(writer.write_chunk(first.clone())),
            Poll::Ready(Ok(()))
        );
        assert_eq!(poll_once(&mut read), Poll::Pending);
        assert_eq!(
            poll_once(writer.write_chunk(second.clone())),
            Poll::Ready(Ok(()))
        );
        assert_eq!(poll_once(&mut read), Poll::Pending);
        assert!(first.is_unique());
        assert!(second.is_unique());

        assert_eq!(poll_once(writer.write(b"ef")), Poll::Ready(Ok(2)));
        writer.close();
        assert_eq!(poll_once(read), Poll::Ready(Ok(String::from("abcdef"))));
    }

    /// Encode a `u32`, which has no `FutureValue` impl.
    fn encode_u32(value: u32) -> Bytes {
        Bytes::copy_from_slice(&value.to_le_bytes())
    }

    /// Decode a `u32` that [`encode_u32`] encoded.
    fn decode_u32(bytes: Bytes) -> Option<u32> {
        <[u8; 4]>::try_from(&bytes[..]).ok().map(u32::from_le_bytes)
    }

    /// The payload type that [`encode_u32`] encodes.
    const U32: PayloadType = PayloadType::named("u32");

    #[test]
    fn u32_value_crosses() {
        let (reader, writer) = new::<u32>();
        let stream = reader.into_stream_with(U32.with(encode_u32));
        let reader = FutureReader::from_stream_with(stream, U32.with(decode_u32));

        assert_eq!(writer.write(7), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(7)));
    }

    #[test]
    fn value_written_before_crossing_uses_the_ready_encoder() {
        let (reader, writer) = new::<u32>();

        assert_eq!(writer.write(7), Ok(()));

        let stream = reader.into_stream_split(U32.with((encode_u32, |_| None)));
        let reader = FutureReader::from_stream_with(stream, U32.with(decode_u32));

        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(7)));
    }

    #[test]
    fn value_written_after_crossing_uses_the_pending_encoder() {
        let (reader, writer) = new::<u32>();
        let stream =
            reader.into_stream_split(U32.with((|_| Bytes::new(), |value| Some(encode_u32(value)))));
        let reader = FutureReader::from_stream_with(stream, U32.with(decode_u32));

        assert_eq!(writer.write(7), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(7)));
    }

    #[test]
    fn failed_pending_encode_fails_the_write_and_aborts() {
        let (reader, writer) = new::<u32>();
        let stream = reader.into_stream_split(U32.with((encode_u32, |_| None)));
        let reader = FutureReader::from_stream_with(stream, U32.with(decode_u32));

        assert_eq!(writer.write(7), Err(StreamError::ReaderClosed));
        assert_eq!(
            poll_once(reader.into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }
}
