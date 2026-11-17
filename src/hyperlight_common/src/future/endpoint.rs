// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Future readers and writers.
//!
//! Each handle wraps one end of a byte stream. Writing the value ends the stream, and the read
//! decodes the value once the stream ends.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll};

use bytes::Bytes;

use super::{FutureValue, MAX_VALUE};
use crate::stream::{Pipe, StreamError, StreamReader};

/// Create a future and return its reader and writer.
pub fn new<T: FutureValue>() -> (FutureReader<T>, FutureWriter<T>) {
    let reader = StreamReader::local();
    let writer = FutureWriter {
        pipe: Arc::clone(reader.pipe()),
        written: false,
        _value: PhantomData,
    };

    (FutureReader::from_stream(reader), writer)
}

/// The read end of a future. Awaiting it reads the value, and dropping it closes it.
pub struct FutureReader<T> {
    reader: StreamReader<u8>,
    _value: PhantomData<fn() -> T>,
}

impl<T> FutureReader<T> {
    /// Create a reader of the value that `reader`'s stream carries.
    pub(crate) fn from_stream(reader: StreamReader<u8>) -> Self {
        Self {
            reader,
            _value: PhantomData,
        }
    }

    /// Return the reader of the stream that carries the value.
    pub(crate) fn into_stream(self) -> StreamReader<u8> {
        self.reader
    }
}

impl<T: FutureValue> IntoFuture for FutureReader<T> {
    type Output = Result<T, StreamError>;
    type IntoFuture = FutureRead<T>;

    fn into_future(self) -> Self::IntoFuture {
        let state = State {
            reader: self.reader,
            buffer: ValueBuffer::Chunk(Bytes::new()),
        };

        FutureRead {
            state: Some(state),
            _value: PhantomData,
        }
    }
}

/// The read of a future's value, which awaiting a [`FutureReader`] runs.
///
/// It reads the stream to its end, then decodes the bytes. It takes each chunk out of the stream
/// as it arrives. A peer sends at most a window of unread bytes, and a value can exceed the
/// window. Taking the chunks lets the peer send the rest.
///
/// * An aborted stream fails with [`StreamError::Aborted`].
/// * More than [`MAX_VALUE`] bytes fail with [`StreamError::ValueTooLarge`] before the end.
/// * Bytes that do not decode fail with [`StreamError::InvalidValue`].
///
/// Completing or dropping the read closes its stream reader.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct FutureRead<T> {
    state: Option<State>,
    _value: PhantomData<fn() -> T>,
}

/// The reader and buffered value retained between polls.
struct State {
    reader: StreamReader<u8>,
    buffer: ValueBuffer,
}

impl<T: FutureValue> Future for FutureRead<T> {
    type Output = Result<T, StreamError>;

    /// Take chunks until the stream ends, then decode them.
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        let Some(mut state) = this.state.take() else {
            return Poll::Ready(Err(StreamError::ReaderClosed));
        };

        loop {
            match state.reader.pipe().poll_read_chunk(cx) {
                Poll::Ready(Ok(Some(chunk))) => state.buffer.push(chunk)?,
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    this.state = Some(state);
                    return Poll::Pending;
                }
            }
        }

        drop(state.reader);
        Poll::Ready(T::decode(state.buffer.into_bytes()).ok_or(StreamError::InvalidValue))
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
    pipe: Arc<Pipe>,
    written: bool,
    _value: PhantomData<fn(T)>,
}

impl<T: FutureValue> FutureWriter<T> {
    /// Write `value` and end the future.
    ///
    /// The write never waits for room. It appends the value's bytes whatever the stream's
    /// capacity.
    pub fn write(mut self, value: T) -> Result<(), StreamError> {
        let mut bytes = value.encode();

        if bytes.len() > MAX_VALUE {
            return Err(StreamError::ValueTooLarge);
        }

        self.pipe.write_last(&mut bytes)?;
        self.written = true;
        Ok(())
    }
}

impl<T> Drop for FutureWriter<T> {
    fn drop(&mut self) {
        if !self.written {
            self.pipe.abort_writer();
        }
    }
}

impl<T> fmt::Debug for FutureReader<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FutureReader")
            .field("reader", &self.reader)
            .finish()
    }
}

impl<T> fmt::Debug for FutureRead<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("FutureRead");

        if let Some(state) = &self.state {
            debug
                .field("reader", &state.reader)
                .field("len", &state.buffer.len());
        }

        debug.finish()
    }
}

impl<T> fmt::Debug for FutureWriter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FutureWriter")
            .field("pipe", &Arc::as_ptr(&self.pipe))
            .finish()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use core::pin::pin;
    use core::task::Waker;

    use super::*;
    use crate::stream;

    /// Poll `future` once with a waker that does nothing.
    fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
        pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn bytes_value_crosses() {
        let (reader, writer) = new::<Bytes>();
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
    fn string_value_crosses() {
        let (reader, writer) = new::<String>();

        assert_eq!(writer.write(String::from("ab")), Ok(()));
        assert_eq!(
            poll_once(reader.into_future()),
            Poll::Ready(Ok(String::from("ab")))
        );
    }

    #[test]
    fn unit_value_crosses() {
        let (reader, writer) = new::<()>();

        assert_eq!(writer.write(()), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(())));
    }

    #[test]
    fn writer_drop_aborts() {
        let (reader, writer) = new::<()>();

        drop(writer);
        assert_eq!(
            poll_once(reader.into_future()),
            Poll::Ready(Err(StreamError::Aborted))
        );
    }

    #[test]
    fn reader_close_fails_the_write() {
        let (reader, writer) = new::<String>();

        drop(reader);
        assert_eq!(
            writer.write(String::from("ab")),
            Err(StreamError::ReaderClosed)
        );
    }

    #[test]
    fn reader_close_fails_a_unit_write() {
        let (reader, writer) = new::<()>();

        drop(reader);
        assert_eq!(writer.write(()), Err(StreamError::ReaderClosed));
    }

    #[test]
    fn value_at_the_bound_crosses() {
        let (reader, writer) = new::<Vec<u8>>();
        let value = vec![7; MAX_VALUE];

        assert_eq!(writer.write(value.clone()), Ok(()));
        assert_eq!(poll_once(reader.into_future()), Poll::Ready(Ok(value)));
    }

    #[test]
    fn oversized_write_fails_and_aborts() {
        let (reader, writer) = new::<Vec<u8>>();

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
}
