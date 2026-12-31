// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//! Helpers for tests with byte streams.

use std::assert_matches;
use std::task::Poll;

use hyperlight_host::stream::{self, StreamReader};

use super::poll_once;

/// A reader of `data` whose writer has closed.
pub fn closed_stream(data: &[u8]) -> StreamReader<u8> {
    let (reader, mut writer) = stream::new();

    assert_matches!(poll_once(writer.write_all(data)), Poll::Ready(Ok(())));
    writer.close();
    reader
}

/// Append the chunks that `reader` holds to `bytes`, and return whether the stream ended.
pub fn read_received(reader: &mut StreamReader<u8>, bytes: &mut Vec<u8>) -> bool {
    loop {
        match poll_once(reader.read_chunk()) {
            Poll::Ready(Ok(Some(chunk))) => bytes.extend_from_slice(&chunk),
            Poll::Ready(Ok(None)) => return true,
            Poll::Ready(Err(error)) => panic!("stream failed: {error}"),
            Poll::Pending => return false,
        }
    }
}

/// Read the bytes that `reader` holds through the end of its stream.
pub fn read_ended(reader: &mut StreamReader<u8>) -> Vec<u8> {
    let mut bytes = Vec::new();

    assert!(
        read_received(reader, &mut bytes),
        "the stream has not ended"
    );
    bytes
}
