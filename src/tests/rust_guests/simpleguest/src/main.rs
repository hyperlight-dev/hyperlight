// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

#![no_std]
#![no_main]
const DEFAULT_GUEST_SCRATCH_SIZE: i32 = 0x40000; // default scratch size
const MAX_BUFFER_SIZE: usize = 1024;
// ^^^ arbitrary value for max buffer size
// to support allocations when we'd get a
// stack overflow. This can be removed once
// we have proper stack guards in place.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use alloc::{format, vec};
use core::alloc::Layout;
use core::ffi::c_char;
use core::future::{Future, IntoFuture};
use core::hint::black_box;
use core::pin::pin;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use core::task::{Poll, Waker};

use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::{
    Bytes, Value, ValueType, Values, smallvec,
};
use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
use hyperlight_common::flatbuffer_wrappers::guest_log_level::LogLevel;
use hyperlight_common::flatbuffer_wrappers::util::byte_chunks_from_vec;
use hyperlight_common::func::{Error as FuncError, ParameterValueRef, SupportedType, ValueTuple};
use hyperlight_common::log_level::GuestLogFilter;
use hyperlight_common::vmem::{BasicMapping, MappingKind, PAGE_SIZE};
use hyperlight_guest::error::{HyperlightGuestError, Result};
use hyperlight_guest::exit::{abort_with_code, abort_with_code_and_message};
use hyperlight_guest::future::{self, FutureReader};
use hyperlight_guest::stream::{self, StreamError, StreamReader, StreamWriter};
use hyperlight_guest::transport::with_ctx;
#[cfg(target_arch = "x86_64")]
use hyperlight_guest_bin::exception::arch::{Context, ExceptionInfo};
use hyperlight_guest_bin::host_comm::{call_host, call_host_dynamic, post_host};
use hyperlight_guest_bin::memory::malloc;
use hyperlight_guest_bin::{guest_function, guest_logger, host_function};
// `log` is intentionally kept here: the LogMessage guest function exercises the
// guest-side `log` crate path to verify that guests using `log` are still supported.
use log::LevelFilter;
use tracing::{Span, instrument};

extern crate hyperlight_guest;

static mut BIGARRAY: [i32; 1024 * 1024] = [0; 1024 * 1024];
// Exception handler test state
static HANDLER_INVOCATION_COUNT: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "x86_64")]
const TEST_R9_VALUE: u64 = 0x1234567890ABCDEF;
#[cfg(target_arch = "x86_64")]
const TEST_R9_MODIFIED_VALUE: u64 = 0xBADC0FFEE;
#[cfg(target_arch = "x86_64")]
const TEST_R10_VALUE: u64 = 0xDEADBEEF;
#[cfg(target_arch = "x86_64")]
const RFLAGS_DF: u64 = 1 << 10;
#[cfg(target_arch = "x86_64")]
static MSR_PROBE_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static MSR_PROBE_FAULTED: AtomicBool = AtomicBool::new(false);

#[guest_function("SetStatic")]
fn set_static() -> i32 {
    #[allow(static_mut_refs)]
    let bigarray = unsafe { &mut BIGARRAY };
    for val in bigarray.iter_mut() {
        *val = 1;
    }
    bigarray.len() as i32
}

#[guest_function("EchoDouble")]
fn echo_double(value: f64) -> f64 {
    value
}

// Test exception handler that validates DF, stack layout and records invocation
// It is designed to interact with the trigger_int3 breakpoint exception function below
#[cfg(target_arch = "x86_64")]
fn test_exception_handler(
    exception_number: u64,
    _exception_info: *mut ExceptionInfo,
    context: *mut Context,
    _page_fault_address: u64,
) -> bool {
    let flags: u64;

    // SAFETY: Read DF and clear it so a failed assertion can call Rust safely.
    unsafe {
        core::arch::asm!("pushfq", "pop {flags}", "cld", flags = out(reg) flags);
    }

    assert_eq!(flags & RFLAGS_DF, 0, "exception handler requires DF clear");

    // Record invocation
    HANDLER_INVOCATION_COUNT.fetch_add(1, Ordering::SeqCst);

    // INT3 is exception vector 3
    assert_eq!(exception_number, 3);

    // Validate stack is 16-byte aligned by executing an SSE instruction
    // movaps with a stack memory operand requires 16-byte alignment and will #GP if misaligned
    unsafe {
        core::arch::asm!(
            "sub rsp, 16",        // Allocate space on stack
            "movaps [rsp], xmm0", // This will #GP if stack is not 16-byte aligned
            "add rsp, 16",        // Clean up
            options(nostack)
        );
    }

    // Validate we can read and write to Context registers
    // First, read the original value from R9 register (index 6)
    let original_r9 = unsafe { core::ptr::read_volatile(&(*context).gprs[6]) };
    assert_eq!(
        original_r9, TEST_R9_VALUE,
        "R9 register should contain original test value"
    );

    // Modify R9 register directly and write R10 to context
    unsafe {
        // Modify R9 register directly using inline assembly
        // this should be restored to the original value stored on the stack when the
        // exception completes and is verified in trigger_int3
        core::arch::asm!("mov r9, {0}", in(reg) TEST_R9_MODIFIED_VALUE);

        // Write to R10 via context to verify context modification works
        core::ptr::write_volatile(&mut (*context).gprs[5], TEST_R10_VALUE); // R10
    }

    // Return true to suppress abort and continue execution
    true
}

/// Install handler for a specific vector
#[guest_function("InstallHandler")]
#[cfg(target_arch = "x86_64")]
fn install_handler(vector: i32) {
    // The exception handler increments a counter that starts on a
    // copy-on-write page. Write the counter once here so its page copies
    // into scratch. The handler then increments a writable page and does
    // not fault while it runs on the exception stack.
    HANDLER_INVOCATION_COUNT.fetch_add(0, Ordering::SeqCst);
    hyperlight_guest_bin::exception::arch::HANDLERS[vector as usize].store(
        test_exception_handler as *const () as usize as u64,
        Ordering::Release,
    );
}

/// Get how many times the handler was invoked
#[guest_function("GetExceptionHandlerCallCount")]
fn get_exception_handler_call_count() -> i32 {
    let count = HANDLER_INVOCATION_COUNT.load(Ordering::SeqCst);
    count as i32
}

/// Check the exception-entry ABI and preservation of interrupted state.
#[guest_function("TriggerInt3")]
#[cfg(target_arch = "x86_64")]
fn trigger_int3() -> i32 {
    let r9_result: u64;
    let r10_result: u64;
    let flags: u64;

    // SAFETY: The installed handler resumes at the next instruction. DF is
    // cleared before Rust resumes, after reading the flags restored by IRETQ.
    unsafe {
        core::arch::asm!(
            "std",
            "int3",
            "pushfq",
            "pop {flags}",
            "cld",
            flags = lateout(reg) flags,
            inout("r9") TEST_R9_VALUE => r9_result,
            lateout("r10") r10_result,
        );
    }

    assert_eq!(
        flags & RFLAGS_DF,
        RFLAGS_DF,
        "interrupted DF was not restored"
    );
    assert_eq!(
        r9_result, TEST_R9_VALUE,
        "R9 register was not properly restored by exception handler"
    );
    assert_eq!(
        r10_result, TEST_R10_VALUE,
        "R10 register was not modified via context by exception handler"
    );
    0
}

// Currently, these structured handlers are only allowed to longjmp
// away or to panic. Longjmp is difficult to call from Rust at the
// moment, so just panic for now.
#[guest_function("InstallUndefInstrHandler")]
fn install_undef_instr_handler() {
    extern "C" fn handle(pc: u64, fp: u64) -> ! {
        panic!("undefined instruction {pc} {fp}");
    }
    hyperlight_guest_bin::exception::register_undefined_instruction_handler(handle);
}

const UNMAPPED_VA: usize = 0x3_0000_0000;
// Currently, these structured handlers are only allowed to longjmp
// away or to panic. Longjmp is difficult to call from Rust at the
// moment, so just panic for now.#[guest_function("InstallPageFaultHandler")]
#[guest_function("InstallPageFaultHandler")]
fn install_page_fault_handler() {
    extern "C" fn handle(pc: u64, fp: u64, far: u64) -> ! {
        if far == UNMAPPED_VA as u64 {
            panic!("page fault {pc} {fp} {far}");
        }
        panic!("unexpected page fault");
    }
    hyperlight_guest_bin::exception::register_page_fault_handler(handle);
}
#[guest_function("TriggerPageFault")]
fn trigger_page_fault() {
    unsafe {
        (UNMAPPED_VA as *const u8).read_volatile();
    }
}

#[guest_function("EchoFloat")]
fn echo_float(value: f32) -> f32 {
    value
}

#[host_function("HostPrint")]
fn host_print(msg: &str) -> i32;

#[instrument(skip_all, parent = Span::current(), level= "Trace")]
#[guest_function("PrintOutput")]
fn print_output(msg: String) -> i32 {
    host_print(&msg)
}

#[guest_function("PrintUsingPrintf")]
fn print_using_printf(msg: String) -> i32 {
    print_output(msg)
}

#[guest_function("SetByteArrayToZero")]
fn set_byte_array_to_zero(vec: Vec<Bytes>) -> Vec<Bytes> {
    let mut vec = vec.concat();
    vec.fill(0);
    byte_chunks_from_vec(vec)
}

#[guest_function("PrintTwoArgs")]
fn print_two_args(arg1: String, arg2: i32) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2}.");
    host_print(&message)
}

#[guest_function("PrintThreeArgs")]
fn print_three_args(arg1: String, arg2: i32, arg3: i64) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3}.");
    host_print(&message)
}

#[guest_function("PrintFourArgs")]
fn print_four_args(arg1: String, arg2: i32, arg3: i64, arg4: String) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4}.");
    host_print(&message)
}

#[guest_function("PrintFiveArgs")]
fn print_five_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5}.");
    host_print(&message)
}

#[rustfmt::skip]
#[guest_function("PrintSixArgs")]
fn print_six_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String, arg6: bool) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5} arg6:{arg6}.");
    host_print(&message)
}

#[rustfmt::skip]
#[guest_function("PrintSevenArgs")]
fn print_seven_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String, arg6: bool, arg7: bool) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5} arg6:{arg6} arg7:{arg7}.");
    host_print(&message)
}

#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
#[guest_function("PrintEightArgs")]
fn print_eight_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String, arg6: bool, arg7: bool, arg8: u32) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5} arg6:{arg6} arg7:{arg7} arg8:{arg8}.");
    host_print(&message)
}

#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
#[guest_function("PrintNineArgs")]
fn print_nine_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String, arg6: bool, arg7: bool, arg8: u32, arg9: u64) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5} arg6:{arg6} arg7:{arg7} arg8:{arg8} arg9:{arg9}.");
    host_print(&message)
}

#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
#[guest_function("PrintTenArgs")]
fn print_ten_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String, arg6: bool, arg7: bool, arg8: u32, arg9: u64, arg10: i32) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5} arg6:{arg6} arg7:{arg7} arg8:{arg8} arg9:{arg9} arg10:{arg10}.");
    host_print(&message)
}

#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
#[guest_function("PrintElevenArgs")]
fn print_eleven_args(arg1: String, arg2: i32, arg3: i64, arg4: String, arg5: String, arg6: bool, arg7: bool, arg8: u32, arg9: u64, arg10: i32, arg11: f32) -> i32 {
    let message = format!("Message: arg1:{arg1} arg2:{arg2} arg3:{arg3} arg4:{arg4} arg5:{arg5} arg6:{arg6} arg7:{arg7} arg8:{arg8} arg9:{arg9} arg10:{arg10} arg11:{arg11:.3}.");
    host_print(&message)
}

#[rustfmt::skip]
#[allow(clippy::too_many_arguments)]
#[guest_function("SumThirtyTwoArgs")]
fn sum_thirty_two_args(a1: i32, a2: i32, a3: i32, a4: i32, a5: i32, a6: i32, a7: i32, a8: i32, a9: i32, a10: i32, a11: i32, a12: i32, a13: i32, a14: i32, a15: i32, a16: i32, a17: i32, a18: i32, a19: i32, a20: i32, a21: i32, a22: i32, a23: i32, a24: i32, a25: i32, a26: i32, a27: i32, a28: i32, a29: i32, a30: i32, a31: i32, a32: i32) -> i32 {
    a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9 + a10 + a11 + a12 + a13 + a14 + a15 + a16 + a17 + a18 + a19 + a20 + a21 + a22 + a23 + a24 + a25 + a26 + a27 + a28 + a29 + a30 + a31 + a32
}

#[guest_function("BufferOverrun")]
fn buffer_overrun(value: String) -> i32 {
    let c_str = value.as_str();

    let mut buffer: [u8; 17] = [0; 17];
    let length = c_str.len();

    let copy_length = length.min(buffer.len());
    buffer[..copy_length].copy_from_slice(&c_str.as_bytes()[..copy_length]);

    (17i32).saturating_sub(length as i32)
}

#[guest_function("InfiniteRecursion")]
#[allow(unconditional_recursion)]
fn infinite_recursion() {
    // blackbox is needed so something
    //is written to the stack in release mode,
    //to trigger guard page violation
    let param = black_box(5);
    black_box(param);
    infinite_recursion()
}

#[guest_function("StackOverflow")]
fn stack_overflow(i: i32) -> i32 {
    loop_stack_overflow(i);
    i
}

// This function will allocate i * (8KiB + 1B) on the stack
fn loop_stack_overflow(i: i32) {
    if i > 0 {
        let _nums = black_box([0u8; 0x2000 + 1]); // chkstk guaranteed to be called for > 8KiB
        loop_stack_overflow(i - 1);
    }
}

#[guest_function("LargeVar")]
fn large_var() -> i32 {
    let _buffer = black_box([0u8; DEFAULT_GUEST_SCRATCH_SIZE as usize]);
    DEFAULT_GUEST_SCRATCH_SIZE
}

#[guest_function("SmallVar")]
fn small_var() -> i32 {
    let _buffer = black_box([0u8; 1024]);
    1024
}

#[guest_function("CallMalloc")]
fn call_malloc(size: i32) -> i32 {
    // will panic if OOM, and we need blackbox to avoid optimizing away this test
    let buffer = Vec::<u8>::with_capacity(size as usize);
    black_box(buffer);
    size
}

/// Allocates until scratch runs out and the guest aborts.
#[guest_function("ExhaustHeap")]
fn exhaust_heap() {
    let layout: Layout = Layout::new::<u8>();
    loop {
        black_box(unsafe { alloc::alloc::alloc_zeroed(layout) });
    }
}

#[guest_function("MallocAndFree")]
fn malloc_and_free(size: i32) -> i32 {
    let alloc_length = size.min(MAX_BUFFER_SIZE as i32);
    let allocated_buffer = vec![0; alloc_length as usize];
    drop(allocated_buffer);

    size
}

#[guest_function("Echo")]
fn echo(value: String) -> String {
    value
}

#[guest_function("GetSizePrefixedBuffer")]
fn get_size_prefixed_buffer(data: Vec<Bytes>) -> Vec<Bytes> {
    data
}

#[guest_function("EchoGuestByteChunks")]
fn echo_guest_byte_chunks(data: Vec<Bytes>) -> Vec<Bytes> {
    data
}

/// Read each segment's endpoints and release its owner before returning.
#[guest_function("ByteChunksLen")]
fn byte_chunks_len(data: Vec<Bytes>) -> i32 {
    let mut len = 0;

    for chunk in data {
        black_box(chunk.first().copied());
        black_box(chunk.last().copied());
        len += chunk.len();
    }

    len as i32
}

#[guest_function("VecBytesLen")]
fn vec_bytes_len(data: Vec<Bytes>) -> i32 {
    data.iter().map(Bytes::len).sum::<usize>() as i32
}

static mut RETAINED_GUEST_CHUNKS: Option<Vec<Bytes>> = None;
static mut RETAINED_HOST_CHUNKS: Option<Vec<Bytes>> = None;

#[guest_function("RetainGuestByteChunks")]
fn retain_guest_byte_chunks(data: Vec<Bytes>) -> i32 {
    let len = data.iter().map(Bytes::len).sum::<usize>();
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { RETAINED_GUEST_CHUNKS = Some(data) };
    len as i32
}

/// Retain `data` after the bytes already retained, and return the total retained length.
#[guest_function("AppendGuestByteChunks")]
fn append_guest_byte_chunks(data: Vec<Bytes>) -> i32 {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    unsafe {
        let retained = RETAINED_GUEST_CHUNKS.get_or_insert_default();
        retained.extend(data);
        retained.iter().map(Bytes::len).sum::<usize>() as i32
    }
}

/// Return the retained bytes without releasing their buffers.
#[guest_function("ReadRetainedGuestByteChunks")]
fn read_retained_guest_byte_chunks() -> Vec<Bytes> {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    unsafe {
        RETAINED_GUEST_CHUNKS.clone().unwrap_or_default()
    }
}

#[guest_function("ReleaseGuestByteChunks")]
fn release_guest_byte_chunks() -> i32 {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    unsafe {
        RETAINED_GUEST_CHUNKS.take().map_or(0, |chunks| {
            chunks.iter().map(Bytes::len).sum::<usize>() as i32
        })
    }
}

#[guest_function("RetainHostByteChunks")]
fn retain_host_byte_chunks(data: Vec<Bytes>) -> Result<i32> {
    let chunks = host_echo_byte_chunks(&data)?;
    let len = chunks.iter().map(Bytes::len).sum::<usize>();
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { RETAINED_HOST_CHUNKS = Some(chunks) };
    Ok(len as i32)
}

/// Return the retained bytes without releasing their buffers.
#[guest_function("ReadRetainedHostByteChunks")]
fn read_retained_host_byte_chunks() -> Vec<Bytes> {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    unsafe {
        RETAINED_HOST_CHUNKS.clone().unwrap_or_default()
    }
}

#[guest_function("ReleaseHostByteChunks")]
fn release_host_byte_chunks() -> i32 {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    unsafe {
        RETAINED_HOST_CHUNKS.take().map_or(0, |chunks| {
            chunks.iter().map(Bytes::len).sum::<usize>() as i32
        })
    }
}

/// Return a reader of `data`. The producer closes the stream, or aborts it when `abort` is set.
#[guest_function("StreamBytes")]
fn stream_bytes(data: Vec<Bytes>, abort: bool) -> StreamReader<u8> {
    let data = data.concat();

    stream::produce(async move |writer| {
        writer.write_chunk(data.into()).await?;

        if abort {
            Err(StreamError::Aborted)
        } else {
            Ok(())
        }
    })
}

#[guest_function("CallHostDynamicStream")]
fn dynamic_host_stream(name: String, data: Vec<Bytes>) -> Result<()> {
    call_host_dynamic(
        &name,
        vec![ParameterValueRef::StreamReader(stream_bytes(data, false))],
        &[],
    )?;
    Ok(())
}

/// Return a reader of the bytes read from `input`.
#[guest_function("EchoStream")]
fn echo_stream(mut input: StreamReader<u8>) -> StreamReader<u8> {
    stream::produce(async move |output| {
        while let Some(chunk) = input.read_chunk().await? {
            output.write_chunk(chunk).await?;
        }

        Ok::<_, StreamError>(())
    })
}

/// Fill a window, then panic after the host returns credit.
#[guest_function("StreamPanic")]
fn stream_panic() -> StreamReader<u8> {
    let len = hyperlight_common::stream::DEFAULT_WINDOW.get() as usize + 1;
    let data = vec![0; len];

    stream::produce::<_, StreamError>(async move |writer| {
        writer.write_chunk(data.into()).await?;
        panic!("stream task panic");
    })
}

/// Write `len` bytes to `writer`. Byte `i` is `i % 251`, so windows do not repeat the pattern.
/// It builds a chunk at a time, so guest memory stays bounded for any `len`.
async fn write_pattern(
    writer: &mut StreamWriter<u8>,
    len: u32,
) -> core::result::Result<(), StreamError> {
    const CHUNK_LEN: u32 = 4096;

    let mut start = 0;

    while start < len {
        let end = len.min(start.saturating_add(CHUNK_LEN));
        let chunk: Vec<u8> = (start..end).map(|i| (i % 251) as u8).collect();
        writer.write_chunk(chunk.into()).await?;
        start = end;
    }

    Ok(())
}

/// Return a reader of [`write_pattern`]'s `len` bytes.
#[guest_function("StreamPattern")]
fn stream_pattern(len: u32) -> StreamReader<u8> {
    stream::produce(async move |writer| write_pattern(writer, len).await)
}

/// Return a reader of `count` clones of one `len`-byte chunk, each written with `write_chunk`.
#[guest_function("StreamChunks")]
fn stream_chunks(count: u32, len: u32) -> StreamReader<u8> {
    let chunk = Bytes::from(vec![0x5a; len as usize]);

    stream::produce(async move |writer| {
        for _ in 0..count {
            writer.write_chunk(chunk.clone()).await?;
        }

        Ok::<_, StreamError>(())
    })
}

/// Return a reader of one `len`-byte buffer, written `count` times with `write_all`.
#[guest_function("StreamCopies")]
fn stream_copies(count: u32, len: u32) -> StreamReader<u8> {
    let data = vec![0x5a; len as usize];

    stream::produce(async move |writer| {
        for _ in 0..count {
            writer.write_all(&data).await?;
        }

        Ok::<_, StreamError>(())
    })
}

/// Return `count` clones of one `len`-byte chunk.
#[guest_function("ReturnByteChunks")]
fn return_byte_chunks(count: u32, len: u32) -> Vec<Bytes> {
    vec![Bytes::from(vec![0x5a; len as usize]); count as usize]
}

/// Return `count * len` bytes.
#[guest_function("ReturnVecBytes")]
fn return_vec_bytes(count: u32, len: u32) -> Vec<Bytes> {
    vec![Bytes::from(vec![0x5a; count as usize * len as usize])]
}

/// The `StreamThenWait` producers that have not dropped.
static LIVE_PRODUCERS: AtomicU32 = AtomicU32::new(0);

/// Counts in [`LIVE_PRODUCERS`] until dropped.
struct LiveProducer;

impl LiveProducer {
    fn new() -> Self {
        LIVE_PRODUCERS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for LiveProducer {
    fn drop(&mut self) {
        LIVE_PRODUCERS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Return a reader of `data`. The producer then waits until the reader closes.
#[guest_function("StreamThenWait")]
fn stream_then_wait(data: Vec<Bytes>) -> StreamReader<u8> {
    let data = data.concat();
    let live = LiveProducer::new();

    stream::produce(async move |writer| {
        let _live = live;
        writer.write_chunk(data.into()).await?;
        core::future::pending::<core::result::Result<(), StreamError>>().await
    })
}

#[guest_function("LiveProducers")]
fn live_producers() -> u32 {
    LIVE_PRODUCERS.load(Ordering::Relaxed)
}

/// The reader of the `StartLocalTask` producer.
static mut LOCAL_READER: Option<StreamReader<u8>> = None;

/// Start a producer that never finishes, and keep its reader in the guest.
#[guest_function("StartLocalTask")]
fn start_local_task() {
    let reader = stream::produce(async |_writer| {
        core::future::pending::<core::result::Result<(), StreamError>>().await
    });

    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { LOCAL_READER = Some(reader) };
}

/// Drop the `StartLocalTask` reader, which ends its producer in this call's turn.
#[guest_function("StopLocalTask")]
fn stop_local_task() {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { LOCAL_READER = None };
}

#[host_function("HostStream")]
fn host_stream() -> Result<StreamReader<u8>>;

/// Return the reader that the host function `HostStream` returns.
#[guest_function("ForwardHostStream")]
fn forward_host_stream() -> Result<StreamReader<u8>> {
    host_stream()
}

/// Return a guest error with `error`'s message.
fn stream_error(error: StreamError) -> HyperlightGuestError {
    HyperlightGuestError::new(ErrorCode::GuestError, error.to_string())
}

/// Poll `future` once. A synchronous guest function cannot wait.
fn poll_ready<F: IntoFuture>(future: F) -> Result<F::Output> {
    // `core::task::Context`, since the exception handler's `Context` is in scope.
    let mut cx = core::task::Context::from_waker(Waker::noop());

    match pin!(future.into_future()).poll(&mut cx) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            "future is pending".to_string(),
        )),
    }
}

/// Return the value of a future that the call carries.
#[guest_function("ReadFuture")]
fn read_future(reader: FutureReader<String>) -> Result<String> {
    poll_ready(reader)?.map_err(stream_error)
}

/// Wait for input that the host can supply in a later turn.
#[guest_function("AwaitFuture")]
async fn await_future(reader: FutureReader<String>) -> Result<String> {
    reader.await.map_err(stream_error)
}

/// Stay runnable across two turns so another call can complete first.
#[guest_function("AsyncEcho")]
async fn async_echo(value: u32, delayed: bool) -> u32 {
    if delayed {
        let mut remaining = 2 * hyperlight_guest::task::POLL_BUDGET;

        core::future::poll_fn(|cx| {
            if remaining == 0 {
                return Poll::Ready(());
            }

            remaining -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
    }

    value
}

/// Return a future of `value`.
#[guest_function("WriteFuture")]
fn write_future(value: String) -> Result<FutureReader<String>> {
    let (reader, writer) = future::new();
    writer.write(value).map_err(stream_error)?;
    Ok(reader)
}

#[host_function("HostKeepFuture")]
fn host_keep_future(reader: FutureReader<String>) -> Result<()>;

/// Pass a future of `value` to the host function `HostKeepFuture`.
#[guest_function("SendFuture")]
fn send_future(value: String) -> Result<()> {
    let (reader, writer) = future::new();
    writer.write(value).map_err(stream_error)?;
    host_keep_future(reader)
}

#[host_function("HostFuture")]
fn host_future(value: &str) -> FutureReader<String>;

#[host_function("HostFuture")]
fn try_host_future(value: &str) -> Result<FutureReader<String>>;

/// The future that `KeepHostFuture` or `TryKeepHostFuture` keeps for `ReadKeptFuture`.
static mut KEPT_FUTURE: Option<FutureReader<String>> = None;

/// Keep the future that the host function `HostFuture` returns.
#[guest_function("KeepHostFuture")]
fn keep_host_future(value: String) {
    let reader = host_future(&value);
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { KEPT_FUTURE = Some(reader) };
}

/// Keep the future that the host function `HostFuture` returns, through its `Result` declaration.
#[guest_function("TryKeepHostFuture")]
fn try_keep_host_future(value: String) -> Result<()> {
    let reader = try_host_future(&value)?;
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { KEPT_FUTURE = Some(reader) };
    Ok(())
}

/// Return the value of the kept future.
#[guest_function("ReadKeptFuture")]
fn read_kept_future() -> Result<String> {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    let reader = unsafe { KEPT_FUTURE.take() };

    let Some(reader) = reader else {
        return Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            "no kept future".to_string(),
        ));
    };

    poll_ready(reader)?.map_err(stream_error)
}

/// Return a future of the number of bytes that `input` carries.
#[guest_function("CountStream")]
fn count_stream(mut input: StreamReader<u8>) -> FutureReader<String> {
    future::produce(async move {
        let mut len = 0;

        while let Some(chunk) = input.read_chunk().await? {
            len += chunk.len();
        }

        Ok::<_, StreamError>(len.to_string())
    })
}

/// Wait for the host to start a progress turn before calling back.
#[guest_function("CallHostOnProgress")]
fn call_host_on_progress(start: FutureReader<()>) {
    hyperlight_guest::task::spawn(async move {
        start.await.unwrap();
        host_noop().unwrap();
    });
}

/// Post a reader from a guest task once the host supplies its value.
#[guest_function("PostFutureOnProgress")]
fn post_future_on_progress(start: FutureReader<String>) -> FutureReader<()> {
    future::produce(async move {
        let value = start.await.map_err(stream_error)?;
        post_host("HostKeepFuture", write_future(value)?)
    })
}

/// Return a future of the number of bytes that `input` carries, copied out with `read` into a
/// 4 KiB buffer.
#[guest_function("CountStreamRead")]
fn count_stream_read(mut input: StreamReader<u8>) -> FutureReader<String> {
    future::produce(async move {
        let mut buffer = vec![0; 4096];
        let mut len = 0;

        loop {
            match input.read(&mut buffer).await? {
                0 => return Ok::<_, StreamError>(len.to_string()),
                read => len += read,
            }
        }
    })
}

#[host_function("HostKeepStream")]
fn host_keep_stream(reader: StreamReader<u8>) -> Result<()>;

/// Pass a reader of `data` to the host function `HostKeepStream`, and return a future that
/// resolves once the stream closes.
#[guest_function("SendStream")]
fn send_stream(data: Vec<Bytes>) -> Result<FutureReader<()>> {
    let (reader, mut writer) = stream::new();
    host_keep_stream(reader)?;

    Ok(future::produce(async move {
        for chunk in data {
            writer.write_chunk(chunk).await?;
        }
        writer.close();
        Ok::<_, StreamError>(())
    }))
}

/// Return a reader of [`write_pattern`]'s `len` bytes and a future of its producer's outcome, as
/// WASI's `tuple<stream<u8>, future<result<_, error-code>>>` does.
#[guest_function("StreamWithOutcome")]
fn stream_with_outcome(len: u32) -> (StreamReader<u8>, FutureReader<()>) {
    let (reader, mut writer) = stream::new();
    let outcome = future::produce(async move {
        write_pattern(&mut writer, len).await?;
        writer.close();
        Ok::<_, StreamError>(())
    });

    (reader, outcome)
}

#[host_function("HostTuple")]
fn host_tuple() -> Result<(StreamReader<u8>, Vec<Bytes>, FutureReader<String>)>;

/// Return the tuple that the host function `HostTuple` returns.
#[guest_function("ForwardHostTuple")]
fn forward_host_tuple() -> Result<(StreamReader<u8>, Vec<Bytes>, FutureReader<String>)> {
    host_tuple()
}

#[guest_function("EchoI32")]
fn echo_i32(v: i32) -> i32 {
    v
}

#[guest_function("EchoU32")]
fn echo_u32(v: u32) -> u32 {
    v
}

#[guest_function("EchoI64")]
fn echo_i64(v: i64) -> i64 {
    v
}

#[guest_function("EchoU64")]
fn echo_u64(v: u64) -> u64 {
    v
}

#[guest_function("EchoBool")]
fn echo_bool(v: bool) -> bool {
    v
}

#[guest_function("NoOp")]
fn no_op() {}

#[host_function("HostEchoI32")]
fn host_echo_i32(v: i32) -> Result<i32>;

#[host_function("HostEchoU32")]
fn host_echo_u32(v: u32) -> Result<u32>;

#[host_function("HostEchoI64")]
fn host_echo_i64(v: i64) -> Result<i64>;

#[host_function("HostEchoU64")]
fn host_echo_u64(v: u64) -> Result<u64>;

#[host_function("HostEchoF32")]
fn host_echo_f32(v: f32) -> Result<f32>;

#[host_function("HostEchoF64")]
fn host_echo_f64(v: f64) -> Result<f64>;

#[host_function("HostEchoBool")]
fn host_echo_bool(v: bool) -> Result<bool>;

#[host_function("HostEchoString")]
fn host_echo_string(v: &str) -> Result<String>;

#[host_function("HostEchoVecBytes")]
fn host_echo_vec_bytes(v: &[Bytes]) -> Result<Vec<Bytes>>;

#[host_function("HostEchoByteChunks")]
fn host_echo_byte_chunks(v: &[Bytes]) -> Result<Vec<Bytes>>;

#[host_function("HostOversizedVecBytes")]
fn host_oversized_vec_bytes() -> Result<Vec<Bytes>>;

#[host_function("HostNoOp")]
fn host_noop() -> Result<()>;

#[guest_function("RoundTripHostI32")]
fn round_trip_host_i32(v: i32) -> Result<i32> {
    host_echo_i32(v)
}

#[host_function("HostEchoI32")]
async fn host_echo_i32_async(v: i32) -> Result<i32>;

/// Await the host function `HostEchoI32` from a guest task.
#[guest_function("AwaitHostEchoI32")]
async fn await_host_echo_i32(v: i32) -> Result<i32> {
    host_echo_i32_async(v).await
}

#[host_function("HostEchoVecBytes")]
async fn host_echo_vec_bytes_async(v: Vec<Bytes>) -> Result<Vec<Bytes>>;

/// Await the host function `HostEchoVecBytes` from a guest task.
#[guest_function("AwaitHostEchoVecBytes")]
async fn await_host_echo_vec_bytes(v: Vec<Bytes>) -> Result<Vec<Bytes>> {
    host_echo_vec_bytes_async(v).await
}

/// Call the host function `HostEchoI32` synchronously while an async call to it waits.
#[guest_function("AwaitHostEchoI32AroundSyncCall")]
async fn await_host_echo_i32_around_sync_call(v: i32) -> Result<i32> {
    let mut call = pin!(host_echo_i32_async(v));

    // The first poll sends the request. Only a failed start finishes it.
    let first = core::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx))).await;

    if let Poll::Ready(result) = first {
        return result;
    }

    let echoed = host_echo_i32(v)?;
    let awaited = call.await?;

    Ok(echoed + awaited)
}

/// Start an async call of the host function `HostEchoI32`, then drop it before its result.
#[guest_function("DropHostEchoI32")]
fn drop_host_echo_i32(v: i32) -> Result<()> {
    // `core::task::Context`, since the exception handler's `Context` is in scope.
    let mut cx = core::task::Context::from_waker(Waker::noop());

    // The first poll sends the request. Only a failed start finishes it.
    match pin!(host_echo_i32_async(v)).poll(&mut cx) {
        Poll::Ready(result) => result.map(|_| ()),
        Poll::Pending => Ok(()),
    }
}

/// Start async calls of the host function `HostEchoI32` with the values below `count`, then drop
/// them inside the transport borrow.
#[guest_function("DropHostEchoI32InTransportBorrow")]
fn drop_host_echo_i32_in_transport_borrow(count: i32) {
    with_ctx(|ctx| {
        let start = |v| {
            let args = smallvec![Value::Int(v)];
            ctx.start_host_call("HostEchoI32", args, &[ValueType::Int])
        };

        drop((0..count).map(start).collect::<Vec<_>>());
    })
}

/// Calls the host function `HostNoOp`, then wakes the task.
struct CallingWaker(Waker);

impl Wake for CallingWaker {
    fn wake(self: Arc<Self>) {
        host_noop().unwrap();
        self.0.wake_by_ref();
    }
}

/// Await the host function `HostEchoI32` with a [`CallingWaker`].
#[guest_function("AwaitHostEchoI32WithCallingWaker")]
async fn await_host_echo_i32_with_calling_waker(v: i32) -> Result<i32> {
    let mut call = pin!(host_echo_i32_async(v));

    core::future::poll_fn(|cx| {
        let waker = Waker::from(Arc::new(CallingWaker(cx.waker().clone())));
        // `core::task::Context`, since the exception handler's `Context` is in scope.
        let mut cx = core::task::Context::from_waker(&waker);

        call.as_mut().poll(&mut cx)
    })
    .await
}

#[guest_function("CallHostWithLoggingName")]
fn call_host_with_logging_name(value: i32) -> Result<i32> {
    struct LoggingName(&'static str);

    impl AsRef<str> for LoggingName {
        fn as_ref(&self) -> &str {
            log::info!("calling {}", self.0);
            self.0
        }
    }

    call_host(LoggingName("HostEchoI32"), value)
}

#[guest_function("ConvertHostReturnWithHostCall")]
fn convert_host_return_with_host_call(value: i32) -> Result<i32> {
    struct Converted(i32);

    impl SupportedType for Converted {
        const TYPE: ValueType = ValueType::Int;

        fn into_value(self) -> Value {
            Value::Int(self.0)
        }

        fn from_value(value: Value) -> core::result::Result<Self, FuncError> {
            let value = <i32 as SupportedType>::from_value(value)?;
            host_noop()
                .map_err(|_| FuncError::ValueConversionFailure(Value::Int(value), "Converted"))?;
            Ok(Self(value))
        }
    }

    let value = call_host::<Converted>("HostEchoI32", (value,))?;
    Ok(value.0)
}

#[guest_function("CallHostDynamic")]
fn dynamic_host_call(name: String, message: String, bytes: Vec<Bytes>) -> Result<Vec<Bytes>> {
    call_host_dynamic(
        &name,
        vec![
            ParameterValueRef::String(&message),
            ParameterValueRef::ByteChunks(&bytes),
        ],
        &[ValueType::ByteChunks],
    )
    .and_then(|values| {
        <Vec<Bytes> as ValueTuple>::from_value(values).map_err(|error| {
            HyperlightGuestError::new(
                ErrorCode::GuestError,
                format!("G2H: host return value type mismatch: {error}"),
            )
        })
    })
}

#[guest_function("RoundTripHostU32")]
fn round_trip_host_u32(v: u32) -> Result<u32> {
    host_echo_u32(v)
}

#[guest_function("RoundTripHostI64")]
fn round_trip_host_i64(v: i64) -> Result<i64> {
    host_echo_i64(v)
}

#[guest_function("RoundTripHostU64")]
fn round_trip_host_u64(v: u64) -> Result<u64> {
    host_echo_u64(v)
}

#[guest_function("RoundTripHostF32")]
fn round_trip_host_f32(v: f32) -> Result<f32> {
    host_echo_f32(v)
}

#[guest_function("RoundTripHostF64")]
fn round_trip_host_f64(v: f64) -> Result<f64> {
    host_echo_f64(v)
}

#[guest_function("RoundTripHostBool")]
fn round_trip_host_bool(v: bool) -> Result<bool> {
    host_echo_bool(v)
}

#[guest_function("RoundTripHostString")]
fn round_trip_host_string(v: String) -> Result<String> {
    host_echo_string(&v)
}

#[guest_function("RoundTripHostVecBytes")]
fn round_trip_host_vec_bytes(v: Vec<Bytes>) -> Result<Vec<Bytes>> {
    host_echo_vec_bytes(&v)
}

#[guest_function("ForwardHostBytesCopy")]
fn forward_host_bytes_copy(v: Vec<Bytes>) -> Result<Vec<Bytes>> {
    let chunks = host_echo_byte_chunks(&v)?;
    let copy = chunks.concat();
    drop(chunks);
    Ok(vec![Bytes::from(copy)])
}

#[guest_function("RoundTripHostByteChunks")]
fn round_trip_host_byte_chunks(v: Vec<Bytes>) -> Result<Vec<Bytes>> {
    let chunks = host_echo_byte_chunks(&v)?;
    host_noop()?;
    Ok(chunks)
}

#[guest_function("GetOversizedHostVecBytes")]
fn get_oversized_host_vec_bytes() -> Result<Vec<Bytes>> {
    host_oversized_vec_bytes()
}

#[guest_function("RoundTripHostNoOp")]
fn round_trip_host_noop() -> Result<()> {
    host_noop()
}

#[guest_function("LogThenHostNoOp")]
fn log_then_host_noop() -> Result<()> {
    log::info!("log before host call");
    host_noop()
}

/// Each log records the result of the preceding host call.
#[guest_function("LogAndCallHost")]
fn log_and_call_host(count: u32) -> Result<i32> {
    let mut value = 0;

    for _ in 0..count {
        let _step = tracing::info_span!("guest_step").entered();
        log::info!("guest step {value}");
        value = host_echo_i32(value)?;
    }

    Ok(value)
}

/// Number the posts so the host can check delivery order.
#[guest_function("PostHostCalls")]
fn post_host_calls(count: i32) -> Result<()> {
    for i in 0..count {
        post_host("HostRecord", i)?;
    }

    Ok(())
}

/// The synchronous reply counts all calls, including the preceding posts.
#[guest_function("PostHostCallsThenCallHost")]
fn post_host_calls_then_call_host(count: i32) -> Result<i32> {
    post_host_calls(count)?;
    call_host::<i32>("HostRecord", count)
}

/// Starting a task requires a STATUS alongside the result.
#[guest_function("PostHostCallsThenStartLocalTask")]
fn post_host_calls_then_start_local_task(count: i32) -> Result<()> {
    post_host_calls(count)?;
    start_local_task();
    Ok(())
}

static mut HEAP_PATTERN: Option<Vec<u8>> = None;

#[guest_function("AllocAndWritePattern")]
fn alloc_and_write_pattern(len: u64) {
    let v: Vec<u8> = (0..len as usize).map(|i| (i & 0xff) as u8).collect();
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    unsafe { HEAP_PATTERN = Some(v) };
}

#[guest_function("ReadPattern")]
fn read_pattern() -> Vec<Bytes> {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    unsafe {
        HEAP_PATTERN
            .clone()
            .map(|v| vec![Bytes::from(v)])
            .unwrap_or_default()
    }
}

/// Buffer and generator state for [`heap_random_access`].
static mut RANDOM_ACCESS: Option<(Vec<u64>, u64)> = None;

/// Does `reads` dependent random reads from a `len`-byte heap buffer that the
/// first call allocates. Each call continues the address sequence, so calls
/// do not reuse cached lines. `len` must be a power of two of at least 8.
#[guest_function("HeapRandomAccess")]
fn heap_random_access(len: u64, reads: u64) -> u64 {
    // SAFETY: the guest is single threaded, so the static has no concurrent access.
    #[allow(static_mut_refs)]
    let (buf, state) = unsafe {
        RANDOM_ACCESS.get_or_insert_with(|| (vec![1u64; len as usize / 8], 0x9e37_79b9_7f4a_7c15))
    };
    let mask = buf.len() as u64 - 1;
    let mut idx = 0u64;
    for _ in 0..reads {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        // Each index depends on the previous load, so the loads cannot overlap.
        idx = (buf[idx as usize] ^ *state) & mask;
    }
    idx
}

#[expect(
    clippy::empty_loop,
    reason = "This function is used to keep the CPU busy"
)]
#[guest_function("Spin")]
fn spin() {
    loop {
        // Keep the CPU 100% busy forever
    }
}

/// Spins the CPU for approximately the specified number of milliseconds
#[guest_function("SpinForMs")]
fn spin_for_ms(milliseconds: u32) -> u64 {
    // Simple busy-wait loop - not precise but good enough for testing
    // Different iteration counts for debug vs release mode to ensure reasonable CPU usage
    #[cfg(debug_assertions)]
    // Debug mode - less optimized. The value 120,000 for iterations_per_ms was empirically chosen
    // to achieve approximately a 50% "kill rate" in test runs, meaning that about half of the tests
    // using this spin function will hit a timeout or resource limit imposed by the host. This helps
    // stress-test the host's timeout and resource management logic. The value may need adjustment
    // depending on the test environment or hardware.
    let iterations_per_ms = 120_000;

    #[cfg(not(debug_assertions))]
    let iterations_per_ms = 1_000_000; // Release mode - highly optimized

    let total_iterations = milliseconds * iterations_per_ms;

    let mut counter: u64 = 0;
    for _ in 0..total_iterations {
        // Prevent the compiler from optimizing away the loop
        counter = counter.wrapping_add(1);
        core::hint::black_box(counter);
    }

    // Calculate the actual number of milliseconds spun for, based on the counter and iterations per ms
    counter / iterations_per_ms as u64
}

#[guest_function("GuestAbortWithCode")]
fn test_abort(code: i32) {
    abort_with_code(&[code as u8]);
}

#[guest_function("GuestAbortWithMessage")]
fn test_abort_with_code_and_message(code: i32, mut message: String) {
    message.push('\0'); // null-terminate the string
    unsafe {
        abort_with_code_and_message(&[code as u8], message.as_ptr() as *const c_char);
    }
}

#[guest_function("guest_panic")]
fn test_guest_panic(message: String) {
    panic!("{}", message);
}

#[guest_function("ExecuteOnHeap")]
fn execute_on_heap() -> String {
    unsafe {
        // NO-OP followed by RET
        let mut heap_memory = Box::new(
            #[cfg(target_arch = "x86_64")]
            [0x90u8, 0xC3],
            #[cfg(target_arch = "aarch64")]
            [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6],
        );
        dicachesync(heap_memory.as_mut_ptr(), heap_memory.len());
        let heap_fn: fn() = core::mem::transmute(Box::into_raw(heap_memory));
        heap_fn();
        black_box(heap_fn); // avoid optimization when running in release mode
    }
    // will only reach this point if heap is executable
    String::from("Executed on heap successfully")
}

/// Writes code to the heap, maps its pages executable, then runs it.
#[guest_function("ExecuteOnHeapAfterMapping")]
fn execute_on_heap_after_mapping() -> String {
    // NO-OP followed by RET
    let mut heap_memory = Box::new(
        #[cfg(target_arch = "x86_64")]
        [0x90u8, 0xC3],
        #[cfg(target_arch = "aarch64")]
        [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6],
    );
    let code = heap_memory.as_mut_ptr();
    let start = code as u64 & !(PAGE_SIZE as u64 - 1);
    let end = (code as u64 + heap_memory.len() as u64).next_multiple_of(PAGE_SIZE as u64);
    // SAFETY: the guest is single threaded, and the range covers only
    // pages of this live allocation.
    unsafe {
        hyperlight_guest_bin::paging::modify_mapping(
            start as *mut u8,
            end - start,
            |_, mapping| match mapping.kind {
                MappingKind::Basic(bm) => MappingKind::Basic(BasicMapping {
                    executable: true,
                    ..bm
                }),
                kind => kind,
            },
        );
    }
    // Drop cached non-executable translations.
    hyperlight_guest_bin::paging::barrier::downgrade_in_place(start..end);
    dicachesync(code, heap_memory.len());
    // SAFETY: the bytes are a NOP/RET sequence in executable memory.
    unsafe {
        let heap_fn: fn() = core::mem::transmute(code);
        heap_fn();
        black_box(heap_fn);
    }
    String::from("Executed on heap successfully")
}

#[guest_function("TestMalloc")]
fn test_rust_malloc(code: i32) -> i32 {
    let ptr = unsafe { malloc(code as usize) };
    ptr as i32
}

#[guest_function("LogMessage")]
fn log_message(message: String, level: i32) {
    let level_filter =
        LevelFilter::from(GuestLogFilter::try_from(level as u64).expect("Invalid log level"));
    let level = level_filter.to_level();

    match level {
        Some(level) => {
            // Shall not fail because we have already validated the log level
            log::log!(level, "{}", &message)
        }
        None => {
            // was passed LevelFilter::Off, do nothing
        }
    }
}

#[guest_function("LogMessageN")]
fn log_message_n(count: i32) {
    for i in 0..count {
        log::info!("log entry {}", i);
    }
}

#[guest_function("TriggerException")]
fn trigger_exception() {
    // trigger an undefined instruction exception
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("ud2")
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("udf #0")
    };
}

/// Execute an OUT instruction with an arbitrary port and value.
/// This is used to test that invalid OUT ports cause errors.
#[guest_function("OutbWithPort")]
fn outb_with_port(port: u32, value: u32) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") port as u16,
            in("eax") value,
            options(preserves_flags, nomem, nostack)
        );
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        (hyperlight_common::layout::io_page().unwrap().1 as *mut u64)
            .wrapping_add(port as usize)
            .write_volatile(value as u64);
    }
}

// =============================================================================
// Hardware timer interrupt test infrastructure
// =============================================================================

/// Counter incremented by the timer interrupt handler.
#[cfg(target_arch = "x86_64")]
static TIMER_IRQ_COUNT: AtomicU32 = AtomicU32::new(0);

// Timer IRQ handler (vector 0x20 = IRQ0 after PIC remapping).
// Increments the global counter, sends PIC EOI, and returns from interrupt.
//
// This handler is intentionally minimal: it only touches RAX, uses `lock inc`
// for the atomic counter update, and sends a non-specific EOI to the master PIC.
//
// NOTE: global_asm! on x86_64 in Rust defaults to Intel syntax.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl _timer_irq_handler",
    "_timer_irq_handler:",
    "push rax",
    "lock inc dword ptr [rip + {counter}]",
    "mov al, 0x20",
    "out 0x20, al",
    "pop rax",
    "iretq",
    counter = sym TIMER_IRQ_COUNT,
);

unsafe extern "C" {
    fn _timer_irq_handler();
}

/// IDT pointer structure for SIDT/LIDT instructions.
#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
struct IdtPtr {
    limit: u16,
    base: u64,
}

/// Test hardware timer interrupt delivery.
///
/// This function:
/// 1. Initializes the PIC (remaps IRQ0 to vector 0x20)
/// 2. Installs an IDT entry for vector 0x20 pointing to `_timer_irq_handler`
/// 3. Programs PIT channel 0 as a rate generator at the requested period
/// 4. Arms the PV timer by writing the period to VmAction::PvTimerConfig port (for MSHV/WHP)
/// 5. Enables interrupts (STI) and busy-waits for timer delivery
/// 6. Disables interrupts (CLI) and returns the interrupt count
///
/// Parameters:
/// - `period_us`: timer period in microseconds (written to VmAction::PvTimerConfig port)
/// - `max_spin`:  maximum busy-wait iterations before giving up
///
/// Returns the number of timer interrupts received.
#[cfg(target_arch = "x86_64")]
#[guest_function("TestTimerInterrupts")]
fn test_timer_interrupts(period_us: i32, max_spin: i32) -> i32 {
    // Reset counter
    TIMER_IRQ_COUNT.store(0, Ordering::SeqCst);

    // 1) Initialize PIC — remap IRQ0 to vector 0x20
    unsafe {
        // Master PIC
        core::arch::asm!("out 0x20, al", in("al") 0x11u8, options(nomem, nostack)); // ICW1
        core::arch::asm!("out 0x21, al", in("al") 0x20u8, options(nomem, nostack)); // ICW2: base 0x20
        core::arch::asm!("out 0x21, al", in("al") 0x04u8, options(nomem, nostack)); // ICW3
        core::arch::asm!("out 0x21, al", in("al") 0x01u8, options(nomem, nostack)); // ICW4
        core::arch::asm!("out 0x21, al", in("al") 0xFEu8, options(nomem, nostack)); // IMR: unmask IRQ0

        // Slave PIC
        core::arch::asm!("out 0xA0, al", in("al") 0x11u8, options(nomem, nostack)); // ICW1
        core::arch::asm!("out 0xA1, al", in("al") 0x28u8, options(nomem, nostack)); // ICW2: base 0x28
        core::arch::asm!("out 0xA1, al", in("al") 0x02u8, options(nomem, nostack)); // ICW3
        core::arch::asm!("out 0xA1, al", in("al") 0x01u8, options(nomem, nostack)); // ICW4
        core::arch::asm!("out 0xA1, al", in("al") 0xFFu8, options(nomem, nostack)); // IMR: mask all
    }

    // 2) Install IDT entry for vector 0x20 (timer interrupt)
    let handler_addr = _timer_irq_handler as *const () as u64;

    // Read current IDT base via SIDT
    let mut idtr = IdtPtr { limit: 0, base: 0 };
    unsafe {
        core::arch::asm!(
            "sidt [{}]",
            in(reg) &mut idtr as *mut IdtPtr,
            options(nostack, preserves_flags)
        );
    }

    // Vector 0x20 needs bytes at offset 0x200..0x210 (16-byte entry).
    // Ensure the IDT is large enough.
    const VECTOR: usize = 0x20;
    let required_end = (VECTOR + 1) * 16; // byte just past the entry
    if (idtr.limit as usize + 1) < required_end {
        return -1; // IDT too small
    }

    // Write a 16-byte IDT entry at vector 0x20 (offset = 0x20 * 16 = 0x200)
    let entry_ptr = (idtr.base as usize + VECTOR * 16) as *mut u8;
    unsafe {
        // offset_low (bits 0-15 of handler)
        core::ptr::write_volatile(entry_ptr as *mut u16, handler_addr as u16);
        // selector: 0x08 = kernel code segment
        core::ptr::write_volatile(entry_ptr.add(2) as *mut u16, 0x08);
        // IST=0, reserved=0
        core::ptr::write_volatile(entry_ptr.add(4), 0);
        // type_attr: 0x8E = interrupt gate, present, DPL=0
        core::ptr::write_volatile(entry_ptr.add(5), 0x8E);
        // offset_mid (bits 16-31)
        core::ptr::write_volatile(entry_ptr.add(6) as *mut u16, (handler_addr >> 16) as u16);
        // offset_high (bits 32-63)
        core::ptr::write_volatile(entry_ptr.add(8) as *mut u32, (handler_addr >> 32) as u32);
        // reserved
        core::ptr::write_volatile(entry_ptr.add(12) as *mut u32, 0);
    }

    // Ensure the IDT writes are visible before enabling interrupts.
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);

    // 3) Program PIT channel 0 as rate generator (mode 2).
    //    Divisor = period_us * 1_193_182 / 1_000_000 (PIT oscillator is 1.193182 MHz).
    //    On KVM the in-kernel PIT handles these IO writes directly.
    //    On MSHV/WHP these ports are silently absorbed (timer is set via VmAction::PvTimerConfig).
    if period_us <= 0 {
        return -1; // invalid period
    }
    let divisor = ((period_us as u64) * 1_193_182 / 1_000_000).clamp(1, 0xFFFF) as u16;
    unsafe {
        // Command: channel 0, lobyte/hibyte access, mode 2 (rate generator)
        core::arch::asm!("out 0x43, al", in("al") 0x34u8, options(nomem, nostack));
        // Channel 0 data: low byte of divisor
        core::arch::asm!("out 0x40, al", in("al") (divisor & 0xFF) as u8, options(nomem, nostack));
        // Channel 0 data: high byte of divisor
        core::arch::asm!("out 0x40, al", in("al") (divisor >> 8) as u8, options(nomem, nostack));
    }

    // 4) Arm timer: write period_us to VmAction::PvTimerConfig port
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") hyperlight_common::outb::VmAction::PvTimerConfig as u16,
            in("eax") period_us as u32,
            options(nomem, nostack, preserves_flags)
        );
    }

    // 5) Enable interrupts and wait for at least one timer tick
    unsafe {
        core::arch::asm!("sti", options(nomem, nostack));
    }

    let max = max_spin as u32;
    for _ in 0..max {
        if TIMER_IRQ_COUNT.load(Ordering::SeqCst) > 0 {
            break;
        }
        core::hint::spin_loop();
    }

    // 6) Disable interrupts and return count
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
    }

    TIMER_IRQ_COUNT.load(Ordering::SeqCst) as i32
}

static mut COUNTER: i32 = 0;

#[guest_function("AddToStatic")]
fn add_to_static(i: i32) -> i32 {
    unsafe {
        COUNTER += i;
        COUNTER
    }
}

#[guest_function("GetStatic")]
fn get_static() -> i32 {
    unsafe { COUNTER }
}

#[guest_function("AddToStaticAndFail")]
fn add_to_static_and_fail() -> Result<i32> {
    unsafe { COUNTER += 10 };
    Err(HyperlightGuestError::new(
        ErrorCode::GuestError,
        "Crash on purpose".to_string(),
    ))
}

#[guest_function("24K_in_8K_out")]
fn twenty_four_k_in_eight_k_out(input: Vec<Bytes>) -> Vec<Bytes> {
    let input = input.concat();
    assert!(input.len() == 24 * 1024, "Input must be 24K bytes");
    byte_chunks_from_vec(input[..8 * 1024].to_vec())
}

#[guest_function("CallGivenParamlessHostFuncThatReturnsI64")]
fn call_given_paramless_hostfunc_that_returns_i64(hostfuncname: String) -> Result<i64> {
    call_host::<i64>(&hostfuncname, ())
}

#[guest_function("UseSSE2Registers")]
#[cfg(target_arch = "x86_64")]
fn use_sse2_registers() {
    let val: f32 = 1.2f32;
    unsafe { core::arch::asm!("movss xmm1, DWORD PTR [{0}]", in(reg) &val) };
}

#[guest_function("SetDr0")]
fn set_dr0(value: u64) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov dr0, {}", in(reg) value)
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("msr dbgbvr0_el1, {}", in(reg) value)
    };
}

#[guest_function("GetDr0")]
fn get_dr0() -> u64 {
    let value: u64;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, dr0", out(reg) value)
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mrs {}, dbgbvr0_el1", out(reg) value)
    };
    value
}

#[guest_function("ReadXcr0")]
#[cfg(target_arch = "x86_64")]
fn read_xcr0() -> u64 {
    let value_low: u32;
    let value_high: u32;
    // SAFETY: The test guest runs at CPL0. CR4 is restored before returning.
    unsafe {
        core::arch::asm!(
            "mov {original_cr4}, cr4",
            "mov {enabled_cr4}, {original_cr4}",
            "or {enabled_cr4}, {osxsave}",
            "mov cr4, {enabled_cr4}",
            "xgetbv",
            "mov cr4, {original_cr4}",
            original_cr4 = out(reg) _,
            enabled_cr4 = out(reg) _,
            osxsave = const 1u64 << 18,
            in("ecx") 0u32,
            out("eax") value_low,
            out("edx") value_high,
            options(nostack, nomem)
        );
    }
    ((value_high as u64) << 32) | value_low as u64
}

#[guest_function("WriteXcr0")]
#[cfg(target_arch = "x86_64")]
fn write_xcr0(value: u64) {
    // SAFETY: The test guest runs at CPL0. The caller supplies a valid XCR0
    // value, and CR4 is restored before returning.
    unsafe {
        core::arch::asm!(
            "mov {original_cr4}, cr4",
            "mov {enabled_cr4}, {original_cr4}",
            "or {enabled_cr4}, {osxsave}",
            "mov cr4, {enabled_cr4}",
            "xsetbv",
            "mov cr4, {original_cr4}",
            original_cr4 = out(reg) _,
            enabled_cr4 = out(reg) _,
            osxsave = const 1u64 << 18,
            in("ecx") 0u32,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, nomem)
        );
    }
}

#[guest_function("Add")]
fn add(a: i32, b: i32) -> Result<i32> {
    #[host_function("HostAdd")]
    fn host_add(a: i32, b: i32) -> Result<i32>;

    host_add(a, b)
}

// Does nothing, but used for testing large parameters
#[guest_function("LargeParameters")]
fn large_parameters(v: Vec<Bytes>, s: String) {
    black_box((v, s));
}

#[guest_function("MapZeroInitPage")]
fn map_zero_init_page(base: u64) -> bool {
    // SAFETY: The test supplies an unused, page-aligned GVA.
    unsafe {
        hyperlight_guest_bin::paging::map_region(
            0,
            base as *mut u8,
            PAGE_SIZE as u64,
            MappingKind::ZeroInit(BasicMapping {
                readable: true,
                writable: true,
                executable: false,
            }),
        );
        hyperlight_guest_bin::paging::barrier::first_valid_same_ctx();
    }
    true
}

#[guest_function("ReadMappedBuffer")]
fn read_mapped_buffer(base: u64, len: u64, do_map: bool) -> Vec<Bytes> {
    let base = base as usize as *const u8;
    let len = len as usize;

    if do_map {
        // Callers pass a page-aligned base and a nonzero length, so rounding
        // the length up covers the whole buffer.
        unsafe {
            hyperlight_guest_bin::paging::map_region(
                base as _,
                base as _,
                len.next_multiple_of(PAGE_SIZE) as u64,
                MappingKind::Basic(BasicMapping {
                    readable: true,
                    writable: true,
                    executable: true,
                }),
            );
            hyperlight_guest_bin::paging::barrier::first_valid_same_ctx();
        }
    }

    let data = unsafe { core::slice::from_raw_parts(base, len) };

    vec![Bytes::copy_from_slice(data)]
}

#[guest_function("CheckMapped")]
fn check_mapped_buffer(base: u64) -> bool {
    hyperlight_guest_bin::paging::virt_to_phys(base)
        .next()
        .is_some()
}

#[guest_function("WriteMappedBuffer")]
fn write_mapped_buffer(base: u64, len: u64) -> bool {
    let base = base as usize as *mut u8;
    let len = len as usize;

    // Callers pass a page-aligned base and a nonzero length, so rounding the
    // length up covers the whole buffer.
    unsafe {
        hyperlight_guest_bin::paging::map_region(
            base as _,
            base as _,
            len.next_multiple_of(PAGE_SIZE) as u64,
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: true,
                executable: true,
            }),
        );
        hyperlight_guest_bin::paging::barrier::first_valid_same_ctx();
    };

    let data = unsafe { core::slice::from_raw_parts_mut(base, len) };

    // should fail
    data[0] = 0x42;

    // should never reach this
    true
}

fn dicachesync(_base: *mut u8, _len: usize) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ctr_el0: u64;
        core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr_el0);
        let iminline = 4 * (1 << (ctr_el0 & 0xf));
        #[allow(unused)]
        let dminline = 4 * (1 << ((ctr_el0 >> 16) & 0xf));
        // See the comment in the `KVM_EXIT_ARM_NISV` case of
        // `run_vcpu` in
        // src/hyperlight_host/src/hypervisor/virtual_machine/kvm.rs
        // for an explanation of why this cache maintenance sequence
        // is so complex.
        core::arch::asm!("
            ldr xzr, [{addr}]
            msr nzcv, xzr
            b 2f

        0:  ldr xzr, [{tmp}]
            msr nzcv, xzr
            b 3f
        1:  ldr xzr, [{tmp}]
            msr nzcv, xzr
            b 4f

        2:  mov {tmp}, {addr}

        3:  dc cvau, {tmp}
            b.eq 0b
            add {tmp}, {tmp}, {dminline:x}
            cmp {tmp}, {max}
            b.lt 3b

            dsb ish

            mov {tmp}, {addr}

        4:  ic ivau, {tmp}
            b.eq 1b
            add {tmp}, {tmp}, {iminline:x}
            cmp {tmp}, {max}
            b.lt 4b

            dsb ish
            isb
        ",
            iminline = in(reg) iminline,
            dminline = in(reg) dminline,
            addr = in(reg) _base as usize,
            max = in(reg) _base as usize + _len,
            tmp = out(reg) _);
    }
}

#[guest_function("ExecMappedBuffer")]
fn exec_mapped_buffer(base: u64, len: u64) -> bool {
    let base = base as usize as *mut u8;
    let len = len as usize;

    unsafe {
        hyperlight_guest_bin::paging::map_region(
            base as _,
            base as _,
            len.next_multiple_of(PAGE_SIZE) as u64,
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: true,
                executable: true,
            }),
        );
        hyperlight_guest_bin::paging::barrier::first_valid_same_ctx();
    };

    let data = unsafe { core::slice::from_raw_parts(base, len) };

    // Should be safe as long as data is something like a NOOP followed by a RET
    let func: fn() = unsafe { core::mem::transmute(data.as_ptr()) };

    dicachesync(base, len);

    func();

    true
}

#[guest_function("CallHostExpectError")]
fn call_host_expect_error(hostfuncname: String) -> Result<()> {
    let res = call_host::<i32>(&hostfuncname, ());

    let Err(e) = res else {
        return Err(HyperlightGuestError::new(
            ErrorCode::GuestError,
            "Expected host function to fail, but it succeeded".to_string(),
        ));
    };

    assert_eq!(e.kind, ErrorCode::HostFunctionError);
    assert_eq!(
        e.message,
        format!("HostFunction {hostfuncname} was not found")
    );
    Ok(())
}

#[guest_function("ReadTsc")]
#[cfg(target_arch = "x86_64")]
fn read_tsc() -> u64 {
    // SAFETY: RDTSC reads the time-stamp counter and has no memory effects.
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[guest_function("ReadMSR")]
#[cfg(target_arch = "x86_64")]
fn read_msr(msr: u32) -> u64 {
    let (read_eax, read_edx): (u32, u32);
    // SAFETY: The test guest runs at CPL0, and the operands declare every register used.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") read_eax,
            out("edx") read_edx,
            options(nostack, nomem)
        );
    }
    ((read_edx as u64) << 32) | (read_eax as u64)
}

#[cfg(target_arch = "x86_64")]
fn msr_probe_gp_handler(
    exception_number: u64,
    exception_info: *mut ExceptionInfo,
    _context: *mut Context,
    _page_fault_address: u64,
) -> bool {
    if exception_number != 13 || !MSR_PROBE_ACTIVE.load(Ordering::Acquire) {
        return false;
    }

    // SAFETY: The exception frame and faulting RIP are valid while the handler runs.
    let (rip, opcode) = unsafe {
        let rip = core::ptr::read_volatile(&(*exception_info).rip);
        (rip, core::ptr::read_volatile(rip as *const [u8; 2]))
    };
    if opcode != [0x0F, 0x32] {
        return false;
    }

    MSR_PROBE_FAULTED.store(true, Ordering::Release);
    // SAFETY: RDMSR is two bytes. Resuming after it skips the expected fault.
    unsafe {
        core::ptr::write_volatile(&mut (*exception_info).rip, rip + 2);
    }
    true
}

#[guest_function("ProbeReadableMSRs")]
#[cfg(target_arch = "x86_64")]
fn probe_readable_msrs(start: u32, count: u32) -> Vec<Bytes> {
    const MAX_MSRS_PER_PROBE: u32 = 4096;
    const GP_VECTOR: usize = 13;

    assert!(count <= MAX_MSRS_PER_PROBE);
    let mut readable = vec![0u8; count.div_ceil(8) as usize];
    let handler = &hyperlight_guest_bin::exception::arch::HANDLERS[GP_VECTOR];

    // Touch the atomics before installing the handler so it cannot page fault
    // while handling an MSR fault on the exception stack.
    MSR_PROBE_FAULTED.store(false, Ordering::Relaxed);
    MSR_PROBE_ACTIVE.store(false, Ordering::Relaxed);
    handler
        .compare_exchange(
            0,
            msr_probe_gp_handler as *const () as usize as u64,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .expect("general protection handler already installed");
    MSR_PROBE_ACTIVE.store(true, Ordering::Release);

    for offset in 0..count {
        MSR_PROBE_FAULTED.store(false, Ordering::Release);
        // SAFETY: The test guest runs at CPL0. The temporary #GP handler skips
        // unsupported RDMSR instructions and records their indices.
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") start.wrapping_add(offset),
                lateout("eax") _,
                lateout("edx") _,
                options(nostack)
            );
        }
        if !MSR_PROBE_FAULTED.load(Ordering::Acquire) {
            readable[offset as usize / 8] |= 1 << (offset % 8);
        }
    }

    MSR_PROBE_ACTIVE.store(false, Ordering::Release);
    handler.store(0, Ordering::Release);
    vec![Bytes::from(readable)]
}

#[guest_function("IncrementActiveSsp")]
#[cfg(target_arch = "x86_64")]
fn increment_active_ssp() -> u64 {
    const MSR_IA32_S_CET: u32 = 0x6A2;
    const CR4_CET: u64 = 1 << 23;

    let shadow_stack_gpa = unsafe { hyperlight_guest::prim_alloc::alloc_phys_pages(1) };
    let shadow_stack = hyperlight_guest_bin::paging::phys_to_virt(shadow_stack_gpa)
        .expect("allocated shadow stack is outside scratch");
    let restore_token = (shadow_stack as u64 + 8) | 1;
    unsafe {
        core::ptr::write_volatile(shadow_stack.cast::<u64>(), restore_token);
        hyperlight_guest_bin::paging::map_region(
            shadow_stack_gpa,
            shadow_stack,
            hyperlight_common::vmem::PAGE_SIZE as u64,
            MappingKind::Basic(BasicMapping {
                readable: true,
                writable: false,
                executable: false,
            }),
        );
        core::arch::asm!("invlpg [{shadow_stack}]", shadow_stack = in(reg) shadow_stack);
    }

    let original_s_cet = read_msr(MSR_IA32_S_CET);
    let original_s_cet_low = original_s_cet as u32;
    let original_s_cet_high = (original_s_cet >> 32) as u32;
    let after: u64;

    // SAFETY: The test guest runs at CPL0. The restore token is on a read-only, dirty page,
    // and CET is disabled before the function returns.
    unsafe {
        core::arch::asm!(
            "mov {original_cr4}, cr4",
            "mov {cet_cr4}, {original_cr4}",
            "or {cet_cr4}, {cr4_cet}",
            "mov cr4, {cet_cr4}",
            "mov ecx, {s_cet}",
            "mov eax, 1",
            "xor edx, edx",
            "wrmsr",
            "rstorssp [{shadow_stack}]",
            "incsspq {increment}",
            "rdsspq {after}",
            "mov ecx, {s_cet}",
            "mov eax, {original_s_cet_low:e}",
            "mov edx, {original_s_cet_high:e}",
            "wrmsr",
            "mov cr4, {original_cr4}",
            original_cr4 = out(reg) _,
            cet_cr4 = out(reg) _,
            after = out(reg) after,
            shadow_stack = in(reg) shadow_stack,
            increment = in(reg) 1_u64,
            original_s_cet_low = in(reg) original_s_cet_low,
            original_s_cet_high = in(reg) original_s_cet_high,
            s_cet = const MSR_IA32_S_CET,
            cr4_cet = const CR4_CET,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nostack)
        );
    }

    after
}

#[guest_function("CetShadowStackSupported")]
#[cfg(target_arch = "x86_64")]
fn cet_shadow_stack_supported() -> bool {
    core::arch::x86_64::__cpuid(0).eax >= 7
        && core::arch::x86_64::__cpuid_count(7, 0).ecx & (1 << 7) != 0
}

#[guest_function("ReadActiveSsp")]
#[cfg(target_arch = "x86_64")]
fn read_active_ssp() -> u64 {
    const MSR_IA32_S_CET: u32 = 0x6A2;
    const CR4_CET: u64 = 1 << 23;

    let original_s_cet = read_msr(MSR_IA32_S_CET);
    let original_s_cet_low = original_s_cet as u32;
    let original_s_cet_high = (original_s_cet >> 32) as u32;
    let ssp: u64;

    // SAFETY: The test guest runs at CPL0. RDSSPQ only reads the SSP register,
    // and CET is disabled before the function returns.
    unsafe {
        core::arch::asm!(
            "mov {original_cr4}, cr4",
            "mov {cet_cr4}, {original_cr4}",
            "or {cet_cr4}, {cr4_cet}",
            "mov cr4, {cet_cr4}",
            "mov ecx, {s_cet}",
            "mov eax, 1",
            "xor edx, edx",
            "wrmsr",
            "rdsspq {ssp}",
            "mov ecx, {s_cet}",
            "mov eax, {original_s_cet_low:e}",
            "mov edx, {original_s_cet_high:e}",
            "wrmsr",
            "mov cr4, {original_cr4}",
            original_cr4 = out(reg) _,
            cet_cr4 = out(reg) _,
            ssp = out(reg) ssp,
            original_s_cet_low = in(reg) original_s_cet_low,
            original_s_cet_high = in(reg) original_s_cet_high,
            s_cet = const MSR_IA32_S_CET,
            cr4_cet = const CR4_CET,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
            options(nostack)
        );
    }

    ssp
}

#[guest_function("NestedVirtualizationCpuid")]
#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
fn nested_virtualization_cpuid() -> u32 {
    // SAFETY: CPUID leaves 0, 1, and 0x80000000 are always available on x86_64.
    let vmx = unsafe { core::arch::x86_64::__cpuid(1) }.ecx & (1 << 5) != 0;
    let max_extended = unsafe { core::arch::x86_64::__cpuid(0x8000_0000) }.eax;
    let svm = max_extended >= 0x8000_0001
        && unsafe { core::arch::x86_64::__cpuid(0x8000_0001) }.ecx & (1 << 2) != 0;
    u32::from(vmx) | (u32::from(svm) << 1)
}

#[guest_function("WriteKernelGsBaseViaSwapgs")]
#[cfg(target_arch = "x86_64")]
fn write_kernel_gs_base_via_swapgs(value: u64) {
    // SAFETY: The test guest runs at CPL0, and CR4 is restored before returning.
    unsafe {
        core::arch::asm!(
            "mov {original_cr4}, cr4",
            "mov {enabled_cr4}, {original_cr4}",
            "or {enabled_cr4}, {fsgsbase}",
            "mov cr4, {enabled_cr4}",
            "wrgsbase {value}",
            "swapgs",
            "mov cr4, {original_cr4}",
            original_cr4 = out(reg) _,
            enabled_cr4 = out(reg) _,
            fsgsbase = const 1 << 16,
            value = in(reg) value,
            options(nostack)
        );
    }
}

#[guest_function("ReadKernelGsBaseViaSwapgs")]
#[cfg(target_arch = "x86_64")]
fn read_kernel_gs_base_via_swapgs() -> u64 {
    let value: u64;
    // SAFETY: The test guest runs at CPL0, and SWAPGS and CR4 are restored before returning.
    unsafe {
        core::arch::asm!(
            "mov {original_cr4}, cr4",
            "mov {enabled_cr4}, {original_cr4}",
            "or {enabled_cr4}, {fsgsbase}",
            "mov cr4, {enabled_cr4}",
            "swapgs",
            "rdgsbase {value}",
            "swapgs",
            "mov cr4, {original_cr4}",
            original_cr4 = out(reg) _,
            enabled_cr4 = out(reg) _,
            value = lateout(reg) value,
            fsgsbase = const 1 << 16,
            options(nostack)
        );
    }
    value
}

#[guest_function("WriteMSR")]
#[cfg(target_arch = "x86_64")]
fn write_msr(msr: u32, value: u64) {
    let eax = (value & 0xFFFFFFFF) as u32;
    let edx = ((value >> 32) & 0xFFFFFFFF) as u32;
    // SAFETY: The test guest runs at CPL0, and the operands declare every register used.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") eax,
            in("edx") edx,
            options(nostack, nomem)
        );
    }
}

/// Attempts to enter VMX operation by setting `CR4.VMXE`, the prerequisite for
/// `VMXON` and any nested VM-enter or VM-exit. Hyperlight hides VMX from guest
/// CPUID, so `CR4.VMXE` is a reserved bit and the write faults.
#[guest_function("EnableVmxOperation")]
#[cfg(target_arch = "x86_64")]
fn enable_vmx_operation() {
    // SAFETY: The test guest runs at CPL0. The write is expected to fault, and
    // the sandbox is discarded afterward.
    unsafe {
        core::arch::asm!(
            "mov {cr4}, cr4",
            "or {cr4}, {vmxe}",
            "mov cr4, {cr4}",
            cr4 = out(reg) _,
            vmxe = const 1u64 << 13,
            options(nostack)
        );
    }
}

/// Returns whether the guest CPUID advertises x2APIC (`CPUID.1:ECX[21]`).
#[guest_function("X2apicSupported")]
#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
fn x2apic_supported() -> bool {
    // SAFETY: CPUID leaf 1 is always available on x86_64.
    unsafe { core::arch::x86_64::__cpuid(1) }.ecx & (1 << 21) != 0
}

/// Executes `VMLAUNCH`, a VM-enter. The guest can never enter VMX operation, so
/// the instruction raises `#UD` before any VMCS-field MSR load or store runs.
#[guest_function("ExecuteVmlaunch")]
#[cfg(target_arch = "x86_64")]
fn execute_vmlaunch() {
    // SAFETY: The test guest runs at CPL0. The instruction is expected to fault
    // (#UD outside VMX operation), and the sandbox is discarded afterward.
    unsafe {
        core::arch::asm!("vmlaunch", options(nostack));
    }
}

#[hyperlight_guest_bin::main]
#[instrument(skip_all, parent = Span::current(), level= "Trace")]
fn main() {}

#[guest_function("PrintOutputWithHostPrint")]
fn print_output_via_host(message: String) -> Result<i32> {
    call_host("HostPrint", message.as_str())
}

#[host_function("HostMethod")]
fn host_method(message: &str) -> Result<i32>;

#[guest_function("GuestMethod")]
fn guest_function(message: String) -> Result<i32> {
    let message = format!("Hello from GuestFunction, {}", message);
    host_method(&message)
}

#[host_function("HostMethod1")]
fn host_method_1(message: &str) -> Result<i32>;

#[guest_function("GuestMethod1")]
fn guest_function1(message: String) -> Result<i32> {
    let message = format!("Hello from GuestFunction1, {}", message);
    host_method_1(&message)
}

#[guest_function("GuestMethod2")]
fn guest_function2(message: String) -> Result<i32> {
    let message = format!("Hello from GuestFunction2, {}", message);
    host_method_1(&message)
}

#[guest_function("GuestMethod3")]
fn guest_function3(message: String) -> Result<i32> {
    let message = format!("Hello from GuestFunction3, {}", message);
    host_method_1(&message)
}

#[host_function("HostMethod4")]
fn host_method_4(message: &str) -> Result<()>;

#[guest_function("GuestMethod4")]
fn guest_function4() -> Result<()> {
    host_method_4("Hello from GuestFunction4")
}

#[guest_function("LogMessageWithSource")]
fn guest_log_message(message: String, source: String, level: i32) -> i32 {
    let mut log_level = level;
    if !(0..=6).contains(&log_level) {
        log_level = 0;
    }

    guest_logger::log_message(
        LogLevel::from(log_level as u8),
        &message,
        &source,
        "guest_log_message",
        file!(),
        line!(),
    );

    message.len() as i32
}

#[guest_function("CallErrorMethod")]
fn call_error_method(message: String) -> Result<i32> {
    #[host_function("ErrorMethod")]
    fn error_method(message: &str) -> Result<i32>;

    let message = format!("Error From Host: {}", message);
    error_method(&message)
}

#[guest_function("CallHostSpin")]
fn call_host_spin() -> Result<()> {
    #[host_function("Spin")]
    fn host_spin() -> Result<()>;

    host_spin()
}

#[guest_function("HostCallLoop")]
fn host_call_loop(host_func_name: String) -> Result<Vec<Bytes>> {
    loop {
        call_host::<()>(&host_func_name, ()).unwrap();
    }
}

// Calls the given host function (no param, no return value) and then spins indefinitely.
#[guest_function("CallHostThenSpin")]
fn call_host_then_spin(host_func_name: String) -> Result<()> {
    call_host::<()>(&host_func_name, ())?;
    #[expect(
        clippy::empty_loop,
        reason = "This function is used to keep the CPU busy"
    )]
    loop {}
}

#[instrument(skip_all, parent = Span::current(), level= "Trace")]
fn fuzz_traced_function(depth: u32, max_depth: u32, msg: &str) -> u32 {
    if depth < max_depth {
        tracing::info!("{}", msg);

        fuzz_traced_function(depth + 1, max_depth, msg) + 1
    } else {
        0
    }
}

#[guest_function("FuzzGuestTrace")]
fn fuzz_guest_trace(max_depth: u32, msg: String) -> u32 {
    fuzz_traced_function(0, max_depth, &msg)
}

// Interprets the given guest function call as a host function call and dispatches it to the host.
#[allow(deprecated)]
fn fuzz_host_function(func: FunctionCall) -> Result<Values> {
    let mut params = func.parameters;
    // first parameter must be string (the name of the host function to call)
    let host_func_name = match params.remove(0) {
        // TODO use `swap_remove` instead of `remove` if performance is an issue, but left out
        // to avoid confusion for replicating failure cases
        Value::String(name) => name,
        _ => {
            return Err(HyperlightGuestError::new(
                ErrorCode::GuestFunctionParameterTypeMismatch,
                "Invalid parameters passed to fuzz_host_function".to_string(),
            ));
        }
    };

    hyperlight_guest_bin::host_comm::call_host_function(&host_func_name, params, &func.return_types)
}

#[hyperlight_guest_bin::dispatch]
#[instrument(skip_all, parent = Span::current(), level= "Trace")]
fn dispatch(function_call: FunctionCall) -> Result<Values> {
    if function_call.function_name == "FuzzHostFunc" {
        return fuzz_host_function(function_call);
    }

    let message = "Hi this is a log message that will overwrite the shared buffer if the stack is not working correctly";

    guest_logger::log_message(
        LogLevel::Information,
        message,
        "source",
        "caller",
        "file",
        1,
    );

    let result = call_host::<i32>("HostPrint", message)?;
    let function_name = function_call.function_name.clone();
    let param_len = function_call.parameters.len();
    let call_type = function_call.function_call_type().clone();

    if function_name != "ThisIsNotARealFunctionButTheNameIsImportant"
        || param_len != 0
        || call_type != FunctionCallType::Guest
        || result != 100
    {
        return Err(HyperlightGuestError::new(
            ErrorCode::GuestFunctionNotFound,
            function_name,
        ));
    }

    Ok(smallvec![Value::Int(99)])
}
