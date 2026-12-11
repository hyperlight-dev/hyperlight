# Picolibc Integration

Hyperlight uses [picolibc](https://github.com/picolibc/picolibc) as its C standard library for guest
binaries, replacing the previous musl-based approach. Picolibc is a lightweight C library designed
for embedded systems, making it well-suited for Hyperlight's micro-VM environment.

## Overview

The picolibc integration is controlled by the `libc` feature flag on the `hyperlight-guest-bin`
crate (enabled by default). When enabled, the build script compiles picolibc from source using the
vendored submodule at `src/hyperlight_libc/third_party/picolibc`.

The submodule points to [picolibc-bsd](https://github.com/hyperlight-dev/picolibc-bsd), a
redistribution of picolibc with all copyleft-licensed files (GPL/AGPL) removed from the tree and
history. Only BSD/MIT/permissive-licensed source files are present. See `NOTICE.txt` for full
licensing details.

## Host Function Stubs

When the `libc` feature is enabled, the POSIX stubs in `src/hyperlight_guest_bin/src/libc_stubs.rs`
provide C-compatible implementations of `read`, `write`, `clock_gettime`, `gettimeofday`, and other
functions that picolibc calls internally.

### Read (stdin)

The `read()` stub returns **EOF (0)** immediately for stdin (fd 0) without contacting the host.
Other file descriptors return `EBADF`.

### Write (stdout / stderr)

The `write()` stub delegates to the `HostPrint` host function. Only stdout (fd 1) and stderr (fd 2)
are supported; both map to the same `HostPrint` call, which accepts a `String` parameter and returns
an `Int`. Other file descriptors return `EBADF`.

### Time

The `clock_gettime()`, `gettimeofday()`, stubs do **not** call out to the host. Instead they return
a synthetic monotonically-increasing timestamp: the first call returns Unix epoch + 1 s
(`1970-01-01 00:00:01`), the second returns epoch + 2 s, and so on. The nanosecond/microsecond
component is always zero.

## Entropy

`hyperlight-libc` provides `getentropy()` for requests up to 256 bytes.
It uses `RDRAND` on x86-64 and `RNDR` on AArch64 after checking guest-visible
CPU features. Each word gets at most ten attempts. Missing hardware or exhausted
retries call the optional `HostGetEntropy` host function. Hyperlight provides no
host implementation or registration helper. Consumers can register
`HostGetEntropy` through `SandboxBuilder::host_function` with the signature
`FnMut(i32) -> Result<Vec<Bytes>>`. Implementations must validate the requested count
is between 0 and 256 and return exactly that many cryptographically secure bytes.
No guest pointers cross the interface. The guest rejects responses with the
wrong length. A missing function or failed host call returns `EIO`.

Success fills the entire buffer, preserves errno, and returns 0.
Host-call or host RNG failures return -1 with `EIO`.
Requests over 256 bytes fail with `EIO`.
A null buffer with nonzero length fails with `EFAULT`. Zero-length requests
succeed. Errors leave the buffer unchanged.

Picolibc's `arc4random()` and `arc4random_buf()` use `getentropy()` to seed their
ChaCha generator. `hyperlight-guest-bin` supplies the `arc4random_abort` hook to
abort with an entropy failure message if seeding fails. Its
`arc4random_fork_detect` hook uses the existing libc reseed request to reseed
before returning buffered bytes after snapshot restore, including persisted
snapshots and cloned instances. The snapshot contains the generator state and
any randomness already retained by the application.

## Build Configuration

The build script (`build.rs`) generates a `picolibc.h` configuration header that controls which
picolibc features are enabled. Key features:

- Single-threaded: no locking or TLS support
- Global errno: uses a single global `errno` variable
- Tiny stdio: minimal stdio implementation
- No malloc: memory allocation is handled by the Rust global allocator
- IEEE math: math library without errno side effects

For full details on available picolibc build options, see the
[picolibc build documentation](https://github.com/picolibc/picolibc/blob/main/doc/build.md).

The file list of picolibc sources to compile is maintained in `build_files.rs`.

## Pinned Snapshot

Hyperlight uses the BSD-filtered snapshot of upstream
[`ff59ec82f`](https://github.com/picolibc/picolibc/commit/ff59ec82f), based on Picolibc
1.8.12. This snapshot includes the buffered `fwrite` fixes and follow-up fixes for
error reporting on `fclose` and buffered stream positioning.

## Updating Picolibc

To update picolibc to a new version:

1. Import new upstream commits into the
   [picolibc-bsd](https://github.com/hyperlight-dev/picolibc-bsd) fork. See `picolibc-bsd` README.md
   for instructions how to do that.

2. Update the submodule in hyperlight:

    ```bash
    cd src/hyperlight_libc/third_party/picolibc
    git fetch origin
    git checkout <new-fork-tag>
    cd ../../../..
    git add src/hyperlight_libc/third_party/picolibc
    ```

3. Verify licensing: The fork's CI runs scancode-toolkit to ensure no copyleft files are present.
   Review the CI results on the fork.

4. Update `build_files.rs`: Compare the file list against the new version's meson build files. Files
   may have been added, removed, or renamed. The meson build definitions in `libc/meson.build` and
   `libm/meson.build` (and their subdirectory `meson.build` files) are the source of truth for which
   files to compile.

5. Update version strings in `build.rs`: Update the `__PICOLIBC_VERSION__`, `__PICOLIBC__`,
   `__PICOLIBC_MINOR__`, `__PICOLIBC_PATCHLEVEL__`, `_NEWLIB_VERSION`, and related defines in
   `gen_config_file()`.

6. Update `NOTICE.txt`: Bump the version number in the picolibc entry.

7. Build and test:
    ```bash
    just guests
    just test
    ```
