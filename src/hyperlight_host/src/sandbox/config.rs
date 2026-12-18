// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::cmp::max;
use std::time::Duration;

use hyperlight_common::log_level::GuestLogFilter;
use hyperlight_common::virtq::G2H_LOWER_SLOT_SIZE;
use hyperlight_common::vmem::PAGE_SIZE;
#[cfg(target_os = "linux")]
use libc::c_int;
use tracing::{Span, instrument};
use tracing_core::LevelFilter;

pub(crate) mod defaults {
    use std::time::Duration;

    use hyperlight_common::vmem::PAGE_SIZE;

    pub(crate) const INTERRUPT_RETRY_DELAY: Duration = Duration::from_micros(500);
    pub(crate) const INTERRUPT_VCPU_SIGRTMIN_OFFSET: u8 = 0;
    pub(crate) const SCRATCH_SIZE: usize = 0x64000;
    pub(crate) const G2H_QUEUE_SIZE: usize = 64;
    pub(crate) const H2G_QUEUE_SIZE: usize = 32;
    pub(crate) const G2H_BUFFER_SIZE: usize = PAGE_SIZE;
    pub(crate) const H2G_BUFFER_SIZE: usize = PAGE_SIZE;
    pub(crate) const G2H_POOL_PAGES: usize = 12;
    pub(crate) const H2G_POOL_PAGES: usize = 8;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const MAX_GUEST_MSRS: usize = 16;
}

/// Settings for one guest transport queue.
///
/// [`SandboxBuilder`](crate::SandboxBuilder) normalizes these settings when applied.
/// The guest-to-host queue reserves an extra pool page for lower-tier buffers.
///
/// ```
/// use hyperlight_host::{QueueConfig, SandboxBuilder};
///
/// let builder = SandboxBuilder::from_bytes([])
///     .host_to_guest_queue(QueueConfig {
///         queue_size: 64,
///         ..QueueConfig::DEFAULT_HOST_TO_GUEST
///     });
/// assert_eq!(builder.get_host_to_guest_queue().queue_size, 64);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueConfig {
    /// Descriptor count, rounded up to a power of two in `2..=32768`.
    pub queue_size: usize,
    /// Buffer capacity in bytes, clamped to `256..=u32::MAX`.
    /// For the guest-to-host queue, this applies to upper-tier buffers.
    pub buffer_size: usize,
    /// Pool size in guest pages, raised to the minimum transport capacity.
    pub pool_pages: usize,
}

impl QueueConfig {
    /// The default guest-to-host queue settings.
    pub const DEFAULT_GUEST_TO_HOST: Self = Self {
        queue_size: defaults::G2H_QUEUE_SIZE,
        buffer_size: defaults::G2H_BUFFER_SIZE,
        pool_pages: defaults::G2H_POOL_PAGES,
    };
    /// The default host-to-guest queue settings.
    pub const DEFAULT_HOST_TO_GUEST: Self = Self {
        queue_size: defaults::H2G_QUEUE_SIZE,
        buffer_size: defaults::H2G_BUFFER_SIZE,
        pool_pages: defaults::H2G_POOL_PAGES,
    };
}

/// Used for passing debug configuration to a sandbox
#[cfg(gdb)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DebugInfo {
    /// Guest debug port
    pub port: u16,
}

/// Errors returned when declaring guest MSRs.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GuestMsrError {
    /// The declared MSR set exceeds its fixed capacity.
    #[error("declared guest MSRs exceed the maximum of {maximum} distinct entries")]
    CapacityExceeded {
        /// Maximum number of distinct declared MSRs.
        maximum: usize,
    },
}

/// Tunes snapshot restore performance by choosing how scratch is cleared.
///
/// All strategies clear scratch to zero. Performance depends on sandbox
/// size, workload, and backend.
///
/// The strategy controls equal-size restores.
/// Size changes, construction, and recreation allocate fresh scratch.
/// Unsupported strategies and reset failures return errors.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum MemoryResetStrategy {
    /// Use the backend's default mechanism.
    ///
    /// KVM falls back to in-place zeroing if discard fails.
    #[default]
    PlatformDefault,
    /// Overwrite the existing scratch allocation with zeros.
    ZeroInPlace,
    /// Discard scratch contents using OS discard or allocation replacement.
    ///
    /// KVM uses `MADV_DONTNEED`. Windows replaces the allocation and remaps
    /// guest memory. MSHV and HVF do not support this strategy.
    /// Page allocation and mapping costs can be deferred until the guest
    /// accesses the memory.
    Discard,
}

/// The complete set of configuration needed to create a Sandbox
#[deprecated(
    since = "0.18.0",
    note = "use SandboxBuilder to create and configure sandboxes"
)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct SandboxConfiguration {
    /// Guest core dump output directory
    /// This field is by default set to true which means the value core dumps will be placed in:
    /// - HYPERLIGHT_CORE_DUMP_DIR environment variable if it is set
    /// - default value of the temporary directory
    ///
    /// The core dump files generation can be disabled by setting this field to false.
    #[cfg(crashdump)]
    guest_core_dump: bool,
    /// Guest gdb debug port
    #[cfg(gdb)]
    guest_debug_info: Option<DebugInfo>,
    /// Delay between interrupt retries. This duration specifies how long to wait
    /// between attempts to send signals to the thread running the sandbox's VCPU.
    /// Multiple retries may be necessary because signals only interrupt the VCPU
    /// thread when the vcpu thread is in kernel space. There's a narrow window during which a
    /// signal can be delivered to the thread, but the thread may not yet
    /// have entered kernel space.
    interrupt_retry_delay: Duration,
    /// Offset from `SIGRTMIN` used to determine the signal number for interrupting
    /// the VCPU thread. The actual signal sent is `SIGRTMIN + interrupt_vcpu_sigrtmin_offset`.
    ///
    /// This signal must fall within the valid real-time signal range supported by the host.
    ///
    /// Note: Since real-time signals can vary across platforms, ensure that the offset
    /// results in a signal number that is not already in use by other components of the system.
    interrupt_vcpu_sigrtmin_offset: u8,
    /// How much writable memory to offer the guest
    scratch_size: usize,
    #[cfg(target_os = "windows")]
    whp_prefault_bytes: usize,
    memory_reset_strategy: MemoryResetStrategy,
    /// The maximum log level enabled for guest code execution.
    ///
    /// If unset, the level is determined from the `RUST_LOG` environment
    /// variable, defaulting to [`LevelFilter::ERROR`] when no level is found.
    /// Stored as the guest ABI's numeric log-filter value, with `u64::MAX`
    /// representing an unset value, to keep this `#[repr(C)]` struct FFI-safe.
    max_guest_log_level: u64,
    /// Number of descriptors in the G2H virtqueue.
    g2h_queue_size: usize,
    /// Number of descriptors in the H2G virtqueue.
    h2g_queue_size: usize,
    /// Capacity of each G2H upper-tier buffer.
    g2h_buffer_size: usize,
    /// Capacity of each H2G buffer.
    h2g_buffer_size: usize,
    /// Number of pages in the G2H buffer pool.
    g2h_pool_pages: usize,
    /// Number of pages in the H2G buffer pool.
    h2g_pool_pages: usize,
    /// Declared guest MSRs, stored inline to keep this type `Copy`.
    #[cfg(target_arch = "x86_64")]
    guest_msrs: [u32; Self::MAX_GUEST_MSRS],
    /// Number of valid entries in `guest_msrs`.
    #[cfg(target_arch = "x86_64")]
    guest_msrs_count: usize,
}

#[allow(deprecated)]
impl SandboxConfiguration {
    /// The default interrupt retry delay
    pub const DEFAULT_INTERRUPT_RETRY_DELAY: Duration = defaults::INTERRUPT_RETRY_DELAY;
    /// The default signal offset from `SIGRTMIN` used to determine the signal number for interrupting
    pub const INTERRUPT_VCPU_SIGRTMIN_OFFSET: u8 = defaults::INTERRUPT_VCPU_SIGRTMIN_OFFSET;
    /// Scratch backs the guest heap and stack, transport pools, page
    /// tables, and exception stack.
    /// The size is 16 KiB aligned for macOS hosts.
    /// TODO: revisit when https://github.com/hyperlight-dev/hyperlight/issues/1925 is fixed
    pub const DEFAULT_SCRATCH_SIZE: usize = defaults::SCRATCH_SIZE;
    /// The default G2H virtqueue descriptor count.
    pub const DEFAULT_G2H_QUEUE_SIZE: usize = defaults::G2H_QUEUE_SIZE;
    /// The default H2G virtqueue descriptor count.
    pub const DEFAULT_H2G_QUEUE_SIZE: usize = defaults::H2G_QUEUE_SIZE;
    /// The default G2H upper-tier buffer size.
    pub const DEFAULT_G2H_BUFFER_SIZE: usize = defaults::G2H_BUFFER_SIZE;
    /// The default H2G buffer size.
    pub const DEFAULT_H2G_BUFFER_SIZE: usize = defaults::H2G_BUFFER_SIZE;
    /// The default total number of G2H pool pages.
    pub const DEFAULT_G2H_POOL_PAGES: usize = defaults::G2H_POOL_PAGES;
    /// The default total number of H2G pool pages.
    pub const DEFAULT_H2G_POOL_PAGES: usize = defaults::H2G_POOL_PAGES;
    /// The minimum G2H virtqueue descriptor count.
    const MIN_QUEUE_SIZE: usize = 2;
    /// The maximum G2H virtqueue descriptor count.
    const MAX_QUEUE_SIZE: usize = 32_768;
    /// The minimum configured transport buffer size.
    const MIN_BUFFER_SIZE: usize = G2H_LOWER_SLOT_SIZE;
    /// The maximum configured transport buffer size.
    const MAX_BUFFER_SIZE: usize = u32::MAX as usize;
    /// Maximum number of distinct guest MSRs that can be declared.
    /// KVM supports at most 16 MSR filter ranges. Each index may require its
    /// own range, so 16 is the portable limit across backends.
    #[cfg(target_arch = "x86_64")]
    pub const MAX_GUEST_MSRS: usize = defaults::MAX_GUEST_MSRS;
    const MAX_GUEST_LOG_LEVEL_UNSET: u64 = u64::MAX;

    /// Create a new configuration for a sandbox with the given sizes.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    fn new(
        scratch_size: usize,
        interrupt_retry_delay: Duration,
        interrupt_vcpu_sigrtmin_offset: u8,
        #[cfg(gdb)] guest_debug_info: Option<DebugInfo>,
        #[cfg(crashdump)] guest_core_dump: bool,
    ) -> Self {
        Self {
            scratch_size,
            #[cfg(target_os = "windows")]
            whp_prefault_bytes: 0,
            memory_reset_strategy: MemoryResetStrategy::default(),
            max_guest_log_level: Self::MAX_GUEST_LOG_LEVEL_UNSET,
            g2h_queue_size: Self::DEFAULT_G2H_QUEUE_SIZE,
            h2g_queue_size: Self::DEFAULT_H2G_QUEUE_SIZE,
            g2h_buffer_size: Self::DEFAULT_G2H_BUFFER_SIZE,
            h2g_buffer_size: Self::DEFAULT_H2G_BUFFER_SIZE,
            g2h_pool_pages: Self::DEFAULT_G2H_POOL_PAGES,
            h2g_pool_pages: Self::DEFAULT_H2G_POOL_PAGES,
            interrupt_retry_delay,
            interrupt_vcpu_sigrtmin_offset,
            #[cfg(gdb)]
            guest_debug_info,
            #[cfg(crashdump)]
            guest_core_dump,
            #[cfg(target_arch = "x86_64")]
            guest_msrs: [0; Self::MAX_GUEST_MSRS],
            #[cfg(target_arch = "x86_64")]
            guest_msrs_count: 0,
        }
    }

    /// Sets the interrupt retry delay
    #[cfg(any(kvm, mshv3, hvf))]
    pub fn set_interrupt_retry_delay(&mut self, delay: Duration) {
        self.interrupt_retry_delay = delay;
    }

    /// Get the delay between retries for interrupts
    #[cfg(any(kvm, mshv3, hvf))]
    pub fn get_interrupt_retry_delay(&self) -> Duration {
        self.interrupt_retry_delay
    }

    /// Get the signal offset from `SIGRTMIN` used to determine the signal number for interrupting the VCPU thread
    #[cfg(target_os = "linux")]
    pub fn get_interrupt_vcpu_sigrtmin_offset(&self) -> u8 {
        self.interrupt_vcpu_sigrtmin_offset
    }

    /// Declares the MSRs the guest depends on.
    ///
    /// A declared MSR's value is part of the sandbox's saved state: captured by
    /// [`Sandbox::snapshot`](crate::Sandbox::snapshot) and written
    /// back on [`Sandbox::restore`](crate::Sandbox::restore). Every
    /// MSR you do not declare is reset to a clean default on each restore.
    ///
    /// If this method is not called, only a small core of essential CPU state
    /// (kernel GS base, TSC) is saved and restored.
    ///
    /// # Platform-specific behavior
    ///
    /// * On KVM, declaring an MSR is also what lets the guest access it. The
    ///   guest faults on any `RDMSR`/`WRMSR` of an undeclared MSR.
    /// * On MSHV and WHP there is no such enforcement, so declaration only
    ///   controls what is saved and restored, not what the guest may touch.
    ///
    /// Duplicate indices, within the slice or against the existing set, are
    /// ignored and do not count toward capacity.
    ///
    /// # Errors
    ///
    /// Returns [`GuestMsrError::CapacityExceeded`] if the distinct entries
    /// would exceed [`Self::MAX_GUEST_MSRS`]. The declared set is unchanged on
    /// error.
    #[cfg(target_arch = "x86_64")]
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn guest_msrs(&mut self, indices: &[u32]) -> Result<&mut Self, GuestMsrError> {
        let additional = indices
            .iter()
            .enumerate()
            .filter(|(position, index)| {
                !self.guest_msrs[..self.guest_msrs_count].contains(index)
                    && !indices[..*position].contains(index)
            })
            .count();
        if additional > Self::MAX_GUEST_MSRS - self.guest_msrs_count {
            return Err(GuestMsrError::CapacityExceeded {
                maximum: Self::MAX_GUEST_MSRS,
            });
        }
        for &index in indices {
            if !self.guest_msrs[..self.guest_msrs_count].contains(&index) {
                self.guest_msrs[self.guest_msrs_count] = index;
                self.guest_msrs_count += 1;
            }
        }
        Ok(self)
    }

    /// Returns the declared guest MSRs.
    #[cfg(target_arch = "x86_64")]
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub(crate) fn get_guest_msrs(&self) -> &[u32] {
        &self.guest_msrs[..self.guest_msrs_count]
    }

    /// Sets the offset from `SIGRTMIN` to determine the real-time signal used for
    /// interrupting the VCPU thread.
    ///
    /// The final signal number is computed as `SIGRTMIN + offset`, and it must fall within
    /// the valid range of real-time signals supported by the host system.
    ///
    /// Returns Ok(()) if the offset is valid, or an error if it exceeds the maximum real-time signal number.
    #[cfg(target_os = "linux")]
    pub fn set_interrupt_vcpu_sigrtmin_offset(&mut self, offset: u8) -> crate::Result<()> {
        if libc::SIGRTMIN() + offset as c_int > libc::SIGRTMAX() {
            return Err(crate::new_error!(
                "Invalid SIGRTMIN offset: {}. It exceeds the maximum real-time signal number.",
                offset
            ));
        }
        self.interrupt_vcpu_sigrtmin_offset = offset;
        Ok(())
    }

    /// Toggles the guest core dump generation for a sandbox
    /// Setting this to false disables the core dump generation
    /// This is only used when the `crashdump` feature is enabled
    #[cfg(crashdump)]
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_guest_core_dump(&mut self, enable: bool) {
        self.guest_core_dump = enable;
    }

    /// Sets the configuration for the guest debug
    #[cfg(gdb)]
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_guest_debug_info(&mut self, debug_info: DebugInfo) {
        self.guest_debug_info = Some(debug_info);
    }

    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub(crate) fn get_scratch_size(&self) -> usize {
        self.scratch_size
    }

    /// Set how much writable memory to offer the guest. Scratch backs the
    /// guest heap and stack. On x86-64, a multiple of 2 MiB may let MSHV
    /// fault in guest memory faster.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_scratch_size(&mut self, scratch_size: usize) {
        self.scratch_size = scratch_size;
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn set_whp_prefault_bytes(&mut self, bytes: usize) {
        self.whp_prefault_bytes = bytes;
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn get_whp_prefault_bytes(&self) -> usize {
        self.whp_prefault_bytes
    }

    /// Tunes snapshot restore performance with [`MemoryResetStrategy`].
    ///
    /// The strategy controls equal-size restores.
    /// The destination keeps this setting across resizing and recreation.
    /// Unsupported choices fail during sandbox initialization with
    /// [`crate::HyperlightError::UnsupportedMemoryResetStrategy`].
    pub fn set_memory_reset_strategy(&mut self, strategy: MemoryResetStrategy) {
        self.memory_reset_strategy = strategy;
    }

    /// Returns the requested strategy, including an unresolved `PlatformDefault`.
    pub fn get_memory_reset_strategy(&self) -> MemoryResetStrategy {
        self.memory_reset_strategy
    }

    /// Sets the maximum log level for guest code execution.
    ///
    /// If not set, the level is determined from the `RUST_LOG` environment
    /// variable, defaulting to [`LevelFilter::ERROR`] when no level is found.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_max_guest_log_level(&mut self, log_level: LevelFilter) {
        self.max_guest_log_level = GuestLogFilter::from(log_level).into();
    }

    pub(crate) fn get_max_guest_log_level(&self) -> Option<LevelFilter> {
        if self.max_guest_log_level == Self::MAX_GUEST_LOG_LEVEL_UNSET {
            None
        } else {
            GuestLogFilter::try_from(self.max_guest_log_level)
                .ok()
                .map(Into::into)
        }
    }

    /// Get the G2H virtqueue descriptor count.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn get_g2h_queue_size(&self) -> usize {
        self.g2h_queue_size
    }

    /// Set the G2H virtqueue descriptor count.
    ///
    /// Values are rounded up to a power of two in `2..=32768`.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_g2h_queue_size(&mut self, size: usize) {
        self.g2h_queue_size = Self::normalize_queue_size(size);
    }

    /// Get the H2G virtqueue descriptor count.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn get_h2g_queue_size(&self) -> usize {
        self.h2g_queue_size
    }

    /// Set the H2G virtqueue descriptor count.
    ///
    /// Values are rounded up to a power of two in `2..=32768`.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_h2g_queue_size(&mut self, size: usize) {
        self.h2g_queue_size = Self::normalize_queue_size(size);
    }

    /// Get the capacity of each G2H upper-tier buffer.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn get_g2h_buffer_size(&self) -> usize {
        self.g2h_buffer_size
    }

    /// Set the capacity of each G2H upper-tier buffer.
    ///
    /// Values are clamped to `256..=u32::MAX`.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_g2h_buffer_size(&mut self, size: usize) {
        self.g2h_buffer_size = size.clamp(Self::MIN_BUFFER_SIZE, Self::MAX_BUFFER_SIZE);
        self.g2h_pool_pages = max(
            self.g2h_pool_pages,
            Self::min_g2h_pool_pages(self.g2h_buffer_size),
        );
    }

    /// Get the capacity of each H2G buffer.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn get_h2g_buffer_size(&self) -> usize {
        self.h2g_buffer_size
    }

    /// Set the capacity of each H2G buffer.
    ///
    /// Values are clamped to `256..=u32::MAX`.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_h2g_buffer_size(&mut self, size: usize) {
        self.h2g_buffer_size = size.clamp(Self::MIN_BUFFER_SIZE, Self::MAX_BUFFER_SIZE);
        self.h2g_pool_pages = max(
            self.h2g_pool_pages,
            Self::min_h2g_pool_pages(self.h2g_buffer_size),
        );
    }

    /// Get the total number of G2H pool pages.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn get_g2h_pool_pages(&self) -> usize {
        self.g2h_pool_pages
    }

    /// Set the total number of G2H pool pages.
    ///
    /// The pool contains one lower-tier page and at least one upper buffer.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_g2h_pool_pages(&mut self, pages: usize) {
        self.g2h_pool_pages = max(pages, Self::min_g2h_pool_pages(self.g2h_buffer_size));
    }

    /// Get the total number of H2G pool pages.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn get_h2g_pool_pages(&self) -> usize {
        self.h2g_pool_pages
    }

    /// Set the total number of H2G pool pages.
    ///
    /// The pool contains at least one H2G buffer.
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub fn set_h2g_pool_pages(&mut self, pages: usize) {
        self.h2g_pool_pages = max(pages, Self::min_h2g_pool_pages(self.h2g_buffer_size));
    }

    #[cfg(crashdump)]
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub(crate) fn get_guest_core_dump(&self) -> bool {
        self.guest_core_dump
    }

    #[cfg(gdb)]
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    pub(crate) fn get_guest_debug_info(&self) -> Option<DebugInfo> {
        self.guest_debug_info
    }

    fn normalize_queue_size(size: usize) -> usize {
        size.clamp(Self::MIN_QUEUE_SIZE, Self::MAX_QUEUE_SIZE)
            .next_power_of_two()
    }

    fn min_g2h_pool_pages(buffer_size: usize) -> usize {
        1 + Self::min_h2g_pool_pages(buffer_size)
    }

    fn min_h2g_pool_pages(buffer_size: usize) -> usize {
        buffer_size.div_ceil(PAGE_SIZE)
    }
}

#[allow(deprecated)]
impl Default for SandboxConfiguration {
    #[instrument(skip_all, parent = Span::current(), level= "Trace")]
    fn default() -> Self {
        Self::new(
            Self::DEFAULT_SCRATCH_SIZE,
            Self::DEFAULT_INTERRUPT_RETRY_DELAY,
            Self::INTERRUPT_VCPU_SIGRTMIN_OFFSET,
            #[cfg(gdb)]
            None,
            #[cfg(crashdump)]
            true,
        )
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use hyperlight_common::vmem::PAGE_SIZE;
    use tracing_core::LevelFilter;

    #[cfg(target_arch = "x86_64")]
    use super::GuestMsrError;
    use super::SandboxConfiguration;

    #[test]
    fn max_guest_log_level_defaults_to_none_and_round_trips_all_levels() {
        let mut cfg = SandboxConfiguration::default();
        assert_eq!(cfg.get_max_guest_log_level(), None);

        for level in [
            LevelFilter::OFF,
            LevelFilter::ERROR,
            LevelFilter::WARN,
            LevelFilter::INFO,
            LevelFilter::DEBUG,
            LevelFilter::TRACE,
        ] {
            cfg.set_max_guest_log_level(level);
            assert_eq!(cfg.get_max_guest_log_level(), Some(level));
        }
    }

    #[test]
    fn default_scratch_size_supports_16k_pages() {
        let cfg = SandboxConfiguration::default();
        assert!(cfg.get_scratch_size().is_multiple_of(16 * 1024));
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn guest_msrs_reports_overflow() {
        let mut cfg = SandboxConfiguration::default();
        for index in 0..SandboxConfiguration::MAX_GUEST_MSRS as u32 {
            cfg.guest_msrs(&[index]).unwrap();
        }

        cfg.guest_msrs(&[0]).unwrap();
        assert_eq!(
            cfg.guest_msrs(&[SandboxConfiguration::MAX_GUEST_MSRS as u32]),
            Err(GuestMsrError::CapacityExceeded {
                maximum: SandboxConfiguration::MAX_GUEST_MSRS,
            })
        );
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn bulk_guest_msrs_overflow_is_atomic() {
        let mut cfg = SandboxConfiguration::default();
        cfg.guest_msrs(&[1, 2]).unwrap();
        let oversized: Vec<u32> = (3..=SandboxConfiguration::MAX_GUEST_MSRS as u32 + 1).collect();

        assert!(matches!(
            cfg.guest_msrs(&oversized),
            Err(GuestMsrError::CapacityExceeded { .. })
        ));
        assert_eq!(cfg.get_guest_msrs(), &[1, 2]);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn guest_msrs_dedups_and_preserves_order() {
        let mut cfg = SandboxConfiguration::default();
        cfg.guest_msrs(&[0x10]).unwrap();
        cfg.guest_msrs(&[0x20, 0x20, 0x10, 0x30, 0x20]).unwrap();
        // 0x10 already present, 0x20 and 0x30 added once each in first-seen order.
        assert_eq!(cfg.get_guest_msrs(), &[0x10, 0x20, 0x30]);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn guest_msrs_duplicates_do_not_count_toward_capacity() {
        let mut cfg = SandboxConfiguration::default();
        let fill: Vec<u32> = (0..SandboxConfiguration::MAX_GUEST_MSRS as u32 - 1).collect();
        cfg.guest_msrs(&fill).unwrap();
        // One slot remains. Three copies of one new index count as a single
        // distinct entry and fit.
        cfg.guest_msrs(&[u32::MAX, u32::MAX, u32::MAX]).unwrap();
        assert_eq!(
            cfg.get_guest_msrs().len(),
            SandboxConfiguration::MAX_GUEST_MSRS
        );
    }

    #[test]
    fn overrides() {
        const SCRATCH_SIZE_OVERRIDE: usize = 0x60000;
        let mut cfg = SandboxConfiguration::new(
            SCRATCH_SIZE_OVERRIDE,
            SandboxConfiguration::DEFAULT_INTERRUPT_RETRY_DELAY,
            SandboxConfiguration::INTERRUPT_VCPU_SIGRTMIN_OFFSET,
            #[cfg(gdb)]
            None,
            #[cfg(crashdump)]
            true,
        );

        let scratch_size = cfg.get_scratch_size();
        assert_eq!(SCRATCH_SIZE_OVERRIDE, scratch_size);

        cfg.scratch_size = 0x40000;
        assert_eq!(0x40000, cfg.scratch_size);
        assert_eq!(
            SandboxConfiguration::DEFAULT_G2H_QUEUE_SIZE,
            cfg.get_g2h_queue_size()
        );
        assert_eq!(
            SandboxConfiguration::DEFAULT_H2G_QUEUE_SIZE,
            cfg.get_h2g_queue_size()
        );
        assert_eq!(
            SandboxConfiguration::DEFAULT_G2H_BUFFER_SIZE,
            cfg.get_g2h_buffer_size()
        );
        assert_eq!(
            SandboxConfiguration::DEFAULT_H2G_BUFFER_SIZE,
            cfg.get_h2g_buffer_size()
        );
        assert_eq!(
            SandboxConfiguration::DEFAULT_G2H_POOL_PAGES,
            cfg.get_g2h_pool_pages()
        );
        assert_eq!(
            SandboxConfiguration::DEFAULT_H2G_POOL_PAGES,
            cfg.get_h2g_pool_pages()
        );
    }

    #[test]
    fn queue_sizes_are_normalized() {
        let mut cfg = SandboxConfiguration::default();
        for (size, expected) in [
            (0, 2),
            (1, 2),
            (2, 2),
            (3, 4),
            (32_767, 32_768),
            (32_768, 32_768),
            (32_769, 32_768),
            (usize::MAX, 32_768),
        ] {
            cfg.set_g2h_queue_size(size);
            cfg.set_h2g_queue_size(size);
            assert_eq!(expected, cfg.get_g2h_queue_size());
            assert_eq!(expected, cfg.get_h2g_queue_size());
        }
    }

    #[test]
    fn buffer_sizes_are_normalized_without_page_rounding() {
        let mut cfg = SandboxConfiguration::default();

        cfg.set_g2h_buffer_size(0);
        cfg.set_h2g_buffer_size(0);
        assert_eq!(256, cfg.get_g2h_buffer_size());
        assert_eq!(256, cfg.get_h2g_buffer_size());

        cfg.set_g2h_buffer_size(3000);
        cfg.set_h2g_buffer_size(3001);
        assert_eq!(3000, cfg.get_g2h_buffer_size());
        assert_eq!(3001, cfg.get_h2g_buffer_size());

        cfg.set_g2h_buffer_size(usize::MAX);
        cfg.set_h2g_buffer_size(usize::MAX);
        assert_eq!(u32::MAX as usize, cfg.get_g2h_buffer_size());
        assert_eq!(u32::MAX as usize, cfg.get_h2g_buffer_size());
    }

    #[test]
    fn pool_page_counts_are_normalized() {
        let mut cfg = SandboxConfiguration::default();

        cfg.set_g2h_pool_pages(0);
        cfg.set_h2g_pool_pages(0);
        assert_eq!(2, cfg.get_g2h_pool_pages());
        assert_eq!(1, cfg.get_h2g_pool_pages());

        cfg.set_g2h_buffer_size(PAGE_SIZE + 1);
        cfg.set_h2g_buffer_size(PAGE_SIZE + 1);
        assert_eq!(3, cfg.get_g2h_pool_pages());
        assert_eq!(2, cfg.get_h2g_pool_pages());

        cfg.set_g2h_pool_pages(2);
        cfg.set_h2g_pool_pages(1);
        assert_eq!(3, cfg.get_g2h_pool_pages());
        assert_eq!(2, cfg.get_h2g_pool_pages());

        cfg.set_g2h_pool_pages(4);
        cfg.set_h2g_pool_pages(3);
        assert_eq!(4, cfg.get_g2h_pool_pages());
        assert_eq!(3, cfg.get_h2g_pool_pages());
    }

    #[cfg(gdb)]
    mod proptests {
        use proptest::prelude::*;

        use super::SandboxConfiguration;
        use crate::sandbox::config::DebugInfo;

        proptest! {
            #[test]
            fn guest_debug_info(port in 9000..=u16::MAX) {
                let mut cfg = SandboxConfiguration::default();
                let debug_info = DebugInfo { port };
                cfg.set_guest_debug_info(debug_info);
                prop_assert_eq!(debug_info, *cfg.get_guest_debug_info().as_ref().unwrap());
            }
        }
    }
}
