// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyperlight_common::func::ValueTuple;
use tracing_core::LevelFilter;

#[cfg(feature = "async-calls")]
use crate::func::AsyncHostFunction;
use crate::func::HostFunction;
use crate::mem::memory_region::MemoryRegion;
use crate::sandbox::MemoryResetStrategy;
#[allow(deprecated)]
use crate::sandbox::SandboxConfiguration;
#[cfg(gdb)]
use crate::sandbox::config::DebugInfo;
#[cfg(target_arch = "x86_64")]
use crate::sandbox::config::GuestMsrError;
use crate::sandbox::config::{QueueConfig, defaults};
use crate::sandbox::host_funcs::FunctionEntry;
use crate::sandbox::snapshot::Snapshot;
#[allow(deprecated)]
use crate::{GuestBinary, HostFunctions, Result, Sandbox, UninitializedSandbox};

/// What a [`SandboxBuilder`] builds the sandbox from.
enum Source {
    GuestBinary(GuestBinary),
    Snapshot(Arc<Snapshot>),
}

impl Source {
    fn file(path: impl AsRef<Path>) -> Self {
        Self::GuestBinary(GuestBinary::FilePath(path.as_ref().to_path_buf()))
    }

    fn bytes(buffer: impl Into<Vec<u8>>) -> Self {
        Self::GuestBinary(GuestBinary::Buffer(buffer.into()))
    }
}

/// Builds a [`Sandbox`].
///
/// Start from [`SandboxBuilder::from_file`],
/// [`SandboxBuilder::from_bytes`] or [`SandboxBuilder::from_snapshot`],
/// chain the settings you need, then call [`SandboxBuilder::build`]. Every
/// setting has a default, so a builder with no adjustments is valid.
///
/// `HostPrint` is registered for guest stdout by default.
///
/// # Examples
///
/// From a guest binary on disk:
///
/// ```no_run
/// # use hyperlight_host::{Result, SandboxBuilder};
/// # fn example() -> Result<()> {
/// let mut sandbox = SandboxBuilder::from_file("guest.bin")
///     .scratch_size(1024 * 1024)
///     .host_function("Add", |a: i32, b: i32| a + b)
///     .build()?;
///
/// let result: String = sandbox.call("Echo", "hello".to_string())?;
/// # Ok(())
/// # }
/// ```
///
/// From a snapshot. The snapshot carries the guest binary and the state it was
/// taken in, so no guest binary is given here. The builder must still register
/// every host function the snapshot was taken with:
///
/// ```no_run
/// # use hyperlight_host::{Result, SandboxBuilder};
/// # fn example() -> Result<()> {
/// let mut sandbox = SandboxBuilder::from_file("guest.bin")
///     .host_function("Add", |a: i32, b: i32| a + b)
///     .build()?;
/// let snapshot = sandbox.snapshot()?;
///
/// let mut restored = SandboxBuilder::from_snapshot(snapshot)
///     .host_function("Add", |a: i32, b: i32| a + b)
///     .build()?;
///
/// let result: String = restored.call("Echo", "hello".to_string())?;
/// # Ok(())
/// # }
/// ```
#[allow(deprecated)]
pub struct SandboxBuilder {
    source: Source,
    cfg: SandboxConfiguration,
    host_funcs: HostFunctions,
    mapped_file_cow: Vec<(std::path::PathBuf, u64)>,
    mapped_memory_regions: Vec<MemoryRegion>,
    guest_log_level: Option<LevelFilter>,
}

impl SandboxBuilder {
    /// The default interrupt retry delay.
    pub const DEFAULT_INTERRUPT_RETRY_DELAY: Duration = defaults::INTERRUPT_RETRY_DELAY;
    /// The default signal offset from `SIGRTMIN` used to interrupt the VCPU thread.
    pub const INTERRUPT_VCPU_SIGRTMIN_OFFSET: u8 = defaults::INTERRUPT_VCPU_SIGRTMIN_OFFSET;
    /// The default writable memory offered to the guest.
    pub const DEFAULT_SCRATCH_SIZE: usize = defaults::SCRATCH_SIZE;
    /// The default guest-to-host virtqueue descriptor count.
    pub const DEFAULT_GUEST_TO_HOST_QUEUE_SIZE: usize = defaults::G2H_QUEUE_SIZE;
    /// The default host-to-guest virtqueue descriptor count.
    pub const DEFAULT_HOST_TO_GUEST_QUEUE_SIZE: usize = defaults::H2G_QUEUE_SIZE;
    /// The default guest-to-host upper-tier buffer size.
    pub const DEFAULT_GUEST_TO_HOST_BUFFER_SIZE: usize = defaults::G2H_BUFFER_SIZE;
    /// The default host-to-guest buffer size.
    pub const DEFAULT_HOST_TO_GUEST_BUFFER_SIZE: usize = defaults::H2G_BUFFER_SIZE;
    /// The default total number of guest-to-host pool pages.
    pub const DEFAULT_GUEST_TO_HOST_POOL_PAGES: usize = defaults::G2H_POOL_PAGES;
    /// The default total number of host-to-guest pool pages.
    pub const DEFAULT_HOST_TO_GUEST_POOL_PAGES: usize = defaults::H2G_POOL_PAGES;
    /// The maximum number of distinct guest MSRs that can be declared.
    #[cfg(target_arch = "x86_64")]
    pub const MAX_GUEST_MSRS: usize = defaults::MAX_GUEST_MSRS;

    #[allow(deprecated)]
    fn with_source(source: Source) -> Self {
        Self {
            source,
            cfg: SandboxConfiguration::default(),
            host_funcs: HostFunctions::default(),
            mapped_file_cow: Vec::new(),
            mapped_memory_regions: Vec::new(),
            guest_log_level: None,
        }
    }

    /// Build a sandbox running the guest binary at `path`, an ELF file.
    pub fn from_file(path: impl AsRef<Path>) -> Self {
        Self::with_source(Source::file(path))
    }

    /// Build a sandbox running the guest binary held in `buffer`, the contents
    /// of an ELF file.
    pub fn from_bytes(buffer: impl Into<Vec<u8>>) -> Self {
        Self::with_source(Source::bytes(buffer))
    }

    /// Build a sandbox restoring the guest from `snapshot`.
    ///
    /// The snapshot's layout overrides scratch and transport settings.
    pub fn from_snapshot(snapshot: Arc<Snapshot>) -> Self {
        Self::with_source(Source::Snapshot(snapshot))
    }

    /// Create the sandbox.
    #[allow(deprecated)]
    pub fn build(self) -> Result<Sandbox> {
        let Self {
            source,
            mut cfg,
            host_funcs,
            mapped_file_cow,
            mapped_memory_regions,
            guest_log_level,
        } = self;

        let mut sandbox = match source {
            Source::GuestBinary(guest_binary) => {
                let mut uninitialized_sandbox = UninitializedSandbox::new(guest_binary, Some(cfg))?;

                uninitialized_sandbox.host_funcs = Arc::new(Mutex::new(host_funcs.into_inner()));

                for (path, guest_base) in mapped_file_cow {
                    uninitialized_sandbox.map_file_cow(&path, guest_base)?;
                }

                if let Some(log_level) = guest_log_level {
                    uninitialized_sandbox.set_max_guest_log_level(log_level);
                }

                uninitialized_sandbox.evolve()?
            }
            Source::Snapshot(snapshot) => {
                if let Some(log_level) = guest_log_level {
                    cfg.set_max_guest_log_level(log_level);
                }

                let mut sandbox = Sandbox::from_snapshot(snapshot, host_funcs, Some(cfg))?;

                for (path, guest_base) in mapped_file_cow {
                    sandbox.map_file_cow(&path, guest_base)?;
                }

                sandbox
            }
        };

        for region in mapped_memory_regions {
            // SAFETY: the caller of `mapped_memory_region` guaranteed each region
            // stays valid and unmodified for the lifetime of this sandbox.
            unsafe { sandbox.map_region(&region)? };
        }

        Ok(sandbox)
    }
}

impl SandboxBuilder {
    /// Map the contents of the file at `path` into the guest at `guest_base`,
    /// copy-on-write.
    ///
    /// `guest_base` must be page-aligned and lie outside the sandbox's primary
    /// shared memory region. Violations surface as an error from
    /// [`Self::build`], not here. Call this once per file to map several.
    ///
    /// [`Self::shared_mem_size`] reports the size of that region.
    pub fn mapped_file_cow(mut self, path: impl AsRef<Path>, guest_base: u64) -> Self {
        self.mapped_file_cow
            .push((path.as_ref().to_path_buf(), guest_base));
        self
    }

    /// The size in bytes of the sandbox's primary shared memory region.
    ///
    /// The region starts at `0x4000`. Guest addresses passed to
    /// [`Self::mapped_file_cow`] must lie outside it.
    ///
    /// The size depends on the guest binary, so
    /// this loads the guest binary and lays out guest memory to compute it.
    /// Call it once, after the memory settings are final.
    pub fn shared_mem_size(&self) -> Result<usize> {
        match &self.source {
            Source::Snapshot(snapshot) => Ok(snapshot.snapshot_memory().gpa_span_len()),
            Source::GuestBinary(guest_binary) => {
                Snapshot::mem_size_for_binary(guest_binary, self.cfg)
            }
        }
    }

    /// Maps a region of host memory into the sandbox address space.
    ///
    /// The base address and length must meet platform alignment requirements
    /// (typically page-aligned). The `region_type` field is ignored as guest
    /// page table entries are not created.
    ///
    /// # Safety
    ///
    /// The caller must ensure the host memory region remains valid and
    /// unmodified for the lifetime of the sandbox this builder produces.
    pub unsafe fn mapped_memory_region(mut self, region: MemoryRegion) -> Self {
        self.mapped_memory_regions.push(region);
        self
    }

    /// Sets the maximum log level for guest code execution.
    ///
    /// If not set, the log level is determined by the `RUST_LOG` environment variable,
    /// defaulting to [`LevelFilter::ERROR`] if unset.
    ///
    /// When building from a snapshot, this overrides the level captured in the
    /// snapshot for subsequent guest calls.
    pub fn guest_log_level(mut self, level: LevelFilter) -> Self {
        self.guest_log_level = Some(level);
        self
    }

    /// The maximum log level for guest code execution, or `None` if not set.
    pub fn get_guest_log_level(&self) -> Option<LevelFilter> {
        self.guest_log_level
    }
}

impl SandboxBuilder {
    /// Registers a host function that the guest can call.
    ///
    /// Note: registering under the name `HostPrint` overrides guest printing.
    /// Prefer [`Self::host_print`], which checks the signature at compile time.
    pub fn host_function<Args: ValueTuple, Output: ValueTuple>(
        mut self,
        name: impl AsRef<str>,
        host_func: impl Into<HostFunction<Output, Args>>,
    ) -> Self {
        let func = host_func.into().into();
        let name = name.as_ref().to_string();

        let entry = FunctionEntry {
            function: func,
            parameter_types: Args::TYPES,
            return_types: Output::TYPES,
        };

        self.host_funcs
            .inner_mut()
            .register_host_function(name, entry);
        self
    }

    /// Registers an async host function that guest tasks can await.
    ///
    /// Synchronous guest calls and posts fail without running it.
    /// [`Sandbox::block_on`](crate::Sandbox::block_on) polls its futures on the calling thread.
    /// Restoring, recreating, poisoning or dropping the sandbox drops them.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use std::sync::atomic::{AtomicU64, Ordering};
    /// # use hyperlight_host::{Result, SandboxBuilder};
    /// # fn example() -> Result<()> {
    /// let calls = Arc::new(AtomicU64::new(0));
    ///
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin")
    ///     .host_function_async("Double", move |x: u64| {
    ///         let calls = calls.clone();
    ///
    ///         async move {
    ///             calls.fetch_add(1, Ordering::Relaxed);
    ///             Ok(x * 2)
    ///         }
    ///     })
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "async-calls")]
    pub fn host_function_async<Args: ValueTuple, Output: ValueTuple>(
        self,
        name: impl AsRef<str>,
        host_func: impl AsyncHostFunction<Output, Args>,
    ) -> Self {
        self.host_function(name, HostFunction::new_async(host_func))
    }

    /// Registers the special "HostPrint" function for guest printing.
    ///
    /// This overrides the default behavior of writing to stdout.
    /// The function expects the signature `FnMut(String) -> i32`
    /// and will be called when the guest wants to print output.
    pub fn host_print(self, print_func: impl Into<HostFunction<i32, (String,)>>) -> Self {
        self.host_function("HostPrint", print_func)
    }

    /// Registers every host function in `host_funcs`.
    ///
    /// Entries whose names are already registered are overwritten.
    ///
    /// Note: an entry named `HostPrint` overrides guest printing. Prefer
    /// [`Self::host_print`], which checks the signature at compile time.
    pub fn host_functions(mut self, host_funcs: HostFunctions) -> Self {
        for (func_name, func_entry) in host_funcs.into_iter() {
            self.host_funcs
                .inner_mut()
                .register_host_function(func_name, func_entry);
        }
        self
    }
}

impl SandboxBuilder {
    /// Set how much writable memory to offer the guest. Scratch backs the
    /// guest heap and stack. On x86-64, a multiple of 2 MiB may let MSHV
    /// fault in guest memory faster.
    pub fn scratch_size(mut self, size: usize) -> Self {
        self.cfg.set_scratch_size(size);
        self
    }

    /// How much writable memory is offered to the guest.
    pub fn get_scratch_size(&self) -> usize {
        self.cfg.get_scratch_size()
    }

    /// Populates a prefix of writable scratch during WHP sandbox creation.
    ///
    /// Defaults to zero, which leaves memory population lazy. The byte budget
    /// is rounded down to guest pages and capped at the scratch size.
    /// Populating memory can reduce cold-call latency at the cost of startup
    /// work and resident memory.
    ///
    /// Applies to creation from a guest binary or snapshot, including recreation.
    /// Restoring an existing sandbox does not reapply this setting.
    /// Population failures fail [`Self::build`].
    #[cfg(target_os = "windows")]
    pub fn whp_prefault_bytes(mut self, bytes: usize) -> Self {
        self.cfg.set_whp_prefault_bytes(bytes);
        self
    }

    /// Returns the requested WHP scratch pre-population budget.
    #[cfg(target_os = "windows")]
    pub fn get_whp_prefault_bytes(&self) -> usize {
        self.cfg.get_whp_prefault_bytes()
    }

    /// Chooses how snapshot restore clears scratch to zero.
    ///
    /// `ZeroInPlace` writes zeros to existing pages and keeps their mappings.
    /// It can be faster for small sandboxes, but clearing a large
    /// [`scratch_size`](Self::scratch_size) can slow restores.
    ///
    /// `Discard` releases pages on KVM and replaces the allocation on WHP.
    /// It can speed up restores for larger sandboxes, but may slow subsequent
    /// guest calls. Accessing the memory can trigger faults that allocate
    /// physical pages and map them into the VM.
    ///
    /// We recommend benchmarking the strategies supported on your platform
    /// with your workload, measuring both restore time and subsequent guest calls.
    ///
    /// | Platform / hypervisor | Supported strategies | `PlatformDefault` |
    /// | --- | --- | --- |
    /// | Linux / KVM | `ZeroInPlace`, `Discard` | `Discard` |
    /// | Linux / MSHV | `ZeroInPlace` | `ZeroInPlace` |
    /// | Windows / WHP | `ZeroInPlace`, `Discard` | `Discard` |
    /// | macOS / HVF | `ZeroInPlace` | `ZeroInPlace` |
    ///
    /// On KVM, `PlatformDefault` falls back to `ZeroInPlace` if discard fails.
    ///
    /// Applies to equal-size restores. Size changes and recreation always allocate
    /// fresh scratch. Unsupported choices fail at [`Self::build`] with
    /// [`crate::HyperlightError::UnsupportedMemoryResetStrategy`].
    pub fn memory_reset_strategy(mut self, strategy: MemoryResetStrategy) -> Self {
        self.cfg.set_memory_reset_strategy(strategy);
        self
    }

    /// Returns the requested strategy, including an unresolved `PlatformDefault`.
    pub fn get_memory_reset_strategy(&self) -> MemoryResetStrategy {
        self.cfg.get_memory_reset_strategy()
    }

    /// Replace all guest-to-host queue settings, applying [`QueueConfig`] normalization.
    pub fn guest_to_host_queue(mut self, config: QueueConfig) -> Self {
        self.cfg.set_g2h_queue_size(config.queue_size);
        self.cfg.set_g2h_buffer_size(config.buffer_size);
        self.cfg.set_g2h_pool_pages(config.pool_pages);
        self
    }

    /// The normalized guest-to-host queue settings requested for construction.
    ///
    /// A snapshot's layout overrides these settings during [`Self::build`].
    pub fn get_guest_to_host_queue(&self) -> QueueConfig {
        QueueConfig {
            queue_size: self.cfg.get_g2h_queue_size(),
            buffer_size: self.cfg.get_g2h_buffer_size(),
            pool_pages: self.cfg.get_g2h_pool_pages(),
        }
    }

    /// Replace all host-to-guest queue settings, applying [`QueueConfig`] normalization.
    pub fn host_to_guest_queue(mut self, config: QueueConfig) -> Self {
        self.cfg.set_h2g_queue_size(config.queue_size);
        self.cfg.set_h2g_buffer_size(config.buffer_size);
        self.cfg.set_h2g_pool_pages(config.pool_pages);
        self
    }

    /// The normalized host-to-guest queue settings requested for construction.
    ///
    /// A snapshot's layout overrides these settings during [`Self::build`].
    pub fn get_host_to_guest_queue(&self) -> QueueConfig {
        QueueConfig {
            queue_size: self.cfg.get_h2g_queue_size(),
            buffer_size: self.cfg.get_h2g_buffer_size(),
            pool_pages: self.cfg.get_h2g_pool_pages(),
        }
    }

    /// Set the guest-to-host virtqueue descriptor count.
    ///
    /// Values are rounded up to a power of two in `2..=32768`.
    pub fn guest_to_host_queue_size(mut self, size: usize) -> Self {
        self.cfg.set_g2h_queue_size(size);
        self
    }

    /// Set the host-to-guest virtqueue descriptor count.
    ///
    /// Values are rounded up to a power of two in `2..=32768`.
    pub fn host_to_guest_queue_size(mut self, size: usize) -> Self {
        self.cfg.set_h2g_queue_size(size);
        self
    }

    /// Set the guest-to-host upper-tier buffer capacity in bytes.
    ///
    /// Values are clamped to `256..=u32::MAX`. The pool grows if needed.
    pub fn guest_to_host_buffer_size(mut self, size: usize) -> Self {
        self.cfg.set_g2h_buffer_size(size);
        self
    }

    /// Set the host-to-guest buffer capacity in bytes.
    ///
    /// Values are clamped to `256..=u32::MAX`. The pool grows if needed.
    pub fn host_to_guest_buffer_size(mut self, size: usize) -> Self {
        self.cfg.set_h2g_buffer_size(size);
        self
    }

    /// Set the guest-to-host pool size in guest pages.
    ///
    /// The configured value is raised to the minimum transport capacity.
    pub fn guest_to_host_pool_pages(mut self, pages: usize) -> Self {
        self.cfg.set_g2h_pool_pages(pages);
        self
    }

    /// Set the host-to-guest pool size in guest pages.
    ///
    /// The configured value is raised to the minimum transport capacity.
    pub fn host_to_guest_pool_pages(mut self, pages: usize) -> Self {
        self.cfg.set_h2g_pool_pages(pages);
        self
    }

    /// Declare MSRs the guest owns, saved and restored with the rest of the
    /// sandbox state. Adds to the declared set, so repeated calls accumulate.
    ///
    /// On KVM, the guest can access only declared MSRs. On MSHV and WHP,
    /// declarations control saved state but do not restrict guest access.
    ///
    /// # Errors
    ///
    /// Returns [`GuestMsrError::CapacityExceeded`] if the distinct entries
    /// would exceed [`Self::MAX_GUEST_MSRS`]. The declared set is unchanged on
    /// error.
    #[cfg(target_arch = "x86_64")]
    pub fn guest_msrs(mut self, indices: &[u32]) -> std::result::Result<Self, GuestMsrError> {
        self.cfg.guest_msrs(indices)?;
        Ok(self)
    }

    /// Set how long to wait between attempts to signal the VCPU thread.
    #[cfg(any(kvm, mshv3, hvf))]
    pub fn interrupt_retry_delay(mut self, delay: Duration) -> Self {
        self.cfg.set_interrupt_retry_delay(delay);
        self
    }

    /// How long to wait between attempts to signal the VCPU thread.
    #[cfg(any(kvm, mshv3, hvf))]
    pub fn get_interrupt_retry_delay(&self) -> Duration {
        self.cfg.get_interrupt_retry_delay()
    }

    /// Set the offset from `SIGRTMIN` for the signal used to interrupt the VCPU
    /// thread.
    ///
    /// # Errors
    ///
    /// Returns an error if `SIGRTMIN + offset` exceeds `SIGRTMAX`.
    #[cfg(target_os = "linux")]
    pub fn interrupt_vcpu_sigrtmin_offset(mut self, offset: u8) -> Result<Self> {
        self.cfg.set_interrupt_vcpu_sigrtmin_offset(offset)?;
        Ok(self)
    }

    /// The offset from `SIGRTMIN` for the signal used to interrupt the VCPU thread.
    #[cfg(target_os = "linux")]
    pub fn get_interrupt_vcpu_sigrtmin_offset(&self) -> u8 {
        self.cfg.get_interrupt_vcpu_sigrtmin_offset()
    }

    /// Toggle guest core dump generation.
    #[cfg(crashdump)]
    pub fn guest_core_dump(mut self, enabled: bool) -> Self {
        self.cfg.set_guest_core_dump(enabled);
        self
    }

    /// Whether guest core dump generation is enabled.
    #[cfg(crashdump)]
    pub fn get_guest_core_dump(&self) -> bool {
        self.cfg.get_guest_core_dump()
    }

    /// Set the guest debug configuration.
    #[cfg(gdb)]
    pub fn guest_debug_info(mut self, debug_info: DebugInfo) -> Self {
        self.cfg.set_guest_debug_info(debug_info);
        self
    }

    /// The guest debug configuration, or `None` when debugging is not configured.
    #[cfg(gdb)]
    pub fn get_guest_debug_info(&self) -> Option<DebugInfo> {
        self.cfg.get_guest_debug_info()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hyperlight_common::vmem::PAGE_SIZE;
    use hyperlight_testing::simple_guest_as_string;
    use tracing_core::LevelFilter;

    use super::{QueueConfig, SandboxBuilder};

    #[test]
    fn configuration_defaults_are_exposed() {
        assert_eq!(
            SandboxBuilder::DEFAULT_INTERRUPT_RETRY_DELAY,
            Duration::from_micros(500)
        );
        assert_eq!(SandboxBuilder::INTERRUPT_VCPU_SIGRTMIN_OFFSET, 0);
        assert_eq!(SandboxBuilder::DEFAULT_SCRATCH_SIZE, 0x64000);
        assert_eq!(SandboxBuilder::DEFAULT_GUEST_TO_HOST_QUEUE_SIZE, 64);
        assert_eq!(SandboxBuilder::DEFAULT_HOST_TO_GUEST_QUEUE_SIZE, 32);
        assert_eq!(SandboxBuilder::DEFAULT_GUEST_TO_HOST_BUFFER_SIZE, PAGE_SIZE);
        assert_eq!(SandboxBuilder::DEFAULT_HOST_TO_GUEST_BUFFER_SIZE, PAGE_SIZE);
        assert_eq!(SandboxBuilder::DEFAULT_GUEST_TO_HOST_POOL_PAGES, 12);
        assert_eq!(SandboxBuilder::DEFAULT_HOST_TO_GUEST_POOL_PAGES, 8);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(SandboxBuilder::MAX_GUEST_MSRS, 16);
    }

    #[test]
    #[allow(deprecated)]
    fn shared_mem_size_matches_the_built_sandbox() {
        let path = simple_guest_as_string().unwrap();

        let builder = SandboxBuilder::from_file(&path).scratch_size(1024 * 1024);
        let reported = builder.shared_mem_size().unwrap();

        let mut cfg = crate::sandbox::SandboxConfiguration::default();
        cfg.set_scratch_size(1024 * 1024);
        let uninit =
            crate::UninitializedSandbox::new(crate::GuestBinary::FilePath(path.into()), Some(cfg))
                .unwrap();

        assert_eq!(reported, uninit.shared_mem_size());
    }

    #[test]
    fn shared_mem_size_handles_multi_gigabyte_layouts() {
        let path = simple_guest_as_string().unwrap();
        let expected = SandboxBuilder::from_file(&path).shared_mem_size().unwrap();

        let size = SandboxBuilder::from_file(&path)
            .scratch_size(4 * 1024 * 1024 * 1024)
            .shared_mem_size()
            .unwrap();

        assert_eq!(size, expected);
    }

    #[test]
    fn shared_mem_size_is_independent_of_scratch_size() {
        let path = simple_guest_as_string().unwrap();

        let small = SandboxBuilder::from_file(&path).shared_mem_size().unwrap();
        let large = SandboxBuilder::from_file(&path)
            .scratch_size(8 * 1024 * 1024)
            .shared_mem_size()
            .unwrap();

        assert_eq!(large, small);
    }

    #[test]
    fn shared_mem_size_bounds_the_file_mapping_region() {
        use std::io::Write;

        use crate::mem::layout::SandboxMemoryLayout;

        let path = simple_guest_as_string().unwrap();
        let size = SandboxBuilder::from_file(&path).shared_mem_size().unwrap();

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&vec![0u8; PAGE_SIZE]).unwrap();

        let just_outside = SandboxMemoryLayout::BASE_ADDRESS as u64 + size as u64;
        assert!(
            SandboxBuilder::from_file(&path)
                .mapped_file_cow(file.path(), just_outside)
                .build()
                .is_ok()
        );

        let just_inside = just_outside - PAGE_SIZE as u64;
        assert!(
            SandboxBuilder::from_file(&path)
                .mapped_file_cow(file.path(), just_inside)
                .build()
                .is_err()
        );
    }

    #[test]
    fn shared_mem_size_from_snapshot_reports_the_snapshot_region() {
        let path = simple_guest_as_string().unwrap();
        let mut sandbox = SandboxBuilder::from_file(&path).build().unwrap();
        let snapshot = sandbox.snapshot().unwrap();

        let size = SandboxBuilder::from_snapshot(snapshot.clone())
            .shared_mem_size()
            .unwrap();

        assert!(size > 0);
        assert!(size.is_multiple_of(PAGE_SIZE));
        assert_eq!(
            SandboxBuilder::from_snapshot(snapshot)
                .shared_mem_size()
                .unwrap(),
            size
        );
    }

    #[test]
    fn transport_settings_are_normalized() {
        let builder = SandboxBuilder::from_bytes([])
            .guest_to_host_queue_size(3)
            .host_to_guest_queue_size(usize::MAX)
            .guest_to_host_buffer_size(0)
            .host_to_guest_buffer_size(2 * PAGE_SIZE + 1)
            .guest_to_host_pool_pages(0)
            .host_to_guest_pool_pages(0);

        assert_eq!(builder.cfg.get_g2h_queue_size(), 4);
        assert_eq!(builder.cfg.get_h2g_queue_size(), 32_768);
        assert_eq!(builder.cfg.get_g2h_buffer_size(), 256);
        assert_eq!(builder.cfg.get_h2g_buffer_size(), 2 * PAGE_SIZE + 1);
        assert_eq!(builder.cfg.get_g2h_pool_pages(), 2);
        assert_eq!(builder.cfg.get_h2g_pool_pages(), 3);
    }

    #[test]
    fn whole_queue_settings_are_normalized_per_direction() {
        let builder = SandboxBuilder::from_bytes([])
            .guest_to_host_queue(QueueConfig {
                queue_size: 3,
                buffer_size: PAGE_SIZE + 1,
                pool_pages: 0,
            })
            .host_to_guest_queue(QueueConfig {
                queue_size: usize::MAX,
                buffer_size: 0,
                pool_pages: 0,
            });

        assert_eq!(
            builder.get_guest_to_host_queue(),
            QueueConfig {
                queue_size: 4,
                buffer_size: PAGE_SIZE + 1,
                pool_pages: 3,
            }
        );
        assert_eq!(
            builder.get_host_to_guest_queue(),
            QueueConfig {
                queue_size: 32_768,
                buffer_size: 256,
                pool_pages: 1,
            }
        );
    }

    #[test]
    fn whole_queue_settings_replace_enlarged_pools() {
        let builder = SandboxBuilder::from_bytes([])
            .guest_to_host_buffer_size(16 * PAGE_SIZE)
            .host_to_guest_buffer_size(16 * PAGE_SIZE)
            .guest_to_host_queue(QueueConfig::DEFAULT_GUEST_TO_HOST);

        assert_eq!(
            builder.get_guest_to_host_queue(),
            QueueConfig::DEFAULT_GUEST_TO_HOST
        );
        assert_eq!(
            builder.get_host_to_guest_queue().buffer_size,
            16 * PAGE_SIZE
        );
        assert_eq!(builder.get_host_to_guest_queue().pool_pages, 16);

        let builder = builder
            .host_to_guest_queue(QueueConfig::DEFAULT_HOST_TO_GUEST)
            .guest_to_host_queue_size(3)
            .host_to_guest_buffer_size(PAGE_SIZE + 1);

        assert_eq!(
            builder.get_guest_to_host_queue(),
            QueueConfig {
                queue_size: 4,
                ..QueueConfig::DEFAULT_GUEST_TO_HOST
            }
        );
        assert_eq!(
            builder.get_host_to_guest_queue(),
            QueueConfig {
                buffer_size: PAGE_SIZE + 1,
                ..QueueConfig::DEFAULT_HOST_TO_GUEST
            }
        );
    }

    #[test]
    fn transport_buffer_growth_raises_pool_minima() {
        let builder = SandboxBuilder::from_bytes([])
            .guest_to_host_pool_pages(0)
            .host_to_guest_pool_pages(0)
            .guest_to_host_buffer_size(PAGE_SIZE + 1)
            .host_to_guest_buffer_size(3 * PAGE_SIZE + 1);

        assert_eq!(builder.cfg.get_g2h_buffer_size(), PAGE_SIZE + 1);
        assert_eq!(builder.cfg.get_h2g_buffer_size(), 3 * PAGE_SIZE + 1);
        assert_eq!(builder.cfg.get_g2h_pool_pages(), 3);
        assert_eq!(builder.cfg.get_h2g_pool_pages(), 4);
    }

    #[test]
    fn build_from_file() {
        let path = simple_guest_as_string().unwrap();
        let mut sandbox = SandboxBuilder::from_file(path).build().unwrap();

        let result = sandbox.call::<String>("Echo", "hello".to_string()).unwrap();
        assert_eq!(result, "hello");
    }

    #[test]
    fn build_from_bytes() {
        let bytes = std::fs::read(simple_guest_as_string().unwrap()).unwrap();
        let mut sandbox = SandboxBuilder::from_bytes(bytes).build().unwrap();

        let result = sandbox.call::<String>("Echo", "hello".to_string()).unwrap();
        assert_eq!(result, "hello");
    }

    #[test]
    fn build_from_snapshot() {
        let path = simple_guest_as_string().unwrap();
        let mut sandbox = SandboxBuilder::from_file(path).build().unwrap();
        let snapshot = sandbox.snapshot().unwrap();

        let mut restored = SandboxBuilder::from_snapshot(snapshot).build().unwrap();

        let result = restored
            .call::<String>("Echo", "hello".to_string())
            .unwrap();
        assert_eq!(result, "hello");
    }

    #[test]
    fn build_from_snapshot_accepts_guest_log_level() {
        let path = simple_guest_as_string().unwrap();
        let mut sandbox = SandboxBuilder::from_file(path).build().unwrap();
        let snapshot = sandbox.snapshot().unwrap();

        assert!(
            SandboxBuilder::from_snapshot(snapshot)
                .guest_log_level(LevelFilter::INFO)
                .build()
                .is_ok()
        );
    }
}
