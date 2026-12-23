// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

use std::collections::BTreeSet;
#[cfg(async_driver)]
use std::future::poll_fn;
use std::path::Path;
#[cfg(crashdump)]
use std::path::PathBuf;
#[cfg(async_driver)]
use std::pin::pin;
use std::sync::{Arc, Mutex};
#[cfg(feature = "async-calls")]
use std::task::Context;
#[cfg(async_driver)]
use std::task::Poll;

#[cfg(async_driver)]
use hyperlight_common::access::SyncHandle;
use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
use hyperlight_common::flatbuffer_wrappers::function_types::{ValueType, Values};
use hyperlight_common::transport::Message;
#[cfg(async_driver)]
use hyperlight_common::transport::StatusFlags;
use tracing::{Span, instrument};
use tracing_core::LevelFilter;

#[cfg(feature = "async-calls")]
use super::AsyncCallable;
#[cfg(async_driver)]
use super::BlockOn;
use super::Callable;
#[cfg(async_driver)]
use super::callable::park;
use super::file_mapping::prepare_file_cow;
use super::host_funcs::FunctionRegistry;
#[cfg(feature = "async-calls")]
use super::session::CallHandle;
#[cfg(async_driver)]
use super::session::FlushOutcome;
use super::session::{DispatchError, Session, SyncReply, check_guest_result};
use super::snapshot::{NextAction, Snapshot, SnapshotOptions};
use crate::func::ValueTuple;
#[cfg(async_driver)]
use crate::hypervisor::CancelScope;
use crate::hypervisor::InterruptHandle;
use crate::hypervisor::hyperlight_vm::{
    DispatchExit, DispatchGuestCallError, GuestDispatchContext, HyperlightVm, HyperlightVmError,
    InitializeError, RunVmError,
};
use crate::hypervisor::virtual_machine::get_available_hypervisor;
use crate::mem::memory_region::{MemoryRegion, MemoryRegionFlags};
use crate::mem::mgr::HostMem;
use crate::mem::shared_mem::{HostSharedMemory, SharedMemory as _};
#[cfg(feature = "async-calls")]
use crate::metrics::GuestCallTimer;
use crate::metrics::maybe_time_and_emit_guest_call;
use crate::sandbox::snapshot::SnapshotMemoryBacking;
use crate::{HyperlightError, Result, log_then_return};

/// The lifecycle state of a [`Sandbox`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SandboxStatus {
    /// The sandbox can execute guest operations.
    Ready,
    /// The sandbox requires a successful restore before further use.
    Poisoned,
    /// The sandbox requires [`Sandbox::recreate()`] before further use.
    Unrecoverable,
}

impl SandboxStatus {
    /// Returns whether the sandbox can execute guest operations.
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Returns whether the sandbox requires a successful restore.
    pub const fn is_poisoned(self) -> bool {
        matches!(self, Self::Poisoned)
    }

    /// Returns whether the sandbox requires [`Sandbox::recreate()`].
    pub const fn is_unrecoverable(self) -> bool {
        matches!(self, Self::Unrecoverable)
    }
}

/// A fully initialized sandbox that can execute guest function calls.
///
/// Guest functions can be called repeatedly while maintaining state between calls.
/// The sandbox supports creating snapshots and restoring to previous states.
///
/// ## Sandbox status
///
/// The sandbox becomes [`Poisoned`](SandboxStatus::Poisoned) when guest
/// execution does not complete normally. Causes include guest panics or aborts,
/// invalid memory access, stack overflow, heap exhaustion, and cancellation
/// through [`InterruptHandle::kill()`]. Interrupted execution can leak
/// allocations, corrupt allocator metadata, leave resources locked, or partially
/// update state.
///
/// Use [`restore()`](Self::restore) with a snapshot taken before the interrupted
/// execution to make a poisoned sandbox ready again. Restore reinstates the
/// captured memory and vCPU state and removes dynamic mappings.
///
/// A restore failure that prevents Hyperlight from establishing valid base
/// memory mappings can leave the sandbox
/// [`Unrecoverable`](SandboxStatus::Unrecoverable). Further restore attempts and
/// guest operations are rejected. Use [`recreate()`](Self::recreate) to make it
/// ready again.
pub struct Sandbox {
    status: SandboxStatus,
    /// The host functions that the guest can call.
    pub(crate) host_funcs: Arc<Mutex<FunctionRegistry>>,
    /// The memory manager that owns the sandbox's scratch and guest memory.
    pub(crate) mem_mgr: HostMem,
    /// The hypervisor instance that runs the guest.
    vm: HyperlightVm,
    /// If the current state of the sandbox has been captured in a snapshot,
    /// that snapshot is stored here.
    pub(crate) snapshot: Option<Arc<Snapshot>>,
    /// Optional callback to discover page table roots from guest memory.
    /// Given (snapshot_mem, scratch_mem, cr3), returns a list of root GPAs.
    /// If not set, only CR3 is used as the single root.
    pt_root_finder: Option<PtRootFinder>,
    /// Configuration for [`recreate()`](Self::recreate). [`log_level()`](Self::log_level)
    /// updates its guest log level.
    #[allow(deprecated)]
    config: crate::sandbox::SandboxConfiguration,
    /// Sync and async calls share one ID sequence across transport resets.
    next_guest_cid: u32,
    /// State of the current session with the guest. Poison and restore reset it.
    session: Session,
}

/// Deprecated name for [`Sandbox`].
#[deprecated(since = "0.18.0", note = "use Sandbox")]
pub type MultiUseSandbox = Sandbox;

/// Read-only access to live snapshot memory by guest physical address.
pub struct SnapshotMemoryReader<'a> {
    memory: &'a SnapshotMemoryBacking<HostSharedMemory>,
}

impl SnapshotMemoryReader<'_> {
    /// Copy live snapshot bytes at `gpa` into `destination`.
    pub fn read_exact(&self, gpa: u64, destination: &mut [u8]) -> Result<()> {
        self.memory.read_snapshot_gpa(gpa, destination)
    }
}

/// Callback for discovering page table roots from guest memory.
///
/// Called during [`Sandbox::snapshot`] with:
/// - `snapshot_mem` - live snapshot memory accessed by GPA
/// - `scratch_mem` - the sandbox's scratch memory as a byte slice
/// - `root_pt_gpa` - the root page table GPA of the currently-executing
///   address space
///
/// Returns additional root page table GPAs to walk. `root_pt_gpa` is always
/// walked first, ignoring duplicates. An error aborts the capture.
pub type PtRootFinder =
    Box<dyn Fn(&SnapshotMemoryReader<'_>, &[u8], u64) -> Result<Vec<u64>> + Send>;

/// The same public cancellation error can leave the sandbox ready or poisoned.
#[derive(Debug)]
struct GuestExecutionError {
    error: HyperlightError,
    poison: bool,
}

impl From<HyperlightError> for GuestExecutionError {
    fn from(error: HyperlightError) -> Self {
        let poison = error.is_poison_error();
        Self { error, poison }
    }
}

/// At halt a detached queue leaves the sandbox usable. Host call failures keep
/// the context of the operation that ran the guest.
pub(crate) fn dispatch_halt_error<E>(err: DispatchError) -> HyperlightError
where
    E: From<DispatchError> + Into<HyperlightVmError>,
{
    match err {
        DispatchError::Detached => crate::new_error!("virtqueue consumer is not attached"),
        DispatchError::Transport(_) => HyperlightError::TransportError(err.to_string()),
        err => HyperlightError::HyperlightVmError(E::from(err).into()),
    }
}

fn normalize_page_table_roots(roots: Vec<u64>, active_root: u64) -> Vec<u64> {
    let mut seen = BTreeSet::from([active_root]);
    let mut normalized = vec![active_root];
    normalized.extend(roots.into_iter().filter(|root| seen.insert(*root)));
    normalized
}

impl Sandbox {
    fn check_ready(&self) -> Result<()> {
        match self.status {
            SandboxStatus::Ready => Ok(()),
            SandboxStatus::Poisoned => Err(HyperlightError::PoisonedSandbox),
            SandboxStatus::Unrecoverable => Err(HyperlightError::UnrecoverableSandbox),
        }
    }

    fn poison(&mut self) {
        if self.status.is_ready() {
            self.end_session(SandboxStatus::Poisoned);
        }
    }

    /// Drop the cached snapshot and host calls, close handles, end streams and wake queued and
    /// dispatched callers when guest state becomes unusable.
    fn end_session(&mut self, status: SandboxStatus) {
        self.status = status;
        self.snapshot = None;
        self.session = Session::default();
    }

    /// Finish sandbox setup. Only a fresh guest needs to run its entrypoint
    /// and signal completion through the mailbox.
    #[allow(deprecated)]
    #[instrument(skip_all, parent = Span::current(), level = "Trace")]
    pub(super) fn from_uninit(
        host_funcs: Arc<Mutex<FunctionRegistry>>,
        mem_mgr: HostMem,
        vm: HyperlightVm,
        config: crate::sandbox::SandboxConfiguration,
    ) -> Result<Self> {
        let mut sandbox = Self {
            status: SandboxStatus::Ready,
            next_guest_cid: 1,
            host_funcs,
            mem_mgr,
            vm,
            snapshot: None,
            pt_root_finder: None,
            config,
            session: Session::default(),
        };

        let max_guest_log_level = config.get_max_guest_log_level();
        if let NextAction::Initialise(entry) = sandbox.vm.get_next_action() {
            sandbox
                .initialize_guest(entry, max_guest_log_level)
                .map_err(HyperlightVmError::Initialize)?;
            sandbox.on_init_halt()?;
        }

        if let Some(log_level) = max_guest_log_level {
            sandbox.log_level(log_level)?;
        }

        Ok(sandbox)
    }

    /// The guest returns its stack and dispatch address at the final halt.
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    fn initialize_guest(
        &mut self,
        entry: u64,
        max_guest_log_level: Option<LevelFilter>,
    ) -> std::result::Result<(), InitializeError> {
        self.vm
            .prepare_initialization(entry, rand::random(), max_guest_log_level)?;

        let mut ctx = GuestDispatchContext::new();
        let exit = self.vm.run(&mut ctx, &mut self.mem_mgr)?;
        self.resume_until_halt::<InitializeError>(&mut ctx, exit, None)?;
        self.vm.finish_initialization()
    }

    /// Only a successful initialization can deliver startup posts.
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    fn on_init_halt(&mut self) -> Result<()> {
        self.mem_mgr.require_initialization_complete()?;

        self.session
            .dispatch(
                &mut self.mem_mgr,
                &self.host_funcs,
                DispatchExit::Halt,
                None,
            )
            .map_err(dispatch_halt_error::<InitializeError>)
    }

    /// Sets the maximum log level used by future guest calls.
    ///
    /// The setting is reapplied after restoring a snapshot.
    pub fn log_level(&mut self, log_level: LevelFilter) -> Result<()> {
        self.check_ready()?;
        self.mem_mgr.request_guest_log_level_update(log_level)?;
        self.config.set_max_guest_log_level(log_level);
        Ok(())
    }

    /// Set a callback that discovers page table roots from guest memory.
    /// The callback receives (snapshot_mem, scratch_mem, cr3) and returns
    /// additional root GPAs to walk during snapshot creation.
    ///
    /// The callback must support every guest restored into this sandbox.
    pub fn set_pt_root_finder(&mut self, finder: PtRootFinder) {
        self.pt_root_finder = Some(finder);
    }

    /// Create a `Sandbox` directly from a [`Snapshot`],
    /// bypassing guest binary loading and initialization.
    ///
    /// This is useful for fast sandbox creation when a snapshot of
    /// an already-initialized guest is available, either saved to disk
    /// or captured in memory from another sandbox.
    ///
    /// The provided [`HostFunctions`] must include every host function
    /// that was registered on the sandbox at the time the snapshot was
    /// taken (matched by name and signature). Additional host functions
    /// not present in the snapshot are allowed. A mismatch returns
    /// [`SnapshotHostFunctionMismatch`](crate::HyperlightError::SnapshotHostFunctionMismatch)
    /// carrying the missing names and signature differences.
    ///
    /// An optional [`SandboxConfiguration`](crate::sandbox::SandboxConfiguration)
    /// can be supplied to override runtime settings such as timeouts and
    /// interrupt behavior. Memory layout fields and transport geometry are
    /// always taken from the snapshot. Any values supplied in `config` for
    /// those fields are ignored. On x86_64 the `config` must
    /// declare every guest MSR the snapshot was taken with (see
    /// [`SandboxConfiguration::guest_msrs`](crate::sandbox::SandboxConfiguration::guest_msrs)),
    /// or the load fails with an MSR mismatch.
    ///
    /// [`SandboxConfiguration::set_max_guest_log_level`](crate::sandbox::SandboxConfiguration::set_max_guest_log_level)
    /// or [`Self::log_level`] sets the maximum log level used by the restored guest. For snapshots
    /// captured before guest initialization, the level is passed to the guest
    /// during initialization. For snapshots captured after guest
    /// initialization, the level is requested through guest memory before the
    /// next guest call.
    ///
    /// # Examples
    ///
    /// From a snapshot taken on another sandbox:
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Create and initialize a sandbox the normal way
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Capture a snapshot of the initialized state
    /// let snapshot = sandbox.snapshot()?;
    ///
    /// // Create a new sandbox directly from the snapshot
    /// let mut sandbox2 = SandboxBuilder::from_snapshot(snapshot).build()?;
    /// let result: i32 = sandbox2.call("GetValue", ())?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// From a snapshot loaded from disk:
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use hyperlight_host::SandboxBuilder;
    /// # use hyperlight_host::sandbox::snapshot::{OciTag, Snapshot};
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let tag = OciTag::new("latest")?;
    /// let snapshot = Arc::new(Snapshot::load("./guest_snapshot", tag)?);
    /// let mut sandbox = SandboxBuilder::from_snapshot(snapshot).build()?;
    /// let result: String = sandbox.call("Echo", "hello".to_string())?;
    /// # Ok(())
    /// # }
    /// ```
    #[deprecated(
        since = "0.18.0",
        note = "use SandboxBuilder::from_snapshot to create and configure sandboxes"
    )]
    #[allow(deprecated)]
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    pub fn from_snapshot(
        snapshot: Arc<Snapshot>,
        host_funcs: crate::HostFunctions,
        config: Option<crate::sandbox::SandboxConfiguration>,
    ) -> Result<Self> {
        // Start from the caller's config (if any) so runtime fields
        // such as timeouts and interrupt knobs are honored. The on-disk
        // layout is fixed, so any layout values supplied by the
        // caller are silently ignored. Warn if the caller passed a
        // config whose layout fields disagree with the snapshot, so
        // the override is at least visible.
        if let Some(config) = &config {
            warn_on_layout_override(config, snapshot.layout());
        }
        Self::build_from_snapshot(
            snapshot,
            Arc::new(Mutex::new(host_funcs.into_inner())),
            config.unwrap_or_default(),
        )
    }

    #[allow(deprecated)]
    fn build_from_snapshot(
        snapshot: Arc<Snapshot>,
        host_funcs: Arc<Mutex<FunctionRegistry>>,
        mut config: crate::sandbox::SandboxConfiguration,
    ) -> Result<Self> {
        use crate::sandbox::uninitialized_evolve::set_up_hypervisor_partition;

        // Validate that the provided host functions are a superset of
        // those required by the snapshot.
        {
            let host_funcs = host_funcs
                .try_lock()
                .map_err(|e| crate::new_error!("Error locking host_funcs: {}", e))?;
            snapshot.validate_host_functions(&host_funcs)?;
        }

        let stack_top_gva = snapshot.stack_top_gva();
        // Overwrite the layout fields from the snapshot.
        config.set_scratch_size(snapshot.layout().get_scratch_size());
        config.set_g2h_queue_size(snapshot.layout().get_g2h_queue_size());
        config.set_h2g_queue_size(snapshot.layout().get_h2g_queue_size());
        config.set_g2h_buffer_size(snapshot.layout().get_g2h_buffer_size());
        config.set_h2g_buffer_size(snapshot.layout().get_h2g_buffer_size());
        config.set_g2h_pool_pages(snapshot.layout().get_g2h_pool_pages());
        config.set_h2g_pool_pages(snapshot.layout().get_h2g_pool_pages());
        let load_info = snapshot.load_info();

        let mgr = crate::mem::mgr::SandboxMemoryManager::from_snapshot(&snapshot)?;
        let (mut hshm, gshm) = mgr.build()?;

        let page_size = u32::try_from(page_size::get())? as usize;

        #[cfg(target_os = "linux")]
        crate::signal_handlers::setup_signal_handlers(&config)?;

        let mut vm =
            set_up_hypervisor_partition(gshm, &config, stack_top_gva, page_size, load_info)?;

        if matches!(snapshot.next_action(), NextAction::Call(_)) {
            hshm.request_libc_rng_reseed(rand::random())?;

            let sregs = snapshot.sregs().ok_or_else(|| {
                crate::new_error!("snapshot with NextAction::Call must have captured sregs")
            })?;
            #[cfg(target_arch = "x86_64")]
            let msrs = snapshot.msrs().ok_or_else(|| {
                crate::new_error!("snapshot with NextAction::Call must have captured MSRs")
            })?;
            vm.apply_sregs(hshm.layout.get_pt_base_gpa(), sregs)
                .map_err(|e| {
                    crate::HyperlightError::HyperlightVmError(
                        crate::hypervisor::hyperlight_vm::HyperlightVmError::Restore(e.into()),
                    )
                })?;

            // Restore captured MSR state.
            #[cfg(target_arch = "x86_64")]
            vm.restore_msrs(msrs).map_err(|e| {
                crate::HyperlightError::HyperlightVmError(
                    crate::hypervisor::hyperlight_vm::HyperlightVmError::Restore(e),
                )
            })?;

            let virtq = snapshot.virtq().ok_or_else(|| {
                crate::new_error!("running snapshot has no canonical transport state")
            })?;
            hshm.restore_virtq(virtq)?;
        }

        Self::from_uninit(host_funcs, hshm, vm, config)
    }

    /// Creates a snapshot of the sandbox's current memory state.
    ///
    /// If the sandbox was created from or restored to a snapshot, this capture can
    /// reuse memory that has not changed. A successful capture becomes the basis
    /// for later captures. This avoids copying the full sandbox each time, reducing
    /// capture time and memory use.
    ///
    /// Taking another snapshot after changing the sandbox creates a child of the
    /// previous snapshot. Restoring an earlier snapshot, changing the sandbox, and
    /// taking another creates a separate branch. Snapshots therefore form a
    /// conceptual tree of states. Calling this method again without changing the
    /// sandbox returns the same snapshot.
    ///
    /// Capture fails with [`crate::HyperlightError::StreamsActive`] while streams or guest tasks
    /// are live, reader closes are pending, or an async call in either direction awaits its
    /// result. This leaves the sandbox and streams unchanged.
    ///
    /// A snapshot holds at most 30 memory layers. A capture that changes memory adds
    /// one layer. A layer drops out once later changes replace all of its pages.
    /// Creating a snapshot fails when it would exceed this limit or finds no room
    /// for the new layer. This check leaves the sandbox unchanged and ready.
    ///
    /// The guest can map any page of a layer, including pages that a later layer
    /// replaced. A sandbox restored from this snapshot, or from a saved copy, can
    /// read guest data overwritten before the snapshot. Zeroing a secret does not
    /// remove it from the snapshot.
    ///
    /// Memory added through [`Self::map_region`] and [`Self::map_file_cow`] is
    /// copied into the snapshot only for pages the guest has mapped into its page
    /// tables. Capture then removes these regions from this sandbox. Pages the
    /// guest has not mapped are lost, and their guest physical addresses can be
    /// reused by later snapshots.
    ///
    /// The returned snapshot can be applied to any
    /// [`Sandbox`] whose registered host functions are a
    /// superset of those registered here at the time of capture. See
    /// [`Sandbox::restore`] and
    /// [`Sandbox::from_snapshot`] for the exact compatibility
    /// rules and the error variants returned on mismatch.
    ///
    /// On x86_64, the snapshot saves a small core of essential CPU state plus
    /// each MSR declared with
    /// [`SandboxBuilder::guest_msrs`](crate::SandboxBuilder::guest_msrs).
    ///
    /// Sandboxes configured for debugging cannot create snapshots, including
    /// after debugger detach. Debugger edits can violate guest invariants.
    ///
    /// ## Sandbox status
    ///
    /// This method returns [`crate::HyperlightError::PoisonedSandbox`] when the
    /// sandbox is poisoned and [`crate::HyperlightError::UnrecoverableSandbox`]
    /// when it is unrecoverable. An unexpected hypervisor or platform error during
    /// capture may leave the sandbox poisoned or unrecoverable.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Modify sandbox state
    /// sandbox.call_guest_function_by_name::<i32>("SetValue", 42)?;
    ///
    /// // Capture a snapshot of the current memory state
    /// let snapshot = sandbox.snapshot()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn snapshot(&mut self) -> Result<Arc<Snapshot>> {
        self.snapshot_with_options(&SnapshotOptions::default())
    }

    /// Like [`Self::snapshot`], with [`SnapshotOptions`] for how the
    /// snapshot restores. Default options take the same snapshot as
    /// [`Self::snapshot`]. The sandbox continues from the captured snapshot,
    /// with its scratch size. It has the same capture restrictions and status
    /// errors as [`Self::snapshot`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # use hyperlight_host::sandbox::snapshot::SnapshotOptions;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Run later guest function calls with 4 MiB of scratch.
    /// let options = SnapshotOptions::default().scratch_size(4 << 20);
    /// let snapshot = sandbox.snapshot_with_options(&options)?;
    /// sandbox.restore(snapshot)?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(err(Debug), skip_all, parent = Span::current())]
    pub fn snapshot_with_options(&mut self, options: &SnapshotOptions) -> Result<Arc<Snapshot>> {
        self.check_ready()?;

        if !self.session.is_idle() {
            return Err(HyperlightError::StreamsActive);
        }

        #[cfg(gdb)]
        if self.config.get_guest_debug_info().is_some() {
            return Err(crate::new_error!(
                "Cannot snapshot a sandbox configured for debugging"
            ));
        }

        // Unpacked in full so that a new option has to decide whether the
        // cached plain snapshot still answers it.
        let SnapshotOptions { scratch_size } = options;
        let current = self.mem_mgr.layout.get_scratch_size();
        let scratch_size = scratch_size.unwrap_or(current);

        if scratch_size == current {
            if let Some(snapshot) = &self.snapshot {
                return Ok(snapshot.clone());
            }
            return self.capture_snapshot(scratch_size);
        }

        self.mem_mgr.layout.with_scratch_size(scratch_size)?;
        self.capture_snapshot(scratch_size)
    }

    /// Capture a snapshot whose scratch has `scratch_size` bytes. The sandbox
    /// continues from it.
    fn capture_snapshot(&mut self, scratch_size: usize) -> Result<Arc<Snapshot>> {
        self.mem_mgr.abort_buffer.clear();

        let mapped_regions_iter = self.vm.get_mapped_regions();
        let mapped_regions_vec: Vec<MemoryRegion> = mapped_regions_iter.cloned().collect();
        // Get CR3 from the vCPU
        let cr3 = self
            .vm
            .get_root_pt()
            .map_err(|e| HyperlightError::HyperlightVmError(e.into()))?;
        // Use the callback if set, otherwise just CR3
        let root_pt_gpas = if let Some(finder) = &self.pt_root_finder {
            let snapshot = SnapshotMemoryReader {
                memory: &self.mem_mgr.shared_mem,
            };
            let roots = self
                .mem_mgr
                .scratch_mem
                .with_contents(|scratch| finder(&snapshot, scratch, cr3))??;
            normalize_page_table_roots(roots, cr3)
        } else {
            vec![cr3]
        };

        let stack_top_gpa = self.vm.get_stack_top();
        let sregs = self
            .vm
            .get_snapshot_sregs()
            .map_err(|e| HyperlightError::HyperlightVmError(e.into()))?;
        #[cfg(target_arch = "x86_64")]
        let msrs = self
            .vm
            .get_msr_reset_state()
            .map_err(|e| HyperlightError::HyperlightVmError(e.into()))?;
        let next_action = self.vm.get_next_action();
        let host_functions = (&*self.host_funcs.try_lock().map_err(|e| {
            crate::new_error!("Error locking host_funcs at {}:{}: {}", file!(), line!(), e)
        })?)
            .into();

        let memory_snapshot = self.mem_mgr.snapshot(
            mapped_regions_vec,
            &root_pt_gpas,
            stack_top_gpa,
            sregs,
            #[cfg(target_arch = "x86_64")]
            msrs,
            next_action,
            host_functions,
            scratch_size,
        )?;
        let snapshot = Arc::new(memory_snapshot);

        if let Err(error) = self.remove_dynamic_mappings() {
            self.end_session(SandboxStatus::Poisoned);
            return Err(error);
        }

        let (snapshot_mem, scratch_mem) = match self.mem_mgr.install_captured_snapshot(&snapshot) {
            Ok(memory) => memory,
            Err(error) => {
                self.end_session(SandboxStatus::Unrecoverable);
                return Err(error);
            }
        };

        if let Err(error) = self.vm.update_snapshot_mapping(snapshot_mem) {
            self.end_session(SandboxStatus::Unrecoverable);
            return Err(HyperlightVmError::UpdateRegion(error).into());
        }

        if let Some(scratch_mem) = scratch_mem
            && let Err(error) = self.vm.update_scratch_mapping(scratch_mem)
        {
            self.end_session(SandboxStatus::Unrecoverable);
            return Err(HyperlightVmError::UpdateRegion(error).into());
        }

        if let Err(error) = self.vm.apply_sregs(snapshot.root_pt_gpa(), &sregs) {
            self.end_session(SandboxStatus::Poisoned);
            return Err(HyperlightVmError::Restore(error.into()).into());
        }

        self.snapshot = Some(snapshot.clone());
        Ok(snapshot)
    }

    fn remove_dynamic_mappings(&mut self) -> Result<()> {
        let regions = self.vm.get_mapped_regions().cloned().collect::<Vec<_>>();
        for region in &regions {
            self.vm
                .unmap_region(region)
                .map_err(HyperlightVmError::UnmapRegion)?;
        }
        Ok(())
    }

    fn restore_memory_and_mappings(&mut self, snapshot: &Snapshot) -> Result<()> {
        let hypervisor = get_available_hypervisor().ok_or(HyperlightError::NoHypervisorFound())?;
        let reset =
            hypervisor.resolve_memory_reset_strategy(self.config.get_memory_reset_strategy())?;
        let (snapshot_mem, scratch_mem) = self.mem_mgr.restore_snapshot(snapshot, reset)?;
        self.vm
            .update_snapshot_mapping(snapshot_mem)
            .map_err(HyperlightVmError::UpdateRegion)?;
        if let Some(scratch_mem) = scratch_mem {
            self.vm
                .update_scratch_mapping(scratch_mem)
                .map_err(HyperlightVmError::UpdateRegion)?;
        }
        Ok(())
    }

    /// Restores the sandbox's memory to a previously captured snapshot state.
    ///
    /// Restore ends live cross-boundary streams. Writes to guest readers fail
    /// with [`ReaderClosed`](hyperlight_common::stream::StreamError::ReaderClosed).
    /// Readers from the guest fail with
    /// [`Aborted`](hyperlight_common::stream::StreamError::Aborted) after their
    /// buffered bytes, unless their stream already ended. Restore also drops
    /// the tasks of unfinished `host_bindgen!` async host functions.
    ///
    /// The sandbox's registered host functions must be a superset of
    /// those required by the snapshot (matched by name and
    /// signature). Extras on the sandbox are allowed. The registry
    /// itself is left unchanged. A mismatch returns
    /// [`SnapshotHostFunctionMismatch`](crate::HyperlightError::SnapshotHostFunctionMismatch)
    /// carrying the missing names and signature differences.
    ///
    /// On x86_64, this restores the MSR state captured by
    /// [`Sandbox::snapshot`]:
    /// [`SandboxBuilder::guest_msrs`](crate::SandboxBuilder::guest_msrs)
    /// selects which MSRs are saved and restored.
    ///
    /// Restore writes the snapshot's saved MSRs. Each must be a declared guest
    /// MSR or a core MSR the destination resets. Otherwise restore fails before
    /// it changes the sandbox.
    ///
    /// ## Status after restore
    ///
    /// A successful restore sets the status to [`Ready`](SandboxStatus::Ready).
    /// The restored snapshot becomes the basis for later calls to
    /// [`Self::snapshot`].
    /// The restored state includes snapshot and scratch memory, vCPU state,
    /// stack state, the next VM action, captured MSRs on x86_64, and the removal
    /// of dynamic memory mappings. This discards leaked allocations, restores
    /// allocator and lock state, and rolls back partial updates. The sandbox
    /// takes the snapshot's scratch size, which can differ from its own, as
    /// for one taken with [`SnapshotOptions::scratch_size`].
    ///
    /// Restore failures have three status outcomes:
    ///
    /// * Snapshot compatibility failures happen before mutation and leave the
    ///   current status unchanged.
    /// * A failure while restoring base memory or its VM mappings sets the
    ///   status to [`Unrecoverable`](SandboxStatus::Unrecoverable). Use
    ///   [`recreate()`](Self::recreate) to recover.
    /// * A later failure while restoring vCPU state, MSRs, or dynamic mappings
    ///   leaves the sandbox [`Poisoned`](SandboxStatus::Poisoned). Restore can be
    ///   retried with a compatible snapshot.
    ///
    /// Calling this method on an unrecoverable sandbox returns
    /// [`crate::HyperlightError::UnrecoverableSandbox`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Take initial snapshot from this sandbox
    /// let snapshot = sandbox.snapshot()?;
    ///
    /// // Modify sandbox state
    /// sandbox.call_guest_function_by_name::<i32>("SetValue", 100)?;
    /// let value: i32 = sandbox.call_guest_function_by_name("GetValue", ())?;
    /// assert_eq!(value, 100);
    ///
    /// // Restore to previous state (same sandbox)
    /// sandbox.restore(snapshot)?;
    /// let restored_value: i32 = sandbox.call_guest_function_by_name("GetValue", ())?;
    /// assert_eq!(restored_value, 0); // Back to initial state
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ## Recovering from Poison
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Take snapshot before potentially poisoning operation
    /// let snapshot = sandbox.snapshot()?;
    ///
    /// // This might poison the sandbox (guest not run to completion)
    /// let result = sandbox.call::<()>("guest_panic", ());
    /// if result.is_err() {
    ///     if sandbox.status().is_poisoned() {
    ///         // Restore from snapshot to clear poison
    ///         sandbox.restore(snapshot.clone())?;
    ///         assert!(sandbox.status().is_ready());
    ///         
    ///         // Sandbox is now usable again
    ///         sandbox.call::<String>("Echo", "hello".to_string())?;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(err(Debug), skip_all, parent = Span::current())]
    pub fn restore(&mut self, snapshot: Arc<Snapshot>) -> Result<()> {
        if self.status.is_unrecoverable() {
            return Err(HyperlightError::UnrecoverableSandbox);
        }

        #[cfg(gdb)]
        if self.status.is_ready() && self.vm.has_sw_breakpoints() {
            return Err(crate::new_error!(
                "Cannot restore a sandbox while software breakpoints are installed"
            ));
        }

        // Currently, we do not try to optimise restore to the
        // most-current snapshot. This is because the most-current
        // snapshot, while it must have identical virtual memory
        // layout to the current sandbox, does not necessarily have
        // the exact same /physical/ memory contents. It is not
        // entirely inconceivable that this could lead to breakage of
        // cross-request isolation in some way, although it would
        // require some /very/ odd code.  For example, suppose that a
        // service uses Hyperlight to sandbox native code from
        // clients, and promises cross-request isolation. A tenant
        // provides a binary that can process two forms of request,
        // either writing a secret into physical memory, or reading
        // from arbitrary physical memory, assuming that the two kinds
        // of requests can never (dangerously) meet in the same
        // sandbox.
        //
        // It is presently unclear whether this is a sensible threat
        // model, especially since Hyperlight is often used with
        // managed-code runtimes which do not allow even arbitrary
        // access to virtual memory, much less physical memory.
        // However, out of an abundance of caution, the optimisation
        // is presently disabled.

        {
            let host_funcs = self
                .host_funcs
                .try_lock()
                .map_err(|e| crate::new_error!("Error locking host_funcs: {}", e))?;
            snapshot.validate_host_functions(&host_funcs)?;
        }

        let sregs = snapshot.sregs().ok_or_else(|| {
            HyperlightError::Error("snapshot from running sandbox should have sregs".to_string())
        })?;
        #[cfg(target_arch = "x86_64")]
        let msrs = snapshot.msrs().ok_or_else(|| {
            HyperlightError::Error("snapshot from running sandbox should have MSRs".to_string())
        })?;

        if snapshot.virtq().is_none()
            && matches!(snapshot.next_action(), super::snapshot::NextAction::Call(_))
        {
            return Err(crate::new_error!(
                "running snapshot has no canonical transport state"
            ));
        }
        #[cfg(target_arch = "x86_64")]
        self.vm
            .validate_snapshot_vcpu(sregs, msrs)
            .map_err(|error| HyperlightVmError::Restore(error.into()))?;

        // Errors below leave the sandbox poisoned unless base mapping updates make it unrecoverable.
        #[cfg(gdb)]
        if self.status.is_poisoned() {
            self.vm.discard_software_breakpoints();
        }

        if let Err(error) = self.remove_dynamic_mappings() {
            self.poison();
            return Err(error);
        }

        self.end_session(SandboxStatus::Poisoned);

        if let Err(error) = self.restore_memory_and_mappings(&snapshot) {
            self.status = SandboxStatus::Unrecoverable;
            return Err(error);
        }

        // Restore captured MSR state as part of the x86_64 vCPU reset.
        self.vm
            .reset_vcpu(
                snapshot.root_pt_gpa(),
                sregs,
                #[cfg(target_arch = "x86_64")]
                msrs,
            )
            .map_err(HyperlightVmError::Restore)?;

        self.vm.set_stack_top(snapshot.stack_top_gva());
        self.vm.set_next_action(snapshot.next_action());

        self.mem_mgr
            .request_libc_rng_reseed(rand::random::<u32>())?;
        if let Some(log_level) = self.config.get_max_guest_log_level() {
            self.mem_mgr.request_guest_log_level_update(log_level)?;
        }

        // The restored snapshot is now our most current snapshot
        self.snapshot = Some(snapshot.clone());

        // Clear poison state when successfully restoring from snapshot.
        //
        // # Safety:
        // This is safe because:
        // 1. Snapshots can only be taken from non-poisoned sandboxes (verified at snapshot creation)
        // 2. Restoration completely replaces all memory state, eliminating:
        //    - All leaked heap allocations (memory is restored to snapshot state)
        //    - All corrupted data structures (overwritten with consistent snapshot data)
        //    - All inconsistent global state (reset to snapshot values)
        self.status = SandboxStatus::Ready;

        Ok(())
    }

    /// Recovers an [`Unrecoverable`](SandboxStatus::Unrecoverable) sandbox by
    /// replacing its VM and memory with brand-new ones built from `snapshot`.
    ///
    /// This is a convenience over [`from_snapshot()`](Self::from_snapshot) that
    /// reuses this sandbox's configuration, host functions, page table root
    /// finder, guest log level, and interrupt handles. Like
    /// [`restore()`](Self::restore), recreation removes regions mapped with
    /// [`map_region()`](Self::map_region) or [`map_file_cow()`](Self::map_file_cow).
    ///
    /// Prefer [`restore()`](Self::restore) for ready and poisoned sandboxes. It
    /// reuses the existing VM and is faster. On error the sandbox is
    /// unchanged and recreation can be retried.
    ///
    /// ## Resource use
    ///
    /// The new VM is built before the old VM is dropped, so recreation briefly
    /// holds two VMs and their scratch memory. On Windows the new VM needs a
    /// surrogate process, as when creating any sandbox, and this sandbox's
    /// surrogate is not released until recreation finishes. Recreation fails when
    /// `HYPERLIGHT_MAX_SURROGATES=0`. It waits while all surrogates are in use,
    /// which never ends when `HYPERLIGHT_MAX_SURROGATES=1`.
    ///
    /// In builds with GDB support, the debugger session does not carry over to
    /// the new VM.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    /// let snapshot = sandbox.snapshot()?;
    ///
    /// if sandbox.restore(snapshot.clone()).is_err() && sandbox.status().is_unrecoverable() {
    ///     sandbox.recreate(snapshot)?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(err(Debug), skip_all, parent = Span::current())]
    pub fn recreate(&mut self, snapshot: Arc<Snapshot>) -> Result<()> {
        let mut recreated =
            Self::build_from_snapshot(snapshot, self.host_funcs.clone(), self.config)?;
        recreated.pt_root_finder = self.pt_root_finder.take();
        recreated.next_guest_cid = self.next_guest_cid;

        let old = std::mem::replace(self, recreated);
        self.vm.adopt_interrupt_handle(old.vm);
        Ok(())
    }

    /// Calls a guest function by name with the specified arguments.
    ///
    /// Changes made to the sandbox during execution are *not* persisted.
    ///
    /// ## Poisoned Sandbox
    ///
    /// This method will return [`crate::HyperlightError::PoisonedSandbox`] if the sandbox
    /// is currently poisoned. Use [`restore()`](Self::restore) to recover from a poisoned state.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Call function with no arguments
    /// let result: i32 = sandbox.call_guest_function_by_name("GetCounter", ())?;
    ///
    /// // Call function with single argument
    /// let doubled: i32 = sandbox.call_guest_function_by_name("Double", 21)?;
    /// assert_eq!(doubled, 42);
    ///
    /// // Call function with multiple arguments
    /// let sum: i32 = sandbox.call_guest_function_by_name("Add", (10, 32))?;
    /// assert_eq!(sum, 42);
    ///
    /// // Call function returning string
    /// let message: String = sandbox.call_guest_function_by_name("Echo", "Hello, World!".to_string())?;
    /// assert_eq!(message, "Hello, World!");
    /// # Ok(())
    /// # }
    /// ```
    #[doc(hidden)]
    #[deprecated(
        since = "0.8.0",
        note = "Deprecated in favour of call and snapshot/restore."
    )]
    #[instrument(err(Debug), skip(self, args), parent = Span::current())]
    pub fn call_guest_function_by_name<Output: ValueTuple>(
        &mut self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output> {
        self.check_ready()?;
        let snapshot = self.snapshot()?;
        let res = self.call(func_name, args);
        self.restore(snapshot)?;
        res
    }

    /// Calls a guest function by name with the specified arguments.
    ///
    /// Changes made to the sandbox during execution are persisted.
    ///
    /// ## Poisoned Sandbox
    ///
    /// This method will return [`crate::HyperlightError::PoisonedSandbox`] if the sandbox
    /// is already poisoned before the call. Use [`restore()`](Self::restore) to recover from
    /// a poisoned state.
    ///
    /// ## Sandbox Poisoning
    ///
    /// If this method returns an error, the sandbox may be poisoned if the guest was not run
    /// to completion (due to panic, abort, memory violation, stack/heap exhaustion, or forced
    /// termination). Use [`status()`](Self::status) to check the sandbox state and
    /// [`restore()`](Self::restore) to recover if needed.
    ///
    /// If this method returns `Ok`, the sandbox is guaranteed to **not** be poisoned - the guest
    /// function completed successfully and the sandbox state is consistent.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Call function with no arguments
    /// let result: i32 = sandbox.call("GetCounter", ())?;
    ///
    /// // Call function with single argument
    /// let doubled: i32 = sandbox.call("Double", 21)?;
    /// assert_eq!(doubled, 42);
    ///
    /// // Call function with multiple arguments
    /// let sum: i32 = sandbox.call("Add", (10, 32))?;
    /// assert_eq!(sum, 42);
    ///
    /// // Call function returning string
    /// let message: String = sandbox.call("Echo", "Hello, World!".to_string())?;
    /// assert_eq!(message, "Hello, World!");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ## Handling Potential Poisoning
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Take snapshot before risky operation
    /// let snapshot = sandbox.snapshot()?;
    ///
    /// // Call potentially unsafe guest function
    /// let result = sandbox.call::<String>("RiskyOperation", "input".to_string());
    ///
    /// // Check if the call failed and poisoned the sandbox
    /// if let Err(e) = result {
    ///     eprintln!("Guest function failed: {}", e);
    ///     
    ///     if sandbox.status().is_poisoned() {
    ///         eprintln!("Sandbox was poisoned, restoring from snapshot");
    ///         sandbox.restore(snapshot.clone())?;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(err(Debug), skip(self, args), parent = Span::current())]
    pub fn call<Output: ValueTuple>(
        &mut self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output> {
        self.check_ready()?;
        // A rejected call leaves the guest unchanged and its cached snapshot valid.
        FunctionCall::check_return_types(Output::TYPES)?;
        // Reset snapshot since we are mutating the sandbox state
        self.snapshot = None;
        maybe_time_and_emit_guest_call(func_name, || {
            let ret = self.call_guest_function_by_name_no_reset(
                func_name,
                args.into_value(),
                Output::TYPES,
            );
            // Use the ? operator to allow converting any hyperlight_common::func::Error
            // returned by from_value into a HyperlightError
            let ret = Output::from_value(ret?)?;
            Ok(ret)
        })
    }

    /// Get a handle for calling guest functions inside [`Self::run_until`] or [`Self::block_on`].
    /// Fails when the sandbox is not ready.
    ///
    /// ```no_run
    /// # use hyperlight_host::{Result, Sandbox};
    /// # fn example(sandbox: &mut Sandbox) -> Result<u32> {
    /// let calls = sandbox.call_handle()?;
    ///
    /// sandbox.block_on(async {
    ///     let value = calls.call::<u32>("Read", ()).await?;
    ///     calls.call::<u32>("Double", value).await
    /// })
    /// # }
    /// ```
    #[cfg(feature = "async-calls")]
    pub fn call_handle(&mut self) -> Result<CallHandle> {
        self.check_ready()?;
        Ok(self.session.guest_calls.handle())
    }

    /// Drive `work` until it completes, running calls, streams, async host functions and ready
    /// guest tasks while it waits.
    ///
    /// A turn blocks the polling thread while the guest runs. A timer cannot end it, but a kill
    /// can. A guest call or a [`block_on`](Self::block_on) inside `work` blocks the thread too.
    ///
    /// A guest or transport failure ends the drive and converts into `E`. A kill poisons the
    /// sandbox only when it interrupts the guest. A drive nested in this one keeps the kill.
    ///
    /// Once `work` completes or the future drops, other pending work waits for a later drive.
    /// Dropping the future leaves the sandbox ready. The future is `Send` when `work` is.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::Sandbox;
    /// # use hyperlight_host::stream::StreamReader;
    /// # async fn example(
    /// #     sandbox: &mut Sandbox,
    /// #     mut reader: StreamReader<u8>,
    /// # ) -> anyhow::Result<()> {
    /// let mut buffer = [0; 4096];
    /// let len = sandbox
    ///     .run_until(async { Ok::<_, anyhow::Error>(reader.read(&mut buffer).await?) })
    ///     .await?;
    /// # let _ = len;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(async_driver)]
    pub async fn run_until<T, E, F>(&mut self, work: F) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<HyperlightError>,
    {
        self.drive(move |_| work).await?
    }

    /// Like [`run_until`](Self::run_until), but `work` gets a [`SyncHandle`] that lends this
    /// sandbox while `work` is polled.
    ///
    /// `work` can call guest functions through the handle between awaits, for example to get a
    /// stream from the guest and then read it. After a kill, such a call fails with
    /// [`HyperlightError::ExecutionCanceledByHost`] before it enters the guest, so the sandbox
    /// stays ready.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::Sandbox;
    /// # use hyperlight_host::stream::StreamReader;
    /// # async fn example(sandbox: &mut Sandbox) -> anyhow::Result<()> {
    /// let pattern = sandbox
    ///     .run_until_with_self_access(|handle| async move {
    ///         let mut reader: StreamReader<u8> =
    ///             handle.get(|sandbox| sandbox.call("StreamPattern", 4096_u32))?;
    ///         let mut buffer = vec![0; 4096];
    ///         reader.read_exact(&mut buffer).await?;
    ///         Ok::<_, anyhow::Error>(buffer)
    ///     })
    ///     .await?;
    /// # let _ = pattern;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(async_driver)]
    pub async fn run_until_with_self_access<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<HyperlightError>,
    {
        self.drive(work).await?
    }

    /// Poll [`run_until`](Self::run_until) to completion on this thread. Park the thread until
    /// `work`, a call, a host function, a stream or a kill wakes it.
    ///
    /// `work` may borrow streams and buffers, and need not be `Send`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::Sandbox;
    /// # use hyperlight_host::stream::StreamReader;
    /// # fn example(sandbox: &mut Sandbox, mut reader: StreamReader<u8>) -> anyhow::Result<()> {
    /// let mut buffer = [0; 4096];
    /// let len = sandbox.block_on(async {
    ///     Ok::<_, anyhow::Error>(reader.read(&mut buffer).await?)
    /// })?;
    /// # let _ = len;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(async_driver)]
    pub fn block_on<T, E, F>(&mut self, work: F) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<HyperlightError>,
    {
        park(self.run_until(work))
    }

    /// Like [`block_on`](Self::block_on), but `work` gets a [`SyncHandle`] that lends this
    /// sandbox while `work` is polled.
    ///
    /// `work` can call guest functions through the handle between awaits, for example to get a
    /// stream from the guest and then read it. After a kill, such a call fails with
    /// [`HyperlightError::ExecutionCanceledByHost`] before it enters the guest, so the sandbox
    /// stays ready.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::Sandbox;
    /// # use hyperlight_host::stream::StreamReader;
    /// # fn example(sandbox: &mut Sandbox) -> anyhow::Result<()> {
    /// let pattern = sandbox.block_on_with_self_access(|handle| async move {
    ///     let mut reader: StreamReader<u8> =
    ///         handle.get(|sandbox| sandbox.call("StreamPattern", 4096_u32))?;
    ///     let mut buffer = vec![0; 4096];
    ///     reader.read_exact(&mut buffer).await?;
    ///     Ok::<_, anyhow::Error>(buffer)
    /// })?;
    /// # let _ = pattern;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(async_driver)]
    pub fn block_on_with_self_access<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> std::result::Result<T, E>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<HyperlightError>,
    {
        park(self.run_until_with_self_access(work))
    }

    /// Poll `work` to completion. Each poll runs at most one progress turn.
    #[cfg(async_driver)]
    #[instrument(err(Debug), skip_all, parent = Span::current())]
    async fn drive<F: Future>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> Result<F::Output> {
        self.check_ready()?;

        let sh = SyncHandle::new();
        let mut work = pin!(work(sh.clone()));

        let cancel = CancelScope::start(self.vm.interrupt_handle());

        poll_fn(|cx| {
            // Register before the kill check, so a later kill wakes this task.
            cancel.register(cx.waker());

            if let Poll::Ready(output) = sh.with(self, || work.as_mut().poll(cx)) {
                return Poll::Ready(Ok(output));
            }

            // The tasks run after the work, which may call the guest and start more.
            self.session.host_tasks.poll(cx);
            #[cfg(feature = "async-calls")]
            self.poll_host_calls(cx);

            // The guest is not running, so the sandbox stays ready.
            if cancel.is_requested() {
                return Poll::Ready(Err(HyperlightError::ExecutionCanceledByHost()));
            }

            #[cfg(feature = "async-calls")]
            self.queue_guest_calls(cx);

            let host_rdy =
                self.session.mux.poll_pending(cx).is_ready() || !self.session.outbox.is_empty();
            let guest_rdy = self.session.guest_status.contains(StatusFlags::READY);

            // A cancelled turn leaves its batch on H2G for the next turn.
            if self.session.progress_pending || host_rdy || guest_rdy {
                self.run_progress_turn()?;

                // One turn per poll, so the executor runs other tasks between turns.
                cx.waker().wake_by_ref();
            }

            Poll::Pending
        })
        .await
    }

    /// Move the result of each finished async host call to the outbox.
    #[cfg(feature = "async-calls")]
    fn poll_host_calls(&mut self, cx: &mut Context<'_>) {
        let outbox = &mut self.session.outbox;

        self.session.host_calls.poll(cx, |cid, result| {
            outbox.push_back(Message::Response(cid, result));
        });
    }

    /// Move queued guest calls to the outbox, so calls queued together share a turn. A call takes
    /// its ID here. A call whose caller dropped its future is skipped.
    ///
    /// A pass takes at most as many calls as the H2G queue has room for beyond the outbox,
    /// skipped ones included, so callers on other threads cannot hold the drive here. A pass that
    /// reaches that limit wakes the drive, which takes the rest after its cancel check.
    #[cfg(feature = "async-calls")]
    fn queue_guest_calls(&mut self, cx: &mut Context<'_>) {
        let limit = self.mem_mgr.layout.get_h2g_queue_size();
        let budget = limit.saturating_sub(self.session.outbox.len());

        for _ in 0..budget {
            let Poll::Ready(Some(queued)) = self.session.guest_calls.poll_next(cx) else {
                return;
            };

            if queued.reply.is_canceled() {
                continue;
            }

            let cid = match self.allocate_guest_cid() {
                Ok(cid) => cid,
                Err(err) => {
                    queued.reply.send(Err(err));
                    continue;
                }
            };

            let timer = GuestCallTimer::start(&queued.call.function_name);
            self.session.guest_calls.insert(cid, queued.reply, timer);
            self.session
                .outbox
                .push_back(Message::AsyncRequest(cid, queued.call));
        }

        cx.waker().wake_by_ref();
    }

    /// Maps a region of host memory into the sandbox address space.
    ///
    /// The base address and length must meet platform alignment requirements
    /// (typically page-aligned). The `region_type` field is ignored as guest
    /// page table entries are not created.
    ///
    /// [`Self::snapshot`] copies only the pages of this region that the guest has
    /// mapped into its page tables, then removes the region. Pages the guest has
    /// not mapped are lost.
    ///
    /// ## Poisoned Sandbox
    ///
    /// This method will return [`crate::HyperlightError::PoisonedSandbox`] if the sandbox
    /// is currently poisoned. Use [`restore()`](Self::restore) to recover from a poisoned state.
    ///
    /// # Safety
    ///
    /// The caller must ensure the host memory region remains valid and unmodified
    /// for the lifetime of `self`.
    #[instrument(err(Debug), skip(self, rgn), parent = Span::current())]
    pub unsafe fn map_region(&mut self, rgn: &MemoryRegion) -> Result<()> {
        self.check_ready()?;
        if rgn.flags.contains(MemoryRegionFlags::WRITE) {
            // TODO: Implement support for writable mappings, which
            // need to be registered with the memory manager so that
            // writes can be rolled back when necessary.
            log_then_return!("TODO: Writable mappings not yet supported");
        }

        // Map first so overlaps are rejected before resetting the snapshot
        unsafe { self.vm.map_region(rgn) }.map_err(HyperlightVmError::MapRegion)?;
        self.snapshot = None;
        Ok(())
    }

    /// Map the contents of a file into the guest at a particular address
    ///
    /// Returns the length of the mapping in bytes.
    ///
    /// [`Self::snapshot`] copies only the pages of this region that the guest has
    /// mapped into its page tables, then removes the region. Pages the guest has
    /// not mapped are lost.
    ///
    /// ## Poisoned Sandbox
    ///
    /// This method will return [`crate::HyperlightError::PoisonedSandbox`] if the sandbox
    /// is currently poisoned. Use [`restore()`](Self::restore) to recover from a poisoned state.
    #[instrument(err(Debug), skip(self, file_path, guest_base), parent = Span::current())]
    pub fn map_file_cow(&mut self, file_path: &Path, guest_base: u64) -> Result<u64> {
        self.check_ready()?;

        // Phase 1: host-side OS work (open file, create mapping)
        let mut prepared = prepare_file_cow(file_path, guest_base)?;

        // Validate that the full mapped range doesn't overlap the
        // sandbox's primary shared memory region.
        let shared_size = self.mem_mgr.shared_mem.gpa_span_len() as u64;
        let base_addr = crate::mem::layout::SandboxMemoryLayout::BASE_ADDRESS as u64;
        let shared_end = base_addr.checked_add(shared_size).ok_or_else(|| {
            crate::HyperlightError::Error("shared memory end overflow".to_string())
        })?;
        let mapping_end = guest_base
            .checked_add(prepared.size as u64)
            .ok_or_else(|| {
                crate::HyperlightError::Error(format!(
                    "map_file_cow: guest address overflow: {:#x} + {:#x}",
                    guest_base, prepared.size
                ))
            })?;
        if guest_base < shared_end && mapping_end > base_addr {
            return Err(crate::HyperlightError::Error(format!(
                "map_file_cow: mapping [{:#x}..{:#x}) overlaps sandbox shared memory [{:#x}..{:#x})",
                guest_base, mapping_end, base_addr, shared_end,
            )));
        }

        // Phase 2: VM-side work (map into guest address space)
        let region = prepared.to_memory_region()?;

        unsafe { self.vm.map_region(&region) }
            .map_err(HyperlightVmError::MapRegion)
            .map_err(crate::HyperlightError::HyperlightVmError)?;

        self.snapshot = None;

        let size = prepared.size as u64;

        // Mark consumed immediately after map_region succeeds.
        // On Windows, WhpVm::map_memory copies the file mapping handle
        // into its own `file_mappings` vec for cleanup on drop. If we
        // deferred mark_consumed(), both PreparedFileMapping::drop and
        // WhpVm::drop would release the same handle — a double-close.
        // On Linux the hypervisor holds a reference to the host mmap;
        // freeing it here would leave a dangling backing.
        prepared.mark_consumed();

        Ok(size)
    }

    /// Calls a guest function with type-erased parameters and return values.
    ///
    /// This function is used for fuzz testing parameter and return type handling.
    ///
    /// ## Poisoned Sandbox
    ///
    /// This method will return [`crate::HyperlightError::PoisonedSandbox`] if the sandbox
    /// is currently poisoned. Use [`restore()`](Self::restore) to recover from a poisoned state.
    #[cfg(feature = "fuzzing")]
    #[instrument(err(Debug), skip(self, args), parent = Span::current())]
    pub fn call_type_erased_guest_function_by_name(
        &mut self,
        func_name: &str,
        args: Values,
        return_types: &[ValueType],
    ) -> Result<Values> {
        self.check_ready()?;
        // A rejected call leaves the guest unchanged and its cached snapshot valid.
        FunctionCall::check_return_types(return_types)?;
        // Reset snapshot since we are mutating the sandbox state
        self.snapshot = None;

        maybe_time_and_emit_guest_call(func_name, || {
            self.call_guest_function_by_name_no_reset(func_name, args, return_types)
        })
    }

    /// Take the next free guest call ID. Skip zero and outstanding IDs on wrap.
    fn allocate_guest_cid(&mut self) -> Result<u32> {
        let cid = self.next_guest_cid;

        #[cfg(feature = "async-calls")]
        let cid = (cid..=u32::MAX)
            .chain(1..cid)
            .find(|&id| !self.session.guest_calls.contains(id))
            .ok_or("No free guest call IDs")?;

        self.next_guest_cid = cid.wrapping_add(1).max(1);
        Ok(cid)
    }

    /// Publish `request` and flush H2G.
    ///
    /// The outbox follows the request in its batch. Messages that do not fit wait for the next
    /// turn.
    fn publish_guest_call(&mut self, request: Message) -> Result<()> {
        let unsent = self.session.write_message(&mut self.mem_mgr, request)?;

        // Dropping a request that does not fit closes its readers.
        if unsent.is_some() {
            return Err(crate::new_error!(
                "Too few H2G buffers are posted for the call"
            ));
        }

        self.session.flush(&mut self.mem_mgr)?;
        Ok(())
    }

    fn call_guest_function_by_name_no_reset(
        &mut self,
        function_name: &str,
        args: Values,
        return_types: &[ValueType],
    ) -> Result<Values> {
        self.check_ready()?;

        #[cfg(async_driver)]
        let drive_depth = self.vm.drive_depth();
        #[cfg(not(async_driver))]
        let drive_depth = 0;

        // ===== KILL() TIMING POINT 1 =====
        // Cancellation set before this reset is ignored for this call.
        // Cancellation during request preparation must reach the VM.
        // A call inside a drive keeps the drive's cancellation. It fails before it posts its
        // request, so the sandbox stays ready.
        if drive_depth == 0 {
            self.vm.clear_cancel();
        } else if self.vm.is_cancelled() {
            return Err(HyperlightError::ExecutionCanceledByHost());
        }

        // The guest must consume a staged batch before a new request can lead the queue.
        #[cfg(async_driver)]
        if self.session.progress_pending {
            self.run_progress_turn()?;
        }

        let result = self.with_guest_execution(|sbox| {
            let call = FunctionCall::new(
                function_name.to_string(),
                args,
                FunctionCallType::Guest,
                return_types,
            );

            let cid = sbox.allocate_guest_cid()?;
            sbox.publish_guest_call(Message::Request(cid, call))?;
            let mut sync_reply = SyncReply::new(cid);

            sbox.dispatch_turn(Some(&mut sync_reply))?;

            // Drain through halt even if a wait already delivered the result.
            sbox.session
                .dispatch(
                    &mut sbox.mem_mgr,
                    &sbox.host_funcs,
                    DispatchExit::Halt,
                    Some(&mut sync_reply),
                )
                .map_err(dispatch_halt_error::<DispatchGuestCallError>)?;

            Ok(sync_reply.into_result()?)
        })?;

        check_guest_result(result)
    }

    /// Flush the outbox and host records, let the guest run its calls and ready tasks, then drain
    /// G2H.
    ///
    /// The guest reposts every H2G buffer each turn. A fresh turn that writes nothing while
    /// messages or records wait breaks that contract and poisons. A replay follows a batch the
    /// guest never read. A fresh turn that writes nothing to a guest without ready tasks skips
    /// the entry, so the cached snapshot stays valid.
    #[cfg(async_driver)]
    fn run_progress_turn(&mut self) -> Result<()> {
        self.check_ready()?;

        self.with_guest_execution(|sbox| {
            let replay = sbox.session.progress_pending;
            let flush = sbox.session.flush(&mut sbox.mem_mgr)?;

            if flush == FlushOutcome::Stalled && !replay {
                let error = "Guest did not repost its H2G buffers".to_string();
                return Err(HyperlightError::TransportError(error).into());
            }

            let guest_rdy = sbox.session.guest_status.contains(StatusFlags::READY);

            // The guest would find no messages and no ready tasks.
            if flush == FlushOutcome::Empty && !replay && !guest_rdy {
                return Ok(());
            }

            sbox.snapshot = None;
            sbox.session.progress_pending = true;
            sbox.dispatch_turn(None)?;
            sbox.session.progress_pending = false;

            sbox.session
                .dispatch(
                    &mut sbox.mem_mgr,
                    &sbox.host_funcs,
                    DispatchExit::Halt,
                    None,
                )
                .map_err(dispatch_halt_error::<DispatchGuestCallError>)?;

            Ok(())
        })
    }

    /// Run `op`, which enters the guest. Then clear partial abort bytes, and poison the sandbox
    /// on a poisoning error. Callers clear cancellation outside a drive, so a drive's turns and
    /// calls share one scope.
    fn with_guest_execution<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> std::result::Result<T, GuestExecutionError>,
    ) -> Result<T> {
        let result = op(self);
        self.mem_mgr.abort_buffer.clear();

        result.map_err(|failure| {
            if failure.poison {
                self.poison();
            }

            failure.error
        })
    }

    /// A progress turn that fails before guest entry stays pending for a later turn. A sync call
    /// that fails there poisons the sandbox, because its request stays on H2G with no caller.
    #[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
    fn dispatch_turn(
        &mut self,
        sync_reply: Option<&mut SyncReply>,
    ) -> std::result::Result<(), GuestExecutionError> {
        let mut ctx = GuestDispatchContext::new();

        self.vm
            .dispatch_call_from_host(&mut ctx, &mut self.mem_mgr)
            .and_then(|exit| self.resume_until_halt(&mut ctx, exit, sync_reply))
            .map_err(|error| GuestExecutionError {
                error: error.promote(),
                poison: ctx.entered || !self.session.progress_pending,
            })
    }

    /// Serve each wait in the same dispatch, including during initialization.
    fn resume_until_halt<E>(
        &mut self,
        ctx: &mut GuestDispatchContext,
        mut exit: DispatchExit,
        sync_reply: Option<&mut SyncReply>,
    ) -> std::result::Result<(), E>
    where
        E: From<RunVmError> + From<DispatchError>,
    {
        let mut sync_reply = sync_reply;

        while exit == DispatchExit::Wait {
            self.session.dispatch(
                &mut self.mem_mgr,
                &self.host_funcs,
                DispatchExit::Wait,
                sync_reply.as_deref_mut(),
            )?;
            exit = self.vm.resume(ctx, &mut self.mem_mgr)?;
        }

        Ok(())
    }

    /// Returns a handle for interrupting guest execution.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # use std::thread;
    /// # use std::time::Duration;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// // Get interrupt handle before starting long-running operation
    /// let interrupt_handle = sandbox.interrupt_handle();
    ///
    /// // Spawn thread to interrupt after timeout
    /// let handle_clone = interrupt_handle.clone();
    /// thread::spawn(move || {
    ///     thread::sleep(Duration::from_secs(5));
    ///     handle_clone.kill();
    /// });
    ///
    /// // This call may be interrupted by the spawned thread
    /// let result = sandbox.call_guest_function_by_name::<i32>("LongRunningFunction", ());
    /// # Ok(())
    /// # }
    /// ```
    pub fn interrupt_handle(&self) -> Arc<dyn InterruptHandle> {
        self.vm.interrupt_handle()
    }

    /// Generate a crash dump of the current state of the VM underlying this sandbox.
    ///
    /// Creates an ELF core dump file that can be used for debugging. The dump
    /// captures the current state of the sandbox including registers, memory regions,
    /// and other execution context.
    ///
    /// The location of the core dump file is determined by the `HYPERLIGHT_CORE_DUMP_DIR`
    /// environment variable. If not set, it defaults to the system's temporary directory.
    ///
    /// This is only available when the `crashdump` feature is enabled and then only if the sandbox
    /// is also configured to allow core dumps (which is the default behavior).
    ///
    /// This can be useful for generating a crash dump from gdb when trying to debug issues in the
    /// guest that dont cause crashes (e.g. a guest function that does not return)
    ///
    /// # Examples
    ///
    /// Attach to your running process with gdb and call this function:
    ///
    /// ```shell
    /// sudo gdb -p <pid_of_your_process>
    /// (gdb) info threads
    /// # find the thread that is running the guest function you want to debug
    /// (gdb) thread <thread_number>
    /// # switch to the frame where you have access to your Sandbox instance
    /// (gdb) backtrace
    /// (gdb) frame <frame_number>
    /// # get the pointer to your Sandbox instance
    /// # Get the sandbox pointer
    /// (gdb) print sandbox
    /// # Call the crashdump function
    /// call sandbox.generate_crashdump()
    /// ```
    /// The crashdump should be available in crash dump directory (see `HYPERLIGHT_CORE_DUMP_DIR` env var).
    ///
    #[cfg(crashdump)]
    #[instrument(err(Debug), skip_all, parent = Span::current())]
    pub fn generate_crashdump(&mut self) -> Result<()> {
        crate::hypervisor::crashdump::generate_crashdump(&self.vm, &mut self.mem_mgr, None)
    }

    /// Generate a crash dump of the current state of the VM, writing to `dir`.
    ///
    /// Like [`generate_crashdump`](Self::generate_crashdump), but the core dump
    /// file is placed in `dir` instead of consulting the `HYPERLIGHT_CORE_DUMP_DIR`
    /// environment variable.  This avoids the need for callers to use
    /// `unsafe { std::env::set_var(...) }`.
    #[cfg(crashdump)]
    #[instrument(err(Debug), skip_all, parent = Span::current())]
    pub fn generate_crashdump_to_dir(&mut self, dir: impl Into<PathBuf>) -> Result<()> {
        crate::hypervisor::crashdump::generate_crashdump(
            &self.vm,
            &mut self.mem_mgr,
            Some(dir.into()),
        )
    }

    /// Returns whether the sandbox is poisoned.
    ///
    /// Use [`status()`](Self::status) to distinguish every lifecycle state.
    ///
    /// ## Causes of Poisoning
    ///
    /// The sandbox becomes poisoned when guest execution is interrupted:
    /// - **Panics/Aborts** - Guest code panics or calls `abort()`
    /// - **Invalid Memory Access** - Read/write/execute violations  
    /// - **Stack Overflow** - Guest exhausts stack space
    /// - **Heap Exhaustion** - Guest runs out of heap memory
    /// - **Forced Termination** - [`InterruptHandle::kill()`] called during execution
    ///
    /// ## Recovery
    ///
    /// To clear the poison state, use [`restore()`](Self::restore) with a snapshot
    /// that was taken before the sandbox became poisoned.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    ///
    /// if sandbox.status().is_poisoned() {
    ///     println!("Sandbox is poisoned");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[deprecated(since = "0.17.0", note = "use status().is_poisoned()")]
    pub fn poisoned(&self) -> bool {
        self.status.is_poisoned()
    }

    /// Returns the sandbox lifecycle status.
    ///
    /// * [`Ready`](SandboxStatus::Ready) permits guest operations. Snapshots also
    ///   require a sandbox configured without debugging.
    /// * [`Poisoned`](SandboxStatus::Poisoned) rejects guest operations and
    ///   snapshots. A successful [`restore()`](Self::restore) makes it ready.
    /// * [`Unrecoverable`](SandboxStatus::Unrecoverable) rejects all
    ///   operations except [`recreate()`](Self::recreate).
    pub fn status(&self) -> SandboxStatus {
        self.status
    }

    /// Returns how many bytes of scratch memory the guest has allocated
    /// since the sandbox was last restored or snapshotted.
    /// Before the first restore or snapshot, this includes allocations
    /// made during guest initialisation.
    ///
    /// Host-reserved scratch, such as the transport and exception stack,
    /// is excluded.
    ///
    /// The guest controls this value. A malicious guest can make it
    /// report less or more scratch than it actually allocated.
    ///
    /// ```no_run
    /// # use hyperlight_host::SandboxBuilder;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut sandbox = SandboxBuilder::from_file("guest.bin").build()?;
    /// let snapshot = sandbox.snapshot()?;
    /// sandbox.call::<()>("WriteSomething", ())?;
    /// println!(
    ///     "guest-reported scratch allocation: {} bytes",
    ///     sandbox.scratch_allocated_bytes()?
    /// );
    /// sandbox.restore(snapshot)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn scratch_allocated_bytes(&self) -> Result<u64> {
        self.mem_mgr.scratch_allocated_bytes()
    }
}

impl Callable for Sandbox {
    fn call<Output: ValueTuple>(
        &mut self,
        func_name: &str,
        args: impl ValueTuple,
    ) -> Result<Output> {
        self.check_ready()?;
        self.call(func_name, args)
    }
}

#[cfg(feature = "async-calls")]
impl AsyncCallable for Sandbox {
    fn call_handle(&mut self) -> Result<CallHandle> {
        self.call_handle()
    }
}

#[cfg(async_driver)]
impl BlockOn for Sandbox {
    fn run_until<T, E, F>(
        &mut self,
        work: impl FnOnce(SyncHandle<Self>) -> F,
    ) -> impl Future<Output = std::result::Result<T, E>>
    where
        F: Future<Output = std::result::Result<T, E>>,
        E: From<HyperlightError>,
    {
        self.run_until_with_self_access(work)
    }
}

impl std::fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sandbox").finish()
    }
}

/// Emit a warning for each memory-layout field in `caller` that
/// disagrees with `snapshot`. Used by [`Sandbox::from_snapshot`]
/// to surface ignored caller-supplied layout values, since those
/// fields are always taken from the snapshot.
#[allow(deprecated)]
fn warn_on_layout_override(
    caller: &crate::sandbox::SandboxConfiguration,
    snapshot: &crate::mem::layout::SandboxMemoryLayout,
) {
    let mismatches: &[(&str, u64, u64)] = &[
        (
            "scratch_size",
            caller.get_scratch_size() as u64,
            snapshot.get_scratch_size() as u64,
        ),
        (
            "g2h_queue_size",
            caller.get_g2h_queue_size() as u64,
            snapshot.get_g2h_queue_size() as u64,
        ),
        (
            "h2g_queue_size",
            caller.get_h2g_queue_size() as u64,
            snapshot.get_h2g_queue_size() as u64,
        ),
        (
            "g2h_buffer_size",
            caller.get_g2h_buffer_size() as u64,
            snapshot.get_g2h_buffer_size() as u64,
        ),
        (
            "h2g_buffer_size",
            caller.get_h2g_buffer_size() as u64,
            snapshot.get_h2g_buffer_size() as u64,
        ),
        (
            "g2h_pool_pages",
            caller.get_g2h_pool_pages() as u64,
            snapshot.get_g2h_pool_pages() as u64,
        ),
        (
            "h2g_pool_pages",
            caller.get_h2g_pool_pages() as u64,
            snapshot.get_h2g_pool_pages() as u64,
        ),
    ];
    for (name, supplied, snap) in mismatches {
        if supplied != snap {
            tracing::warn!(
                "from_snapshot ignoring caller-supplied {} ({}); using snapshot value ({})",
                name,
                supplied,
                snap
            );
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    #[cfg(async_driver)]
    use std::future::Future;
    #[cfg(async_driver)]
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    #[cfg(feature = "async-calls")]
    use std::task::Wake;
    #[cfg(async_driver)]
    use std::task::{Context, Poll, Waker};
    use std::{assert_matches, thread};

    use hyperlight_common::flatbuffer_wrappers::function_call::{FunctionCall, FunctionCallType};
    #[cfg(any(feature = "streams", feature = "async-calls"))]
    use hyperlight_common::flatbuffer_wrappers::function_types::FunctionCallResult;
    use hyperlight_common::flatbuffer_wrappers::function_types::Values;
    use hyperlight_common::flatbuffer_wrappers::guest_error::ErrorCode;
    use hyperlight_common::func::{Bytes, ValueTuple};
    #[cfg(feature = "streams")]
    use hyperlight_common::stream::{self, DEFAULT_WINDOW, Mux, Side};
    #[cfg(feature = "streams")]
    use hyperlight_common::stream::{StreamError, StreamReader};
    #[cfg(feature = "streams")]
    use hyperlight_common::transport::PendingMessage;
    use hyperlight_common::transport::{Message, StatusFlags};
    #[cfg(feature = "streams")]
    use hyperlight_common::virtq::Segments;
    use hyperlight_testing::sandbox_sizes::{
        LARGE_SCRATCH_SIZE, MEDIUM_SCRATCH_SIZE, SMALL_SCRATCH_SIZE,
    };
    use hyperlight_testing::{c_simple_guest_as_pathbuf, simple_guest_as_pathbuf};

    use super::normalize_page_table_roots;
    use crate::func::host_functions::Registerable;
    #[cfg(not(gdb))]
    use crate::hypervisor::hyperlight_vm::test_support::VmOperation;
    use crate::hypervisor::hyperlight_vm::{DispatchGuestCallError, HyperlightVmError};
    use crate::mem::memory_region::{MemoryRegion, MemoryRegionFlags, MemoryRegionType};
    use crate::mem::shared_mem::{ExclusiveSharedMemory, GuestSharedMemory, SharedMemory as _};
    use crate::sandbox::SandboxConfiguration;
    use crate::sandbox::session::{DispatchError, SyncReply};
    use crate::sandbox::snapshot::{Snapshot, SnapshotOptions};
    use crate::{
        GuestBinary, HyperlightError, MemoryResetStrategy, Result, Sandbox, SandboxBuilder,
        SandboxStatus, UninitializedSandbox,
    };

    #[test]
    fn sandbox_status_predicates() {
        assert!(SandboxStatus::Ready.is_ready());
        assert!(!SandboxStatus::Ready.is_poisoned());
        assert!(!SandboxStatus::Ready.is_unrecoverable());

        assert!(!SandboxStatus::Poisoned.is_ready());
        assert!(SandboxStatus::Poisoned.is_poisoned());
        assert!(!SandboxStatus::Poisoned.is_unrecoverable());

        assert!(!SandboxStatus::Unrecoverable.is_ready());
        assert!(!SandboxStatus::Unrecoverable.is_poisoned());
        assert!(SandboxStatus::Unrecoverable.is_unrecoverable());
    }

    fn scratch(scratch_size: usize) -> SnapshotOptions {
        SnapshotOptions::default().scratch_size(scratch_size)
    }

    fn free_scratch_page(sandbox: &Sandbox) -> (u64, usize) {
        let gpa = sandbox.mem_mgr.layout.get_transport_arena().base_addr()
            - hyperlight_common::vmem::PAGE_SIZE as u64;
        assert!(
            gpa >= sandbox.mem_mgr.first_free_scratch_gpa()
                + sandbox.mem_mgr.scratch_allocated_bytes().unwrap()
        );
        let base =
            hyperlight_common::layout::scratch_base_gpa(sandbox.mem_mgr.scratch_mem.mem_size());
        (gpa, usize::try_from(gpa - base).unwrap())
    }

    /// Exercise reader transfers without entering the guest.
    #[cfg(feature = "streams")]
    fn transfer_reader(from: &mut Mux, to: &mut Mux, reader: StreamReader<u8>) -> StreamReader<u8> {
        let result = FunctionCallResult::new(Ok(reader.into_value()));
        let pending = PendingMessage::new_result(result, 1, from).unwrap();
        let mut buffer = Vec::new();

        let encoded = pending.encode(&mut buffer).unwrap();
        let recv =
            FunctionCallResult::decode(encoded.control(), &mut Segments::default(), to).unwrap();

        pending.settle(Ok(())).unwrap();

        StreamReader::from_value(recv.into_inner().unwrap()).unwrap()
    }

    /// Read the chunks `reader` holds without waiting. Returns the bytes and whether the stream
    /// ended.
    #[cfg(feature = "streams")]
    fn read_ready(reader: &mut StreamReader<u8>) -> (Vec<u8>, bool) {
        let mut cx = Context::from_waker(Waker::noop());
        let mut bytes = Vec::new();

        loop {
            match pin!(reader.read_chunk()).poll(&mut cx) {
                Poll::Ready(Ok(Some(chunk))) => bytes.extend_from_slice(&chunk),
                Poll::Ready(Ok(None)) => return (bytes, true),
                Poll::Ready(Err(error)) => panic!("stream failed: {error}"),
                Poll::Pending => return (bytes, false),
            }
        }
    }

    #[cfg(gdb)]
    mod gdb_recovery_tests {
        use super::*;
        use crate::hypervisor::gdb::{
            DebugCommChannel, DebugMemoryView, DebugMsg, DebugResponse, VcpuStopReason,
        };
        use crate::hypervisor::hyperlight_vm::HyperlightVm;
        #[cfg(target_arch = "aarch64")]
        use crate::mem::mgr::SandboxMemoryManager;

        fn sandbox_with_debugger() -> (
            Sandbox,
            DebugCommChannel<DebugMsg, DebugResponse>,
            u64,
            Arc<Snapshot>,
        ) {
            let snapshot = {
                let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                    .build()
                    .unwrap();
                sandbox.snapshot().unwrap()
            };
            let mut config = SandboxConfiguration::default();
            config.set_guest_debug_info(crate::sandbox::config::DebugInfo { port: 0 });
            let guest = UninitializedSandbox::new(
                GuestBinary::FilePath(simple_guest_as_pathbuf()),
                Some(config),
            )
            .unwrap();
            #[cfg(target_arch = "aarch64")]
            let vectors = guest.load_info.debug_vectors;
            let (host, memory) = guest.mgr.build().unwrap();
            let (debugger, connection) = DebugCommChannel::unbounded();
            debugger.send(DebugMsg::Continue).unwrap();
            let vm = HyperlightVm::new(
                memory.shared_mem,
                memory.scratch_mem,
                memory.layout.get_pt_base_gpa(),
                memory.next_action,
                guest.stack_top_gva,
                page_size::get(),
                &guest.config,
                Some(connection),
                #[cfg(feature = "mem_profile")]
                crate::sandbox::trace::MemTraceInfo::new(guest.load_info.info).unwrap(),
            )
            .unwrap();
            #[cfg(target_arch = "aarch64")]
            let vm = {
                let mut vm = vm;
                vm.initialize_debug_vectors(vectors).unwrap();
                vm
            };

            let sandbox = Sandbox::from_uninit(guest.host_funcs, host, vm, guest.config).unwrap();
            assert!(matches!(
                debugger.try_recv().unwrap(),
                DebugResponse::InterruptHandle(_)
            ));
            let initial_stop = debugger.try_recv().unwrap();
            #[cfg(target_arch = "aarch64")]
            assert!(matches!(
                initial_stop,
                DebugResponse::VcpuStopped(VcpuStopReason::Initial)
            ));
            #[cfg(target_arch = "x86_64")]
            assert!(matches!(
                initial_stop,
                DebugResponse::VcpuStopped(VcpuStopReason::HwBp)
            ));
            assert!(matches!(
                debugger.try_recv().unwrap(),
                DebugResponse::Continue
            ));

            let bytes = std::fs::read(simple_guest_as_pathbuf()).unwrap();
            let elf = goblin::elf::Elf::parse(&bytes).unwrap();
            let entry = elf
                .syms
                .iter()
                .find(|symbol| elf.strtab.get_at(symbol.st_name) == Some("hyperlight_main"))
                .unwrap()
                .st_value
                + sandbox.mem_mgr.layout.get_guest_code_gva() as u64;
            (sandbox, debugger, entry, snapshot)
        }

        fn request(sandbox: &mut Sandbox, message: DebugMsg) -> DebugResponse {
            let memory = DebugMemoryView::new(
                &sandbox.mem_mgr,
                sandbox.vm.get_mapped_regions().cloned().collect(),
            );
            sandbox.vm.process_dbg_request(message, &memory).unwrap()
        }

        #[cfg(all(target_arch = "aarch64", target_os = "linux", any(kvm, mshv3)))]
        #[test]
        fn debugger_rejects_the_unbacked_io_page() {
            let (mut sandbox, _debugger, _, _) = sandbox_with_debugger();
            let address = hyperlight_common::layout::io_page().unwrap().1;
            let memory = DebugMemoryView::new(&sandbox.mem_mgr, Vec::new());
            let root = sandbox.vm.get_root_pt().unwrap();
            assert!(matches!(
                memory.translate_gva(address, root),
                Err(crate::hypervisor::gdb::DebugError::TranslateGva(gva)) if gva == address
            ));
            sandbox.call::<()>("NoOp", ()).unwrap();
        }

        #[test]
        fn debugging_rejects_snapshots_after_detach_and_restore() {
            let (mut sandbox, _debugger, _, snapshot) = sandbox_with_debugger();
            let assert_rejected = |sandbox: &mut Sandbox| {
                let scratch_size = sandbox.mem_mgr.layout.get_scratch_size();
                for options in [SnapshotOptions::default(), scratch(scratch_size * 2)] {
                    assert!(matches!(sandbox.snapshot_with_options(&options),
                            Err(HyperlightError::Error(message))
                                if message == "Cannot snapshot a sandbox configured for debugging"));
                    assert_eq!(sandbox.status(), SandboxStatus::Ready);
                    assert_eq!(sandbox.mem_mgr.layout.get_scratch_size(), scratch_size);
                }
            };
            assert_rejected(&mut sandbox);
            assert!(matches!(
                request(&mut sandbox, DebugMsg::DisableDebug),
                DebugResponse::DisableDebug
            ));
            sandbox.call::<()>("NoOp", ()).unwrap();
            assert_rejected(&mut sandbox);
            sandbox.restore(snapshot).unwrap();
            assert_rejected(&mut sandbox);
            sandbox.call::<()>("NoOp", ()).unwrap();
        }

        #[test]
        fn restore_rejects_breakpoints_without_poisoning() {
            let (mut sandbox, _debugger, breakpoint, snapshot) = sandbox_with_debugger();
            assert!(matches!(
                request(&mut sandbox, DebugMsg::AddSwBreakpoint(breakpoint)),
                DebugResponse::AddSwBreakpoint(true)
            ));
            assert!(sandbox.restore(snapshot.clone()).is_err());
            assert_eq!(sandbox.status(), SandboxStatus::Ready);
            assert!(matches!(
                request(&mut sandbox, DebugMsg::RemoveSwBreakpoint(breakpoint)),
                DebugResponse::RemoveSwBreakpoint(true)
            ));
            sandbox.restore(snapshot).unwrap();
            sandbox.call::<()>("NoOp", ()).unwrap();
        }

        #[test]
        #[cfg(target_arch = "aarch64")]
        fn initialized_snapshot_stops_once_before_the_first_dispatch() {
            let (sandbox, _debugger, _, snapshot) = sandbox_with_debugger();
            let manager = SandboxMemoryManager::from_snapshot(&snapshot).unwrap();
            let (mut host, memory) = manager.build().unwrap();
            host.restore_virtq(snapshot.virtq().unwrap()).unwrap();
            let (debugger, connection) = DebugCommChannel::unbounded();
            let mut vm = HyperlightVm::new(
                memory.shared_mem,
                memory.scratch_mem,
                memory.layout.get_pt_base_gpa(),
                memory.next_action,
                snapshot.stack_top_gva(),
                page_size::get(),
                &sandbox.config,
                Some(connection),
                #[cfg(feature = "mem_profile")]
                crate::sandbox::trace::MemTraceInfo::new(snapshot.load_info().info).unwrap(),
            )
            .unwrap();
            vm.apply_sregs(host.layout.get_pt_base_gpa(), snapshot.sregs().unwrap())
                .unwrap();
            let mut restored =
                Sandbox::from_uninit(sandbox.host_funcs.clone(), host, vm, sandbox.config).unwrap();

            assert!(matches!(
                debugger.try_recv().unwrap(),
                DebugResponse::InterruptHandle(_)
            ));
            assert!(debugger.try_recv().is_err());
            debugger.send(DebugMsg::Continue).unwrap();
            restored.call::<()>("NoOp", ()).unwrap();
            assert!(matches!(
                debugger.try_recv().unwrap(),
                DebugResponse::VcpuStopped(VcpuStopReason::Initial)
            ));
            assert!(matches!(
                debugger.try_recv().unwrap(),
                DebugResponse::Continue
            ));
            restored.call::<()>("NoOp", ()).unwrap();
            assert!(debugger.try_recv().is_err());
        }

        #[test]
        fn cancelled_debug_session_can_restore_with_software_breakpoints() {
            let (mut sandbox, _debugger, breakpoint, snapshot) = sandbox_with_debugger();
            let interrupt = sandbox.interrupt_handle();
            sandbox
                .register_host_function("HostNoOp", move || {
                    interrupt.kill();
                    Ok(())
                })
                .unwrap();
            assert!(matches!(
                request(&mut sandbox, DebugMsg::AddSwBreakpoint(breakpoint)),
                DebugResponse::AddSwBreakpoint(true)
            ));
            assert!(sandbox.restore(snapshot.clone()).is_err());
            assert_eq!(sandbox.status(), SandboxStatus::Ready);

            let error = sandbox.call::<()>("RoundTripHostNoOp", ()).unwrap_err();
            assert!(matches!(error, HyperlightError::ExecutionCanceledByHost()));
            assert_eq!(sandbox.status(), SandboxStatus::Poisoned);
            sandbox.restore(snapshot).unwrap();
            assert_eq!(sandbox.status(), SandboxStatus::Ready);
            sandbox.call::<()>("NoOp", ()).unwrap();
        }

        #[test]
        #[cfg(target_arch = "aarch64")]
        fn crash_detach_can_restore_after_breakpoint_mapping_is_lost() {
            let (mut sandbox, debugger, _, snapshot) = sandbox_with_debugger();
            // The guard-page backing is outside the guest allocator.
            let address = hyperlight_common::layout::scratch_transport_end_gpa();
            sandbox
                .call::<Vec<u8>>("ReadMappedBuffer", (address, 4u64, true))
                .unwrap();
            assert!(matches!(
                request(&mut sandbox, DebugMsg::AddSwBreakpoint(address)),
                DebugResponse::AddSwBreakpoint(true)
            ));

            let root = sandbox.vm.get_root_pt().unwrap();
            let registers = sandbox.vm.get_snapshot_sregs().unwrap();
            let memory = DebugMemoryView::new(&sandbox.mem_mgr, Vec::new());
            let mut table = root;
            for shift in [39, 30, 21, 12] {
                let entry_address = table + ((address >> shift) & 0x1ff) * 8;
                let mut bytes = [0; 8];
                memory.read(&mut bytes, entry_address).unwrap();
                let entry = u64::from_le_bytes(bytes);
                assert_ne!(entry & 1, 0);
                if shift == 12 || entry & 2 == 0 {
                    memory.write(&[0; 8], entry_address).unwrap();
                    break;
                }
                table = entry & 0x0000_ffff_ffff_f000;
            }
            sandbox.vm.apply_sregs(root, &registers).unwrap();
            debugger.send(DebugMsg::DisableDebug).unwrap();

            // The guest maps this address, but the hypervisor has no backing for it.
            let error = sandbox
                .call::<Vec<u8>>("ReadMappedBuffer", (0x1_0000_0000u64, 1u64, true))
                .unwrap_err();
            let stop = debugger.try_recv().unwrap_or_else(|receive_error| {
                panic!("Missing crash stop: {receive_error:?}, guest error: {error:?}")
            });
            assert!(matches!(
                stop,
                DebugResponse::VcpuStopped(VcpuStopReason::Crash)
            ));
            let response = debugger.try_recv().unwrap();
            assert!(
                matches!(response, DebugResponse::DisableDebug),
                "{response:?}"
            );
            assert_eq!(sandbox.status(), SandboxStatus::Poisoned, "{error:?}");
            sandbox.restore(snapshot).unwrap();
            assert_eq!(sandbox.status(), SandboxStatus::Ready);
            sandbox.call::<()>("NoOp", ()).unwrap();
        }
    }

    fn assert_virtq_attached(sbox: &Sandbox) {
        assert!(sbox.mem_mgr.g2h_consumer.is_some());
        assert!(sbox.mem_mgr.h2g_consumer.is_some());
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    fn assert_scratch_matches_gpa_offset(sbox: &Sandbox) {
        use crate::mem::shared_mem::GUEST_MEMORY_ALIGNMENT;
        let scratch = &sbox.mem_mgr.scratch_mem;
        let gpa = hyperlight_common::layout::scratch_base_gpa(scratch.mem_size()) as usize;
        if scratch.mem_size() >= GUEST_MEMORY_ALIGNMENT && gpa.is_multiple_of(page_size::get()) {
            assert_eq!(
                scratch.base_addr() % GUEST_MEMORY_ALIGNMENT,
                gpa % GUEST_MEMORY_ALIGNMENT
            );
        }
    }

    /// The page between the transport arena and the reserved top pages is
    /// unmapped at boot, after a resized capture, and after restoring it, so
    /// an exception stack overrun faults before it reaches the arena.
    #[test]
    fn transport_guard_page_is_unmapped() {
        use hyperlight_common::layout::{scratch_reserved_top_gva, scratch_transport_end_gva};

        fn assert_guarded(sbox: &mut Sandbox) {
            let guard = scratch_transport_end_gva();
            let mut mapped = |gva: u64| sbox.call::<bool>("CheckMapped", gva).unwrap();
            assert!(mapped(guard - hyperlight_common::vmem::PAGE_SIZE as u64));
            assert!(!mapped(guard));
            assert!(mapped(scratch_reserved_top_gva()));
        }

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        assert_guarded(&mut sbox);
        let small = sbox.snapshot_with_options(&scratch(2 << 20)).unwrap();
        assert_guarded(&mut sbox);
        sbox.restore(small).unwrap();
        assert_guarded(&mut sbox);
    }

    /// A snapshot can give its sandbox, and sandboxes restored from it, less
    /// scratch. They run guest function calls and can go back to the
    /// original size.
    #[test]
    fn snapshot_scratch_size_resizes_on_restore() {
        let page = crate::mem::layout::SandboxMemoryLayout::host_page_size();
        let small_size = (2 << 20) + page;
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        #[cfg(all(target_os = "linux", not(miri)))]
        assert_scratch_matches_gpa_offset(&sbox);
        let full = sbox.snapshot().unwrap();
        // Default options and the sandbox's own size are a plain snapshot,
        // already taken.
        let default = sbox
            .snapshot_with_options(&SnapshotOptions::default())
            .unwrap();
        assert!(Arc::ptr_eq(&default, &full));
        let same = sbox.snapshot_with_options(&scratch(8 << 20)).unwrap();
        assert!(Arc::ptr_eq(&same, &full));
        let small = sbox.snapshot_with_options(&scratch(small_size)).unwrap();
        assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), small_size);
        #[cfg(all(target_os = "linux", not(miri)))]
        assert_scratch_matches_gpa_offset(&sbox);
        assert!(Arc::ptr_eq(&sbox.snapshot().unwrap(), &small));
        assert!(matches!(
            sbox.snapshot_with_options(&scratch(4096)),
            Err(HyperlightError::MemoryRequestTooSmall(..))
        ));
        assert!(matches!(
            sbox.snapshot_with_options(&scratch(32 << 30)),
            Err(HyperlightError::MemoryRequestTooBig(..))
        ));
        let echo: String = sbox.call("Echo", "still".to_string()).unwrap();
        assert_eq!(echo, "still");
        assert!(sbox.snapshot_with_options(&scratch(4096)).is_err());
        assert!(sbox.snapshot_with_options(&scratch(32 << 30)).is_err());

        // A size with room for the transport but not the page tables fails
        // when the snapshot is built, and leaves the sandbox usable.
        let no_pt_room = sbox.mem_mgr.layout.min_scratch().next_multiple_of(page);
        assert!(matches!(
            sbox.snapshot_with_options(&scratch(no_pt_room)),
            Err(HyperlightError::MemoryRequestTooSmall(..))
        ));
        let echo: String = sbox.call("Echo", "usable".to_string()).unwrap();
        assert_eq!(echo, "usable");

        for _ in 0..3 {
            sbox.restore(small.clone()).unwrap();
            assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), small_size);
            #[cfg(all(target_os = "linux", not(miri)))]
            assert_scratch_matches_gpa_offset(&sbox);
            let echo: String = sbox.call("Echo", "hello".to_string()).unwrap();
            assert_eq!(echo, "hello");
            sbox.call::<()>("AllocAndWritePattern", 32u64 << 10)
                .unwrap();
        }
        // A snapshot of the resized sandbox keeps its size.
        let again = sbox.snapshot().unwrap();
        assert_eq!(again.layout().get_scratch_size(), small_size);

        // So does one saved to a file and loaded back.
        let dir = tempfile::tempdir().unwrap();
        let tag = crate::sandbox::snapshot::OciTag::new("small").unwrap();
        small.save(dir.path(), &tag).unwrap();
        let loaded = crate::sandbox::snapshot::Snapshot::checked_load(dir.path(), tag).unwrap();
        sbox.restore(Arc::new(loaded)).unwrap();
        assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), small_size);
        #[cfg(all(target_os = "linux", not(miri)))]
        assert_scratch_matches_gpa_offset(&sbox);
        let echo: String = sbox.call("Echo", "loaded".to_string()).unwrap();
        assert_eq!(echo, "loaded");

        sbox.restore(full).unwrap();
        assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), 8 << 20);
        #[cfg(all(target_os = "linux", not(miri)))]
        assert_scratch_matches_gpa_offset(&sbox);
        let echo: String = sbox.call("Echo", "back".to_string()).unwrap();
        assert_eq!(echo, "back");
    }

    /// A snapshot can give a sandbox more scratch than it booted with, for
    /// guest function calls that need it.
    #[test]
    fn snapshot_scratch_size_grows_on_restore() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(4 << 20)
            .build()
            .unwrap();
        let booted = sbox.snapshot().unwrap();
        // 8 MiB of heap writes need 8 MiB of copy-on-write scratch.
        assert!(sbox.call::<()>("AllocAndWritePattern", 8u64 << 20).is_err());
        sbox.restore(booted).unwrap();

        let large = sbox.snapshot_with_options(&scratch(16 << 20)).unwrap();
        assert_eq!(large.layout().get_scratch_size(), 16 << 20);
        assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), 16 << 20);
        sbox.call::<()>("AllocAndWritePattern", 8u64 << 20).unwrap();

        for _ in 0..2 {
            sbox.restore(large.clone()).unwrap();
            assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), 16 << 20);
            sbox.call::<()>("AllocAndWritePattern", 8u64 << 20).unwrap();
            let echo: String = sbox.call("Echo", "grown".to_string()).unwrap();
            assert_eq!(echo, "grown");
        }
    }

    /// A held byte chunk keeps a slot in the transport arena live, mapped
    /// through an alias page. A resize moves the scratch base but not the
    /// arena. Held bytes, their release, and slot reuse must work after
    /// snapshots taken at other scratch sizes.
    #[test]
    fn held_buffers_survive_resized_snapshots() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            // Pin the default pool sizes so 32 holds always outnumber the slots.
            .host_to_guest_pool_pages(8)
            .guest_to_host_pool_pages(12)
            .host_function("HostEchoByteChunks", |v: Vec<Bytes>| v)
            .host_function("HostNoOp", || {})
            .build()
            .unwrap();
        // Bytes differ between pages, chunks and holds, so a read from a
        // shifted or stale page fails.
        let chunks = |seed: u8| {
            let mut first: Bytes = (0..11 * 1024usize)
                .map(|i| (i ^ (i >> 8)) as u8 ^ seed)
                .collect();
            let second = first.split_off(6 * 1024);
            vec![first, second]
        };
        // Chunk boundaries follow transport buffers, so compare bytes.
        let read_back =
            |sbox: &mut Sandbox, read: &str| sbox.call::<Vec<Bytes>>(read, ()).unwrap().concat();
        let base = sbox.snapshot().unwrap();

        for (seed, hold, read, release) in [
            (
                0x00,
                "RetainGuestByteChunks",
                "ReadRetainedGuestByteChunks",
                "ReleaseGuestByteChunks",
            ),
            (
                0x40,
                "RetainHostByteChunks",
                "ReadRetainedHostByteChunks",
                "ReleaseHostByteChunks",
            ),
        ] {
            sbox.restore(base.clone()).unwrap();
            let held = chunks(seed);
            let len: i32 = sbox.call(hold, held.clone()).unwrap();
            assert_eq!(len, 11 * 1024);
            assert_eq!(read_back(&mut sbox, read), held.concat());

            // Shrink from the 8 MiB boot size, then grow from 2 MiB, with
            // the chunks held in each snapshot.
            for size in [2 << 20, 16 << 20] {
                let snapshot = sbox.snapshot_with_options(&scratch(size)).unwrap();
                // Other chunks are held at the restore, so only the snapshot
                // can bring the first ones back, and the restore must drop
                // the live ones.
                assert_eq!(sbox.call::<i32>(release, ()).unwrap(), len);
                assert_eq!(sbox.call::<i32>(hold, chunks(!seed)).unwrap(), len);
                sbox.restore(snapshot).unwrap();
                assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), size);

                // Bytes through both pools, which recycle the held slots after
                // a restore. The held chunks read from their captured copy, so
                // this traffic must not change them.
                let other = chunks(seed ^ 0x80);
                let echoed: Vec<Bytes> =
                    sbox.call("RoundTripHostByteChunks", other.clone()).unwrap();
                assert_eq!(echoed.concat(), other.concat());
                assert_eq!(read_back(&mut sbox, read), held.concat());
            }
            assert_eq!(sbox.call::<i32>(release, ()).unwrap(), len);
            // The restores dropped the swapped-in chunks, so nothing is left.
            assert!(read_back(&mut sbox, read).is_empty());

            // Hold and release more times than either pool has slots, so a
            // release that leaks its slot runs the pool dry.
            for round in 1..=32 {
                let next = chunks(seed + round);
                assert_eq!(sbox.call::<i32>(hold, next.clone()).unwrap(), len);
                assert_eq!(read_back(&mut sbox, read), next.concat());
                assert_eq!(sbox.call::<i32>(release, ()).unwrap(), len);
            }

            // After the churn the sandbox can still resize, back to 8 MiB,
            // and hold chunks there.
            let back = sbox.snapshot_with_options(&scratch(8 << 20)).unwrap();
            sbox.restore(back).unwrap();
            assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), 8 << 20);
            let last = chunks(seed + 0x21);
            assert_eq!(sbox.call::<i32>(hold, last.clone()).unwrap(), len);
            assert_eq!(read_back(&mut sbox, read), last.concat());
            assert_eq!(sbox.call::<i32>(release, ()).unwrap(), len);
        }
    }

    /// The guest's page allocator stops at the transport arena. A resized
    /// sandbox that runs out of scratch aborts once an allocation reaches the
    /// arena, with nothing handed out inside it, and a restore recovers it.
    #[test]
    fn running_out_of_scratch_stops_at_the_transport_arena() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        let small = sbox.snapshot_with_options(&scratch(2 << 20)).unwrap();
        sbox.restore(small.clone()).unwrap();
        // 4 MiB of heap writes need 4 MiB of copy-on-write scratch.
        let err = sbox
            .call::<()>("AllocAndWritePattern", 4u64 << 20)
            .unwrap_err();
        assert!(
            matches!(&err, HyperlightError::GuestAborted(code, msg)
                if *code == ErrorCode::MallocFailed as u8 && msg.contains("Out of physical memory")),
            "{err:?}"
        );
        let size = sbox.mem_mgr.scratch_mem.mem_size();
        let offset = size - hyperlight_common::layout::SCRATCH_TOP_ALLOCATOR_OFFSET as usize;
        let allocator = sbox.mem_mgr.scratch_mem.read::<u64>(offset).unwrap();
        let arena = sbox.mem_mgr.layout.get_transport_arena();
        // The failed allocation moved the pointer past the arena base. The
        // limit is the arena, and nothing was handed out inside it.
        assert!(allocator > arena.base_addr(), "{allocator:#x}");
        assert!(allocator < arena.base_addr() + 0x4000, "{allocator:#x}");

        sbox.restore(small).unwrap();
        let echo: String = sbox.call("Echo", "recovered".to_string()).unwrap();
        assert_eq!(echo, "recovered");
    }

    /// The scratch a guest has allocated covers every page it wrote, grows
    /// as it writes more, and starts again from zero at a snapshot and at a
    /// restore.
    #[test]
    fn scratch_allocated_bytes_counts_written_pages() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(16 << 20)
            .build()
            .unwrap();
        let snapshot = sbox.snapshot().unwrap();
        assert_eq!(sbox.scratch_allocated_bytes().unwrap(), 0);

        sbox.call::<()>("AllocAndWritePattern", 1u64 << 20).unwrap();
        let one = sbox.scratch_allocated_bytes().unwrap();
        assert!(one >= 1 << 20, "{one}");
        // The new pattern is built before the old one is dropped.
        sbox.call::<()>("AllocAndWritePattern", 2u64 << 20).unwrap();
        let three = sbox.scratch_allocated_bytes().unwrap();
        assert!(three >= 3 << 20, "{three}");

        sbox.restore(snapshot).unwrap();
        assert_eq!(sbox.scratch_allocated_bytes().unwrap(), 0);
        sbox.call::<()>("AllocAndWritePattern", 1u64 << 20).unwrap();
        assert_eq!(sbox.scratch_allocated_bytes().unwrap(), one);
        sbox.snapshot().unwrap();
        assert_eq!(sbox.scratch_allocated_bytes().unwrap(), 0);
    }

    /// A resized capture installs like any capture. The sandbox keeps its
    /// state, folds mapped regions into the snapshot, and caches it.
    #[test]
    fn resized_capture_installs_the_snapshot() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        sbox.call::<i32>("AddToStatic", 42i32).unwrap();
        let map_mem = allocate_guest_memory();
        let guest_base = 0x200000000_u64;
        let region = region_for_memory(&map_mem, guest_base as usize, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` outlives the mapping, which the capture removes.
        unsafe { sbox.map_region(&region).unwrap() };
        let len = hyperlight_common::vmem::PAGE_SIZE as u64;
        let mapped = sbox
            .call::<Vec<u8>>("ReadMappedBuffer", (guest_base, len, true))
            .unwrap();

        let small = sbox.snapshot_with_options(&scratch(2 << 20)).unwrap();

        assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), 2 << 20);
        assert_eq!(sbox.vm.get_mapped_regions().count(), 0);
        assert!(Arc::ptr_eq(&sbox.snapshot().unwrap(), &small));
        assert_virtq_attached(&sbox);
        assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 42);
        let read = sbox
            .call::<Vec<u8>>("ReadMappedBuffer", (guest_base, len, false))
            .unwrap();
        assert_eq!(read, mapped);
    }

    /// The guest applies host requests on its next entry. A resized capture
    /// before that entry carries them to the new scratch.
    #[test]
    fn resized_capture_keeps_pending_guest_requests() {
        use hyperlight_common::layout::{
            SCRATCH_TOP_GUEST_LOG_LEVEL_OFFSET, SCRATCH_TOP_LIBC_RNG_SEED_OFFSET,
        };

        fn requests(sbox: &Sandbox) -> [u64; 2] {
            let scratch = &sbox.mem_mgr.scratch_mem;
            [
                SCRATCH_TOP_LIBC_RNG_SEED_OFFSET,
                SCRATCH_TOP_GUEST_LOG_LEVEL_OFFSET,
            ]
            .map(|offset| {
                scratch
                    .read::<u64>(scratch.mem_size() - offset as usize)
                    .unwrap()
            })
        }

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        let snapshot = sbox.snapshot().unwrap();
        sbox.restore(snapshot).unwrap();
        sbox.log_level(tracing_core::LevelFilter::INFO).unwrap();
        let pending = requests(&sbox);
        assert!(pending.iter().all(|&request| request != 0));

        sbox.snapshot_with_options(&scratch(2 << 20)).unwrap();

        assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), 2 << 20);
        assert_eq!(requests(&sbox), pending);
    }

    /// The capture after a resized one builds on it. Without guest progress
    /// it shares every layer.
    #[test]
    #[cfg(not(unshared_snapshot_mem))]
    fn capture_after_resized_capture_reuses_its_layers() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        let small = sbox.snapshot_with_options(&scratch(2 << 20)).unwrap();
        let map_mem = allocate_guest_memory();
        let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` outlives the mapping, which the capture removes.
        unsafe { sbox.map_region(&region).unwrap() };

        let next = sbox.snapshot().unwrap();

        assert!(!Arc::ptr_eq(&small, &next));
        assert_eq!(next.layout().get_scratch_size(), 2 << 20);
        let small_layers = small.snapshot_memory().layers();
        let next_layers = next.snapshot_memory().layers();
        assert_eq!(next_layers.len(), small_layers.len());
        for layer in next_layers.iter() {
            assert!(small_layers.iter().any(|kept| Arc::ptr_eq(kept, layer)));
        }
    }

    /// Snapshots of different scratch sizes form one tree. Each restores its
    /// own state and scratch size, including after a save and load.
    #[test]
    fn snapshots_of_different_scratch_sizes_restore_their_state() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(4 << 20)
            .build()
            .unwrap();
        sbox.call::<i32>("AddToStatic", 1i32).unwrap();
        let grown = sbox.snapshot_with_options(&scratch(8 << 20)).unwrap();
        sbox.call::<i32>("AddToStatic", 2i32).unwrap();
        let shrunk = sbox.snapshot_with_options(&scratch(2 << 20)).unwrap();
        sbox.call::<i32>("AddToStatic", 3i32).unwrap();
        let unchanged = sbox.snapshot().unwrap();

        sbox.restore(grown.clone()).unwrap();
        sbox.call::<i32>("AddToStatic", 10i32).unwrap();
        let branch = sbox.snapshot_with_options(&scratch(4 << 20)).unwrap();

        for (snapshot, size, value) in [
            (&grown, 8 << 20, 1),
            (&shrunk, 2 << 20, 3),
            (&unchanged, 2 << 20, 6),
            (&branch, 4 << 20, 11),
        ] {
            sbox.restore(snapshot.clone()).unwrap();
            assert_eq!(sbox.mem_mgr.scratch_mem.mem_size(), size);
            assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), value);
        }

        let dir = tempfile::tempdir().unwrap();
        let tag = crate::sandbox::snapshot::OciTag::new("branch").unwrap();
        branch.save(dir.path(), &tag).unwrap();
        let loaded = crate::sandbox::snapshot::Snapshot::checked_load(dir.path(), tag).unwrap();
        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        target.restore(Arc::new(loaded)).unwrap();
        assert_eq!(target.mem_mgr.scratch_mem.mem_size(), 4 << 20);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 11);
    }

    /// A closed session rejects calls without waiting for the sandbox driver.
    #[cfg(all(feature = "async-calls", not(gdb)))]
    fn assert_handle_closed(handle: &crate::CallHandle) {
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let mut cx = Context::from_waker(Waker::noop());
        let call = handle.call::<()>("NoOp", ());

        assert_matches!(pin!(call).poll(&mut cx), Poll::Ready(Err(_)));
    }

    #[test]
    #[cfg(not(gdb))]
    fn resized_capture_scratch_mapping_failure_is_unrecoverable() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();
        #[cfg(feature = "async-calls")]
        let calls = sandbox.call_handle().unwrap();
        let fault_plan = sandbox
            .vm
            .inject_vm_faults([VmOperation::Map(MemoryRegionType::Scratch)]);

        let error = sandbox
            .snapshot_with_options(&scratch(2 << 20))
            .err()
            .unwrap();

        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(fault_plan.is_consumed());
        assert_eq!(sandbox.status(), SandboxStatus::Unrecoverable);
        #[cfg(feature = "async-calls")]
        assert_handle_closed(&calls);
    }

    #[test]
    fn poison() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sbox.snapshot().unwrap();

        // poison on purpose
        let res = sbox
            .call::<()>("guest_panic", "hello".to_string())
            .unwrap_err();
        assert!(
            matches!(res, HyperlightError::GuestAborted(code, context) if code == ErrorCode::UnknownError as u8 && context.contains("hello"))
        );
        assert!(sbox.status().is_poisoned());

        // guest calls should fail when poisoned
        let res = sbox
            .call::<()>("guest_panic", "hello2".to_string())
            .unwrap_err();
        assert!(matches!(res, HyperlightError::PoisonedSandbox));

        // snapshot should fail when poisoned
        if let Err(e) = sbox.snapshot() {
            assert!(sbox.status().is_poisoned());
            assert!(matches!(e, HyperlightError::PoisonedSandbox));
        } else {
            panic!("Snapshot should fail");
        }

        // map_region should fail when poisoned
        {
            let map_mem = allocate_guest_memory();
            let guest_base = 0x0;
            let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);
            let res = unsafe { sbox.map_region(&region) }.unwrap_err();
            assert!(matches!(res, HyperlightError::PoisonedSandbox));
        }

        // map_file_cow should fail when poisoned
        {
            let temp_file = std::env::temp_dir().join("test_poison_map_file.bin");
            let res = sbox.map_file_cow(&temp_file, 0x0).unwrap_err();
            assert!(matches!(res, HyperlightError::PoisonedSandbox));
            std::fs::remove_file(&temp_file).ok(); // Clean up
        }

        // call_guest_function_by_name (deprecated) should fail when poisoned
        #[allow(deprecated)]
        let res = sbox
            .call_guest_function_by_name::<String>("Echo", "test".to_string())
            .unwrap_err();
        assert!(matches!(res, HyperlightError::PoisonedSandbox));

        // restore to non-poisoned snapshot should work and clear poison
        sbox.restore(snapshot.clone()).unwrap();
        assert_eq!(sbox.status(), SandboxStatus::Ready);

        // guest calls should work again after restore
        let res = sbox.call::<String>("Echo", "hello2".to_string()).unwrap();
        assert_eq!(res, "hello2".to_string());
        assert_eq!(sbox.status(), SandboxStatus::Ready);

        // re-poison on purpose
        let res = sbox
            .call::<()>("guest_panic", "hello".to_string())
            .unwrap_err();
        assert!(
            matches!(res, HyperlightError::GuestAborted(code, context) if code == ErrorCode::UnknownError as u8 && context.contains("hello"))
        );
        assert!(sbox.status().is_poisoned());

        // restore to non-poisoned snapshot should work again
        sbox.restore(snapshot.clone()).unwrap();
        assert_eq!(sbox.status(), SandboxStatus::Ready);

        // guest calls should work again
        let res = sbox.call::<String>("Echo", "hello3".to_string()).unwrap();
        assert_eq!(res, "hello3".to_string());
        assert_eq!(sbox.status(), SandboxStatus::Ready);

        // snapshot should work again
        let _ = sbox.snapshot().unwrap();
    }

    /// Make sure transport buffers are reclaimed after host call failures.
    #[test]
    fn host_func_error() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = SandboxBuilder::from_file(path)
            .host_function("HostError", || -> Result<()> {
                Err(HyperlightError::Error("hi".to_string()))
            })
            .build()
            .unwrap();

        // Repeated calls exhaust the transport if buffers leak.
        for _ in 0..1000 {
            let result = sandbox
                .call::<i64>(
                    "CallGivenParamlessHostFuncThatReturnsI64",
                    "HostError".to_string(),
                )
                .unwrap_err();

            assert!(
                matches!(result, HyperlightError::GuestError(code, msg) if code == ErrorCode::HostFunctionError && msg == "hi"),
            );
        }
    }

    #[test]
    fn mismatched_host_return_is_a_guest_error() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = SandboxBuilder::from_file(path)
            .host_function("HostI32", || -> Result<i32> { Ok(1) })
            .build()
            .unwrap();

        let result = sandbox
            .call::<i64>(
                "CallGivenParamlessHostFuncThatReturnsI64",
                "HostI32".to_string(),
            )
            .unwrap_err();

        assert_matches!(
            result,
            HyperlightError::GuestError(ErrorCode::GuestError, msg)
                if msg.starts_with("G2H: host return value type mismatch")
        );
    }

    #[test]
    fn call_host_func_expect_error() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = SandboxBuilder::from_file(path).build().unwrap();
        sandbox
            .call::<()>("CallHostExpectError", "SomeUnknownHostFunc".to_string())
            .unwrap();
    }

    /// Make sure transport buffers are reclaimed after guest calls.
    #[test]
    fn transport_buffers_are_reclaimed() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = SandboxBuilder::from_file(path)
            .host_function("HostAdd", |a: i32, b: i32| a + b)
            .build()
            .unwrap();

        // will exhaust io if leaky. Tests both success and error paths
        for _ in 0..1000 {
            let result = sandbox.call::<i32>("Add", (5i32, 10i32)).unwrap();
            assert_eq!(result, 15);
            let result = sandbox.call::<i32>("AddToStaticAndFail", ()).unwrap_err();
            assert!(
                matches!(result, HyperlightError::GuestError (code, msg ) if code == ErrorCode::GuestError && msg == "Crash on purpose")
            );
        }
    }

    /// Tests that call_guest_function_by_name restores the state correctly
    #[test]
    fn test_call_guest_function_by_name() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let snapshot = sbox.snapshot().unwrap();

        let _ = sbox.call::<i32>("AddToStatic", 5i32).unwrap();
        let res: i32 = sbox.call("GetStatic", ()).unwrap();
        assert_eq!(res, 5);

        sbox.restore(snapshot).unwrap();
        #[allow(deprecated)]
        let _ = sbox
            .call_guest_function_by_name::<i32>("AddToStatic", 5i32)
            .unwrap();
        #[allow(deprecated)]
        let res: i32 = sbox.call_guest_function_by_name("GetStatic", ()).unwrap();
        assert_eq!(res, 0);
    }

    // Checks that 1,000 calls work with constrained guest memory.
    // This catches guest stack reset and heap leaks.
    #[test]
    fn test_with_small_scratch() {
        // Leave room for runtime allocations and eagerly copied page tables.
        let scratch_size = {
            let defaults = SandboxConfiguration::default();
            let layout = crate::mem::layout::SandboxMemoryLayout::new(defaults, 0).unwrap();
            layout.min_scratch().next_multiple_of(page_size::get())
        } + 0x40000;

        let mut sbox1 = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(scratch_size)
            .build()
            .unwrap();

        for _ in 0..1000 {
            sbox1.call::<String>("Echo", "hello".to_string()).unwrap();
        }

        let mut sbox2 = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(scratch_size)
            .build()
            .unwrap();

        for i in 0..1000 {
            sbox2
                .call::<i32>(
                    "PrintUsingPrintf",
                    format!("Hello World {}\n", i).to_string(),
                )
                .unwrap();
        }
    }

    /// Tests that evolving from Sandbox to Sandbox creates a new state
    /// and restoring a snapshot from before evolving restores the previous state
    #[test]
    fn snapshot_evolve_restore_handles_state_correctly() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let snapshot = sbox.snapshot().unwrap();

        let _ = sbox.call::<i32>("AddToStatic", 5i32).unwrap();

        let res: i32 = sbox.call("GetStatic", ()).unwrap();
        assert_eq!(res, 5);

        sbox.restore(snapshot).unwrap();
        let res: i32 = sbox.call("GetStatic", ()).unwrap();
        assert_eq!(res, 0);
    }

    #[test]
    fn memory_reset_strategy_controls_restores() {
        use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

        let supports_discard = match get_available_hypervisor().unwrap() {
            #[cfg(kvm)]
            HypervisorType::Kvm => true,
            #[cfg(mshv3)]
            HypervisorType::Mshv => false,
            #[cfg(target_os = "windows")]
            HypervisorType::Whp => true,
            #[cfg(hvf)]
            HypervisorType::Hvf => false,
        };
        for strategy in [
            MemoryResetStrategy::PlatformDefault,
            MemoryResetStrategy::ZeroInPlace,
            MemoryResetStrategy::Discard,
        ] {
            let result = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .scratch_size(2 << 20)
                .memory_reset_strategy(strategy)
                .build();
            if strategy == MemoryResetStrategy::Discard && !supports_discard {
                assert!(matches!(
                    result,
                    Err(HyperlightError::UnsupportedMemoryResetStrategy {
                        strategy: MemoryResetStrategy::Discard,
                    })
                ));
                let snapshot = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                    .build()
                    .unwrap()
                    .snapshot()
                    .unwrap();
                assert!(matches!(
                    SandboxBuilder::from_snapshot(snapshot)
                        .memory_reset_strategy(strategy)
                        .build(),
                    Err(HyperlightError::UnsupportedMemoryResetStrategy {
                        strategy: MemoryResetStrategy::Discard,
                    })
                ));
                continue;
            }
            let mut sandbox = result.unwrap();
            let snapshot = sandbox.snapshot().unwrap();
            let base = sandbox.mem_mgr.scratch_mem.base_addr();
            let (gpa, offset) = free_scratch_page(&sandbox);
            sandbox.mem_mgr.scratch_mem.write(offset, u64::MAX).unwrap();
            assert_eq!(
                sandbox
                    .call::<Vec<u8>>("ReadMappedBuffer", (gpa, 8u64, true))
                    .unwrap(),
                [0xff; 8]
            );

            sandbox.restore(snapshot).unwrap();

            let replaces =
                cfg!(target_os = "windows") && strategy != MemoryResetStrategy::ZeroInPlace;
            assert_eq!(sandbox.mem_mgr.scratch_mem.base_addr() != base, replaces);
            assert_eq!(
                sandbox
                    .call::<Vec<u8>>("ReadMappedBuffer", (gpa, 8u64, true))
                    .unwrap(),
                [0; 8]
            );
        }
    }

    #[test]
    #[cfg(kvm)]
    fn locked_scratch_preserves_default_reset_fallback() {
        use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};
        use crate::mem::shared_mem::SharedMemoryError;

        if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
            return;
        }
        for strategy in [
            MemoryResetStrategy::PlatformDefault,
            MemoryResetStrategy::Discard,
        ] {
            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .scratch_size(2 << 20)
                .memory_reset_strategy(strategy)
                .build()
                .unwrap();
            let snapshot = sandbox.snapshot().unwrap();
            let (gpa, offset) = free_scratch_page(&sandbox);
            sandbox.mem_mgr.scratch_mem.write(offset, u64::MAX).unwrap();
            let address = (sandbox.mem_mgr.scratch_mem.base_addr() + offset) as *const libc::c_void;
            let length = page_size::get();
            // SAFETY: The page lies within the sandbox's live scratch allocation.
            if unsafe { libc::mlock(address, length) } != 0 {
                let error = std::io::Error::last_os_error();
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM | libc::ENOMEM | libc::EAGAIN)
                ) {
                    tracing::warn!(%error, "Skipping locked scratch test: mlock unavailable");
                    return;
                }
                panic!("mlock failed: {error}");
            }

            let result = sandbox.restore(snapshot);
            // SAFETY: Equal-size KVM resets keep this scratch allocation mapped.
            assert_eq!(unsafe { libc::munlock(address, length) }, 0);

            if strategy == MemoryResetStrategy::Discard {
                assert!(matches!(
                    result,
                    Err(HyperlightError::SharedMemory(SharedMemoryError::MadviseFailed(error)))
                        if error.raw_os_error() == Some(libc::EINVAL)
                ));
                assert_eq!(sandbox.status(), SandboxStatus::Unrecoverable);
            } else {
                result.unwrap();
                assert_eq!(sandbox.status(), SandboxStatus::Ready);
                assert_eq!(
                    sandbox
                        .call::<Vec<u8>>("ReadMappedBuffer", (gpa, 8u64, true))
                        .unwrap(),
                    [0; 8]
                );
                assert_eq!(sandbox.mem_mgr.scratch_mem.read::<u64>(offset).unwrap(), 0);
            }
        }
    }

    #[test]
    fn snapshots_cache_until_guest_state_changes() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let initial = sandbox.snapshot().unwrap();

        sandbox.restore(initial.clone()).unwrap();
        assert!(Arc::ptr_eq(&initial, &sandbox.snapshot().unwrap()));

        sandbox.call::<i32>("AddToStatic", 5i32).unwrap();

        let first = sandbox.snapshot().unwrap();
        assert!(!Arc::ptr_eq(&initial, &first));

        let cached = sandbox.snapshot().unwrap();
        assert!(Arc::ptr_eq(&first, &cached));

        sandbox.call::<i32>("AddToStatic", 5i32).unwrap();

        let next = sandbox.snapshot().unwrap();
        assert!(!Arc::ptr_eq(&first, &next));
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 10);
    }

    /// Cached capture must leave the reader held by the guest intact.
    #[cfg(feature = "streams")]
    #[test]
    fn cached_snapshots_reject_sent_readers() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();

        sandbox.snapshot().unwrap();
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let (reader, mut writer) = stream::new();

        let reader = transfer_reader(&mut sandbox.session.mux, &mut guest, reader);
        let generation = sandbox.mem_mgr.snapshot_count;

        let error = sandbox.snapshot().err().unwrap();

        assert_matches!(&error, HyperlightError::StreamsActive);

        assert!(!error.is_poison_error());
        assert_matches!(sandbox.status(), SandboxStatus::Ready);

        assert_eq!(sandbox.mem_mgr.snapshot_count, generation);

        assert!(sandbox.snapshot.is_some());
        assert_eq!(sandbox.mem_mgr.layout.get_scratch_size(), 8 << 20);

        let mut reader = transfer_reader(&mut guest, &mut sandbox.session.mux, reader);
        let mut cx = Context::from_waker(Waker::noop());

        let mut bt = [0];
        assert_matches!(pin!(writer.write(b"x")).poll(&mut cx), Poll::Ready(Ok(1)));
        assert_matches!(pin!(reader.read(&mut bt)).poll(&mut cx), Poll::Ready(Ok(1)));

        assert_eq!(&bt, b"x");
        sandbox.snapshot().unwrap();
    }

    /// A dirty resize must reject incoming streams before entering the guest.
    #[cfg(feature = "streams")]
    #[test]
    fn dirty_resized_snapshots_reject_received_readers() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .scratch_size(8 << 20)
            .build()
            .unwrap();

        sandbox.snapshot().unwrap();
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);
        let (reader, mut writer) = stream::new();
        let reader = transfer_reader(&mut guest, &mut sandbox.session.mux, reader);

        sandbox.call::<i32>("AddToStatic", 1i32).unwrap();
        let generation = sandbox.mem_mgr.snapshot_count;

        let error = sandbox
            .snapshot_with_options(&scratch(4 << 20))
            .err()
            .unwrap();

        assert_matches!(&error, HyperlightError::StreamsActive);

        assert!(!error.is_poison_error());
        assert_matches!(sandbox.status(), SandboxStatus::Ready);

        assert_eq!(sandbox.mem_mgr.snapshot_count, generation);

        assert!(sandbox.snapshot.is_none());
        assert_eq!(sandbox.mem_mgr.layout.get_scratch_size(), 8 << 20);

        let mut reader = transfer_reader(&mut sandbox.session.mux, &mut guest, reader);
        let mut cx = Context::from_waker(Waker::noop());

        let mut bt = [0];
        assert_matches!(pin!(writer.write(b"x")).poll(&mut cx), Poll::Ready(Ok(1)));
        assert_matches!(pin!(reader.read(&mut bt)).poll(&mut cx), Poll::Ready(Ok(1)));

        assert_eq!(&bt, b"x");
        sandbox.snapshot().unwrap();
    }

    /// A local task blocks capture even when the host has no streams.
    #[test]
    fn snapshots_reject_guest_tasks() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .guest_log_level(tracing_core::LevelFilter::OFF)
            .build()
            .unwrap();

        sandbox.call::<()>("StartLocalTask", ()).unwrap();
        sandbox.call::<()>("NoOp", ()).unwrap();

        // Two results, one activity change.
        let consumer = sandbox.mem_mgr.g2h_consumer.as_ref().unwrap();
        assert_eq!(consumer.used_cursor().head(), 3);
        assert!(!sandbox.session.mux.has_live_streams());
        assert_eq!(sandbox.session.guest_status, StatusFlags::ACTIVE);

        let error = sandbox.snapshot().err().unwrap();

        assert_matches!(&error, HyperlightError::StreamsActive);

        assert!(!error.is_poison_error());
        assert_matches!(sandbox.status(), SandboxStatus::Ready);

        sandbox.call::<()>("StopLocalTask", ()).unwrap();

        assert_eq!(sandbox.session.guest_status, StatusFlags::empty());
        sandbox.snapshot().unwrap();
    }

    /// A running async host call blocks capture, since the guest still awaits its result.
    #[cfg(feature = "async-calls")]
    #[test]
    fn snapshots_reject_running_host_calls() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox
            .session
            .host_calls
            .insert(1, Box::pin(std::future::pending()));

        let error = sandbox.snapshot().err().unwrap();

        assert_matches!(&error, HyperlightError::StreamsActive);

        assert!(!error.is_poison_error());
        assert_matches!(sandbox.status(), SandboxStatus::Ready);

        sandbox.session = Default::default();
        sandbox.snapshot().unwrap();
    }

    /// A host call result waiting for H2G buffers blocks capture until the guest receives it.
    #[cfg(feature = "async-calls")]
    #[test]
    fn snapshots_reject_waiting_host_results() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let result = FunctionCallResult::new(Ok(Values::new()));
        sandbox
            .session
            .outbox
            .push_back(Message::Response(1, result));

        let error = sandbox.snapshot().err().unwrap();

        assert_matches!(&error, HyperlightError::StreamsActive);

        assert!(!error.is_poison_error());
        assert_matches!(sandbox.status(), SandboxStatus::Ready);

        sandbox.session.outbox.clear();
        sandbox.snapshot().unwrap();
    }

    /// Real guests repost every H2G buffer each turn, so the test takes the posted buffers itself.
    #[cfg(feature = "async-calls")]
    #[test]
    fn a_progress_turn_without_posted_h2g_buffers_poisons() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let consumer = sandbox.mem_mgr.h2g_consumer.as_mut().unwrap();
        let posted = consumer.avail_count().unwrap();
        consumer.poll_batch(posted, 0).unwrap().unwrap();

        let result = FunctionCallResult::new(Ok(Values::new()));
        sandbox
            .session
            .outbox
            .push_back(Message::Response(1, result));

        let error = sandbox.run_progress_turn().unwrap_err();

        assert_matches!(&error, HyperlightError::TransportError(message)
            if message == "Guest did not repost its H2G buffers");
        assert!(sandbox.status().is_poisoned());
    }

    /// The flush skips the dropped call, so the turn has nothing for the idle guest and keeps the
    /// cached snapshot.
    #[cfg(all(feature = "async-calls", not(gdb)))]
    #[test]
    fn a_dropped_call_alone_does_not_enter_the_guest() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        let calls = sandbox.call_handle().unwrap();
        let mut cx = Context::from_waker(Waker::noop());

        {
            let mut call = pin!(calls.call::<u32>("EchoU32", 1u32));
            assert!(call.as_mut().poll(&mut cx).is_pending());
            sandbox.queue_guest_calls(&mut cx);
        }

        assert_eq!(sandbox.session.outbox.len(), 1);

        let fault_plan = sandbox.vm.inject_vm_faults([VmOperation::RunVcpu]);
        sandbox.run_progress_turn().unwrap();

        assert!(!fault_plan.is_consumed());
        assert!(sandbox.session.is_idle());
        assert!(Arc::ptr_eq(&sandbox.snapshot().unwrap(), &snapshot));
    }

    #[test]
    fn guest_cid_wraps_without_zero() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox.next_guest_cid = u32::MAX;

        assert_eq!(sandbox.allocate_guest_cid().unwrap(), u32::MAX);
        assert_eq!(sandbox.allocate_guest_cid().unwrap(), 1);
    }

    /// A dropped future still has a response in flight.
    #[cfg(feature = "async-calls")]
    #[test]
    fn guest_cid_wrap_skips_outstanding_async_calls() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let (reply, receiver) = futures_channel::oneshot::channel();
        let timer = crate::metrics::GuestCallTimer::start("NoOp");
        sandbox.session.guest_calls.insert(1, reply.into(), timer);
        drop(receiver);
        sandbox.next_guest_cid = u32::MAX;

        assert_eq!(sandbox.allocate_guest_cid().unwrap(), u32::MAX);
        assert_eq!(sandbox.allocate_guest_cid().unwrap(), 2);
    }

    #[cfg(feature = "async-calls")]
    #[test]
    fn queued_calls_share_one_turn() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let calls = sandbox.call_handle().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = pin!(calls.call::<u32>("EchoU32", 1u32));
        let mut second = pin!(calls.call::<u32>("EchoU32", 2u32));

        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());

        sandbox.queue_guest_calls(&mut cx);
        sandbox.run_progress_turn().unwrap();

        assert_matches!(first.poll(&mut cx), Poll::Ready(Ok(1)));
        assert_matches!(second.poll(&mut cx), Poll::Ready(Ok(2)));
    }

    /// Records whether a drive was woken.
    #[cfg(feature = "async-calls")]
    #[derive(Default)]
    struct WakeFlag(AtomicBool);

    #[cfg(feature = "async-calls")]
    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    /// Calls beyond the H2G queue stay queued for a later pass.
    #[cfg(feature = "async-calls")]
    #[test]
    fn queueing_leaves_calls_beyond_the_h2g_queue() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_to_guest_queue_size(2)
            .build()
            .unwrap();
        let calls = sandbox.call_handle().unwrap();
        let mut noop = Context::from_waker(Waker::noop());
        let mut first = pin!(calls.call::<u32>("EchoU32", 1u32));
        let mut second = pin!(calls.call::<u32>("EchoU32", 2u32));
        let mut third = pin!(calls.call::<u32>("EchoU32", 3u32));

        assert!(first.as_mut().poll(&mut noop).is_pending());
        assert!(second.as_mut().poll(&mut noop).is_pending());
        assert!(third.as_mut().poll(&mut noop).is_pending());

        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        sandbox.queue_guest_calls(&mut cx);

        assert_eq!(sandbox.session.outbox.len(), 2);
        assert!(woken.0.load(Ordering::Acquire));

        sandbox.run_progress_turn().unwrap();
        sandbox.queue_guest_calls(&mut cx);
        sandbox.run_progress_turn().unwrap();

        assert_matches!(first.poll(&mut noop), Poll::Ready(Ok(1)));
        assert_matches!(second.poll(&mut noop), Poll::Ready(Ok(2)));
        assert_matches!(third.poll(&mut noop), Poll::Ready(Ok(3)));
    }

    /// Calls whose callers dropped their futures count toward the limit of a pass.
    #[cfg(feature = "async-calls")]
    #[test]
    fn dropped_calls_count_toward_the_queueing_limit() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_to_guest_queue_size(2)
            .build()
            .unwrap();
        let calls = sandbox.call_handle().unwrap();
        let mut noop = Context::from_waker(Waker::noop());

        {
            let mut first = pin!(calls.call::<u32>("EchoU32", 1u32));
            let mut second = pin!(calls.call::<u32>("EchoU32", 2u32));
            let mut third = pin!(calls.call::<u32>("EchoU32", 3u32));

            assert!(first.as_mut().poll(&mut noop).is_pending());
            assert!(second.as_mut().poll(&mut noop).is_pending());
            assert!(third.as_mut().poll(&mut noop).is_pending());
        }

        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(Arc::clone(&woken));
        sandbox.queue_guest_calls(&mut Context::from_waker(&waker));

        assert!(sandbox.session.outbox.is_empty());
        assert!(woken.0.load(Ordering::Acquire));

        let next = sandbox.session.guest_calls.poll_next(&mut noop);
        assert!(matches!(next, Poll::Ready(Some(_))));
    }

    #[test]
    fn restoring_transport_preserves_guest_cids() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        sandbox.call::<()>("NoOp", ()).unwrap();

        sandbox.restore(snapshot).unwrap();

        assert_eq!(sandbox.allocate_guest_cid().unwrap(), 2);
    }

    #[test]
    fn restore_clears_guest_activity() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();

        sandbox.call::<()>("StartLocalTask", ()).unwrap();
        assert_eq!(sandbox.session.guest_status, StatusFlags::ACTIVE);

        sandbox.restore(snapshot).unwrap();
        sandbox.snapshot().unwrap();
    }

    /// Host calls and their waiting results belong to the guest that restore discards.
    #[cfg(feature = "async-calls")]
    #[test]
    fn restore_drops_host_calls_and_results() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        let result = FunctionCallResult::new(Ok(Values::new()));

        sandbox
            .session
            .host_calls
            .insert(1, Box::pin(std::future::pending()));
        sandbox
            .session
            .outbox
            .push_back(Message::Response(2, result));

        sandbox.restore(snapshot).unwrap();

        assert!(sandbox.session.host_calls.is_empty());
        assert!(sandbox.session.outbox.is_empty());
        sandbox.snapshot().unwrap();
    }

    /// Held endpoints must observe session teardown when an older snapshot is restored.
    #[cfg(feature = "streams")]
    #[test]
    fn restore_closes_live_streams() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let snapshot = sandbox.snapshot().unwrap();
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);

        let (reader, mut writer) = stream::new();
        let _guest_reader = transfer_reader(&mut sandbox.session.mux, &mut guest, reader);
        let (reader, _guest_writer) = stream::new();

        let mut reader = transfer_reader(&mut guest, &mut sandbox.session.mux, reader);
        let mut cx = Context::from_waker(Waker::noop());

        let mut bt = [0];
        assert_matches!(pin!(writer.write(b"x")).poll(&mut cx), Poll::Ready(Ok(1)));
        assert_matches!(pin!(reader.read(&mut bt)).poll(&mut cx), Poll::Pending);

        sandbox.restore(snapshot).unwrap();

        assert_matches!(
            pin!(writer.write(b"x")).poll(&mut cx),
            Poll::Ready(Err(StreamError::ReaderClosed))
        );
        assert_matches!(
            pin!(reader.read(&mut bt)).poll(&mut cx),
            Poll::Ready(Err(StreamError::Aborted))
        );
        sandbox.snapshot().unwrap();
    }

    /// Held endpoints must observe session teardown when the sandbox is recreated.
    #[cfg(feature = "streams")]
    #[test]
    fn recreate_closes_live_streams() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let snapshot = sandbox.snapshot().unwrap();
        let mut guest = Mux::new(Side::Guest, DEFAULT_WINDOW);

        let (reader, mut writer) = stream::new();
        let _guest_reader = transfer_reader(&mut sandbox.session.mux, &mut guest, reader);
        let (reader, _guest_writer) = stream::new();

        let mut reader = transfer_reader(&mut guest, &mut sandbox.session.mux, reader);
        let mut cx = Context::from_waker(Waker::noop());

        sandbox.recreate(snapshot).unwrap();

        let mut bt = [0];
        assert_matches!(
            pin!(writer.write(b"x")).poll(&mut cx),
            Poll::Ready(Err(StreamError::ReaderClosed))
        );
        assert_matches!(
            pin!(reader.read(&mut bt)).poll(&mut cx),
            Poll::Ready(Err(StreamError::Aborted))
        );
        sandbox.snapshot().unwrap();
    }

    /// The response and first DATA batch fill the ring. STATUS waits for the host to drain it.
    #[cfg(feature = "streams")]
    #[test]
    fn progress_turn_flushes_records_left_pending() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .guest_to_host_queue_size(2)
            .guest_to_host_buffer_size(4096)
            .guest_log_level(tracing_core::LevelFilter::OFF)
            .build()
            .unwrap();

        let data: Vec<u8> = (0..6000).map(|i| (i % 251) as u8).collect();
        let mut reader: StreamReader<u8> =
            sandbox.call("StreamBytes", (data.clone(), false)).unwrap();

        let (mut received, ended) = read_ready(&mut reader);
        assert!(!ended);
        assert!((1..4096).contains(&received.len()));

        let status = StatusFlags::READY | StatusFlags::ACTIVE;
        assert_eq!(sandbox.session.guest_status, status);

        sandbox.run_progress_turn().unwrap();

        let (rest, ended) = read_ready(&mut reader);
        received.extend(rest);
        assert!(ended);
        assert_eq!(received, data);
        assert_eq!(sandbox.session.guest_status, StatusFlags::ACTIVE);
    }

    /// A post and a result fill G2H before the result's reader transfer commits.
    /// The guest must wait for space to send the pending records in the same turn.
    #[cfg(feature = "streams")]
    #[test]
    fn backpressure_after_a_result_preserves_the_returned_reader() {
        use crate::future::{self, FutureReader};

        let (send, recv) = std::sync::mpsc::channel();
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .guest_to_host_queue_size(2)
            .guest_log_level(tracing_core::LevelFilter::OFF)
            .host_function("HostKeepFuture", move |reader: FutureReader<String>| {
                send.send(reader).unwrap();
            })
            .build()
            .unwrap();

        let (start, writer) = future::new();
        writer.write("hello".to_string()).unwrap();
        let done: FutureReader<()> = sandbox.call("PostFutureOnProgress", start).unwrap();
        let posted = recv.try_recv().unwrap();

        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(pin!(done.into_future()).poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(
            pin!(posted.into_future()).poll(&mut cx),
            Poll::Ready(Ok("hello".to_string()))
        );
        assert_eq!(sandbox.session.guest_status, StatusFlags::ACTIVE);
    }

    /// CREDIT resumes a guest producer in a progress turn, and CLOSE_READER releases its stream.
    #[cfg(feature = "streams")]
    #[test]
    fn progress_turns_resume_and_release_a_guest_producer() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let window = DEFAULT_WINDOW.get() as usize;
        let pattern: Vec<u8> = (0..2 * window).map(|i| (i % 251) as u8).collect();
        let mut reader: StreamReader<u8> =
            sandbox.call("StreamPattern", pattern.len() as u32).unwrap();

        // The producer waits for CREDIT after the first window.
        let (mut received, ended) = read_ready(&mut reader);
        assert!(!ended);
        assert_eq!(received.len(), window);
        assert_eq!(sandbox.session.guest_status, StatusFlags::ACTIVE);

        // The producer finishes but the stream stays ACTIVE until the reader closes.
        sandbox.run_progress_turn().unwrap();

        let (rest, ended) = read_ready(&mut reader);
        received.extend(rest);
        assert!(ended);
        assert_eq!(received, pattern);
        assert_eq!(sandbox.session.guest_status, StatusFlags::ACTIVE);

        drop(reader);
        sandbox.run_progress_turn().unwrap();

        assert_eq!(sandbox.session.guest_status, StatusFlags::empty());
        assert!(!sandbox.session.mux.has_live_streams());
        sandbox.snapshot().unwrap();
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_capture_does_not_enter_guest() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();

        let fault_plan = sandbox.vm.inject_vm_faults([VmOperation::RunVcpu]);
        let snapshot = sandbox.snapshot().unwrap();
        assert!(!fault_plan.is_consumed());
        assert_eq!(sandbox.status(), SandboxStatus::Ready);

        assert!(sandbox.call::<i32>("GetStatic", ()).is_err());
        assert!(fault_plan.is_consumed());

        let mut clone = SandboxBuilder::from_snapshot(snapshot).build().unwrap();
        assert_eq!(clone.call::<i32>("GetStatic", ()).unwrap(), 42);
    }

    #[test]
    fn snapshots_generate_bootstrap_independently_of_live_rings() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let generation = sandbox.mem_mgr.snapshot_count;
        let ring = sandbox.mem_mgr.layout.get_transport_arena().g2h_ring_addr();
        let scratch_base =
            hyperlight_common::layout::scratch_base_gpa(sandbox.mem_mgr.layout.get_scratch_size());
        let offset = usize::try_from(ring - scratch_base).unwrap();

        sandbox.mem_mgr.scratch_mem.write::<u64>(offset, 1).unwrap();

        sandbox.snapshot().unwrap();
        assert_eq!(sandbox.mem_mgr.snapshot_count, generation + 1);
        assert!(sandbox.snapshot.is_some());

        let expected = vec![0x5a; 2 * hyperlight_common::vmem::PAGE_SIZE + 137];
        let actual: Vec<u8> = sandbox.call("EchoGuestVecBytes", expected.clone()).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn snapshot_ignores_idle_cancellation() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        sandbox.call::<i32>("AddToStatic", 5i32).unwrap();
        assert!(!sandbox.interrupt_handle().kill());

        sandbox.snapshot().unwrap();
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        assert!(!sandbox.interrupt_handle().kill());
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 5);
    }

    #[test]
    fn snapshot_clears_partial_abort_bytes() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        sandbox.call::<i32>("AddToStatic", 5i32).unwrap();
        sandbox.mem_mgr.abort_buffer.extend_from_slice(&[0xAA; 8]);

        sandbox.snapshot().unwrap();

        assert!(sandbox.mem_mgr.abort_buffer.is_empty());
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
    }

    #[test]
    fn guest_execution_preserves_pre_entry_cancellation() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox.call::<i32>("AddToStatic", 5i32).unwrap();
        sandbox.mem_mgr.abort_buffer.extend_from_slice(&[0xAA; 8]);

        let error = sandbox
            .with_guest_execution(|sandbox| {
                let call = FunctionCall::new(
                    "GetStatic".into(),
                    Values::new(),
                    FunctionCallType::Guest,
                    i32::TYPES,
                );
                let cid = sandbox.allocate_guest_cid()?;
                sandbox.publish_guest_call(Message::Request(cid, call))?;
                assert!(!sandbox.interrupt_handle().kill());
                sandbox.dispatch_turn(Some(&mut SyncReply::new(cid)))
            })
            .unwrap_err();

        assert_matches!(error, HyperlightError::ExecutionCanceledByHost());
        assert_eq!(sandbox.status(), SandboxStatus::Poisoned);
        assert!(sandbox.mem_mgr.abort_buffer.is_empty());
    }

    /// The guest has not consumed the request, so the next turn can deliver it.
    #[cfg(all(feature = "async-calls", target_arch = "x86_64", not(gdb)))]
    #[test]
    fn failed_async_entry_keeps_the_call_staged() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let calls = sandbox.call_handle().unwrap();
        let fault_plan = sandbox.vm.inject_vm_faults([VmOperation::SetRegs]);
        let mut first = Box::pin(calls.call::<String>("Echo", "first".to_string()));

        let result = sandbox.block_on(&mut first);

        assert_matches!(
            result,
            Err(HyperlightError::HyperlightVmError(
                HyperlightVmError::DispatchGuestCall(DispatchGuestCallError::SetupRegs(_))
            ))
        );
        assert!(fault_plan.is_consumed());
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        assert_matches!(
            sandbox.snapshot().map(drop),
            Err(HyperlightError::StreamsActive)
        );

        let second: String = sandbox.call("Echo", "second".to_string()).unwrap();
        assert_eq!(second, "second");

        assert_eq!(sandbox.block_on(first).unwrap(), "first");
        sandbox.snapshot().unwrap();
    }

    /// The request stays on H2G with no caller left to take its reply.
    #[cfg(all(target_arch = "x86_64", not(gdb)))]
    #[test]
    fn failed_sync_entry_poisons_the_sandbox() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let fault_plan = sandbox.vm.inject_vm_faults([VmOperation::SetRegs]);

        assert_matches!(
            sandbox.call::<()>("NoOp", ()),
            Err(HyperlightError::HyperlightVmError(
                HyperlightVmError::DispatchGuestCall(DispatchGuestCallError::SetupRegs(_))
            ))
        );
        assert!(fault_plan.is_consumed());
        assert!(sandbox.status().is_poisoned());
    }

    /// A kill can land after the drive checks for it and before the guest runs.
    #[cfg(feature = "async-calls")]
    #[test]
    fn drive_resumes_an_async_call_cancelled_before_entry() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let calls = sandbox.call_handle().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut call = pin!(calls.call::<i32>("EchoI32", 7));

        assert!(call.as_mut().poll(&mut cx).is_pending());
        sandbox.queue_guest_calls(&mut cx);

        assert!(!sandbox.interrupt_handle().kill());
        assert_matches!(
            sandbox.run_progress_turn(),
            Err(HyperlightError::ExecutionCanceledByHost())
        );
        assert!(sandbox.status().is_ready());
        assert_eq!(sandbox.block_on(call).unwrap(), 7);
    }

    /// A replay enters the guest even when the flush writes nothing new.
    #[cfg(all(feature = "async-calls", target_arch = "x86_64", not(gdb)))]
    #[test]
    fn a_replay_with_nothing_to_write_enters_the_guest() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let calls = sandbox.call_handle().unwrap();
        let fault_plan = sandbox.vm.inject_vm_faults([VmOperation::SetRegs]);

        let result = sandbox.block_on(calls.call::<i32>("AddToStatic", 1i32));
        assert!(result.is_err());
        assert!(fault_plan.is_consumed());

        sandbox.run_progress_turn().unwrap();

        assert!(!sandbox.session.progress_pending);
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 1);
    }

    #[test]
    fn detached_consumer_during_wait_poisons_the_sandbox() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_function("HostNoOp", || {})
            .build()
            .unwrap();
        sandbox.mem_mgr.g2h_consumer = None;

        assert_matches!(
            sandbox.call::<()>("RoundTripHostNoOp", ()),
            Err(HyperlightError::HyperlightVmError(
                HyperlightVmError::DispatchGuestCall(DispatchGuestCallError::GuestRequest(
                    DispatchError::Detached
                ))
            ))
        );
        assert!(sandbox.status().is_poisoned());
    }

    #[test]
    fn busy_registry_during_wait_poisons_the_sandbox() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_function("HostNoOp", || {})
            .build()
            .unwrap();

        let registry = sandbox.host_funcs.clone();
        let _guard = registry.lock().unwrap();

        assert_matches!(
            sandbox.call::<()>("RoundTripHostNoOp", ()),
            Err(HyperlightError::HyperlightVmError(
                HyperlightVmError::DispatchGuestCall(DispatchGuestCallError::GuestRequest(
                    DispatchError::LockFailed(..)
                ))
            ))
        );
        assert!(sandbox.status().is_poisoned());
    }

    #[test]
    fn failed_post_stops_the_queue_at_the_next_host_call() {
        let (send, recv) = std::sync::mpsc::channel();
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .guest_log_level(tracing_core::LevelFilter::OFF)
            .host_function("HostRecord", move |value: i32| -> Result<i32> {
                send.send(value).unwrap();
                Err(crate::new_error!("record failed"))
            })
            .build()
            .unwrap();

        let err = sandbox
            .call::<i32>("PostHostCallsThenCallHost", 2_i32)
            .unwrap_err();

        let HyperlightError::HyperlightVmError(HyperlightVmError::DispatchGuestCall(
            DispatchGuestCallError::GuestRequest(inner),
        )) = err
        else {
            panic!("Unexpected error: {err:?}");
        };

        assert_matches!(
            inner,
            DispatchError::PostFailed(name, reason)
                if name == "HostRecord" && reason.contains("record failed")
        );
        assert_eq!(recv.try_iter().collect::<Vec<_>>(), [0]);
        assert!(sandbox.status().is_poisoned());
    }

    #[cfg(feature = "async-calls")]
    #[test]
    fn a_post_cannot_start_an_async_host_function() {
        let started = Arc::new(AtomicBool::new(false));
        let flag = started.clone();

        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_function_async("HostRecord", move |_: i32| {
                flag.store(true, Ordering::Relaxed);
                async {}
            })
            .build()
            .unwrap();

        let err = sandbox.call::<()>("PostHostCalls", 1_i32).unwrap_err();

        let HyperlightError::HyperlightVmError(HyperlightVmError::DispatchGuestCall(
            DispatchGuestCallError::GuestRequest(inner),
        )) = err
        else {
            panic!("Unexpected error: {err:?}");
        };

        assert_matches!(
            inner,
            DispatchError::PostFailed(name, reason)
                if name == "HostRecord" && reason.contains("requires an async call")
        );
        assert!(!started.load(Ordering::Relaxed));
        assert!(sandbox.status().is_poisoned());
    }

    /// An immediate notification would stop the guest before it queued its result.
    #[test]
    fn failed_c_post_leaves_the_guest_result_queued_at_halt() {
        let mut sandbox = SandboxBuilder::from_file(c_simple_guest_as_pathbuf())
            .guest_log_level(tracing_core::LevelFilter::OFF)
            .host_function("HostRecord", |_: i32| -> Result<()> {
                Err(crate::new_error!("record failed"))
            })
            .build()
            .unwrap();

        let err = sandbox.call::<()>("PostHostCalls", 1_i32).unwrap_err();

        let HyperlightError::HyperlightVmError(HyperlightVmError::DispatchGuestCall(
            DispatchGuestCallError::GuestRequest(inner),
        )) = err
        else {
            panic!("Unexpected error: {err:?}");
        };

        assert_matches!(
            inner,
            DispatchError::PostFailed(name, reason)
                if name == "HostRecord" && reason.contains("record failed")
        );
        assert!(sandbox.status().is_poisoned());

        let consumer = sandbox.mem_mgr.g2h_consumer.as_ref().unwrap();
        assert_eq!(consumer.avail_count().unwrap(), 1);
    }

    #[cfg(feature = "streams")]
    #[test]
    fn kill_during_a_progress_host_call_poisons_the_sandbox() {
        use crate::hypervisor::InterruptHandle;

        let (send, recv) = std::sync::mpsc::channel::<Arc<dyn InterruptHandle>>();
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_function("HostNoOp", move || {
                assert!(!recv.try_recv().unwrap().kill());
            })
            .build()
            .unwrap();

        let (start, writer) = crate::future::new::<()>();
        sandbox.call::<()>("CallHostOnProgress", start).unwrap();

        send.send(sandbox.interrupt_handle()).unwrap();
        writer.write(()).unwrap();

        assert_matches!(
            sandbox.run_progress_turn(),
            Err(HyperlightError::ExecutionCanceledByHost())
        );
        assert!(sandbox.status().is_poisoned());
    }

    #[cfg(feature = "streams")]
    #[test]
    fn drive_resumes_a_progress_batch_cancelled_before_entry() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let (input, mut writer) = stream::new();
        let mut output: StreamReader<u8> = sandbox.call("EchoStream", input).unwrap();
        let mut cx = Context::from_waker(Waker::noop());

        assert_eq!(
            pin!(writer.write(b"once")).poll(&mut cx),
            Poll::Ready(Ok(4))
        );

        writer.close();
        sandbox.mem_mgr.abort_buffer.push(0xAA);

        assert!(!sandbox.interrupt_handle().kill());
        assert_matches!(
            sandbox.run_progress_turn(),
            Err(HyperlightError::ExecutionCanceledByHost())
        );
        assert!(sandbox.status().is_ready());
        assert!(sandbox.mem_mgr.abort_buffer.is_empty());

        let received = sandbox
            .block_on(async {
                tokio::task::yield_now().await;
                Ok::<_, HyperlightError>(read_ready(&mut output))
            })
            .unwrap();
        assert_eq!(received, (b"once".to_vec(), true));
    }

    #[cfg(feature = "streams")]
    #[test]
    fn call_drains_a_cancelled_progress_batch_before_sending_its_request() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let (input, mut writer) = stream::new();
        let mut output: StreamReader<u8> = sandbox.call("EchoStream", input).unwrap();
        let mut cx = Context::from_waker(Waker::noop());

        assert_eq!(
            pin!(writer.write(b"once")).poll(&mut cx),
            Poll::Ready(Ok(4))
        );
        writer.close();

        assert!(!sandbox.interrupt_handle().kill());
        assert_matches!(
            sandbox.run_progress_turn(),
            Err(HyperlightError::ExecutionCanceledByHost())
        );
        assert_eq!(sandbox.call::<i32>("EchoI32", 7).unwrap(), 7);
        assert_eq!(read_ready(&mut output), (b"once".to_vec(), true));
    }

    #[test]
    fn snapshots_preserve_retained_transport_and_clear_abort_state() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
        sandbox
            .register("HostEchoByteChunks", |value: Vec<Bytes>| value)
            .unwrap();

        let mut sandbox = sandbox.evolve().unwrap();
        let retained = vec![Bytes::from(vec![0xa5; 6 * 1024])];

        for (retain, release) in [
            ("RetainGuestByteChunks", "ReleaseGuestByteChunks"),
            ("RetainHostByteChunks", "ReleaseHostByteChunks"),
        ] {
            let retained_len: i32 = sandbox.call(retain, retained.clone()).unwrap();
            assert_eq!(retained_len, 6 * 1024);
            sandbox.mem_mgr.abort_buffer.extend_from_slice(&[0xAA; 8]);

            let snapshot = sandbox.snapshot().unwrap();
            assert!(!sandbox.status().is_poisoned());
            assert!(sandbox.mem_mgr.abort_buffer.is_empty());

            assert_eq!(sandbox.call::<i32>(release, ()).unwrap(), retained_len);

            sandbox.restore(snapshot).unwrap();
            assert_eq!(sandbox.call::<i32>(release, ()).unwrap(), retained_len);
            sandbox.snapshot().unwrap();
        }
    }

    #[test]
    fn retained_capture_is_ready_for_first_request() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox
            .call::<i32>(
                "RetainGuestByteChunks",
                vec![Bytes::from(vec![0x5a; 6 * 1024])],
            )
            .unwrap();
        let source_root = sandbox.vm.get_root_pt().unwrap();
        sandbox.snapshot().unwrap();
        assert_eq!(sandbox.vm.get_root_pt().unwrap(), source_root);

        let expected = vec![0x3c; 24 * 1024];
        let actual: Vec<u8> = sandbox.call("EchoGuestVecBytes", expected.clone()).unwrap();
        assert_eq!(actual, expected);

        let retained: Vec<Bytes> = sandbox.call("ReadRetainedGuestByteChunks", ()).unwrap();
        assert_eq!(retained.concat(), vec![0x5a; 6 * 1024]);
        assert_eq!(
            sandbox.call::<i32>("ReleaseGuestByteChunks", ()).unwrap(),
            6 * 1024
        );
    }

    #[test]
    fn retained_restore_is_ready_for_first_request() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox
            .call::<i32>(
                "RetainGuestByteChunks",
                vec![Bytes::from(vec![0x5a; 6 * 1024])],
            )
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        sandbox.restore(snapshot).unwrap();

        let expected = vec![0x3c; 24 * 1024];
        let actual: Vec<u8> = sandbox.call("EchoGuestVecBytes", expected.clone()).unwrap();
        assert_eq!(actual, expected);

        let retained: Vec<Bytes> = sandbox.call("ReadRetainedGuestByteChunks", ()).unwrap();
        assert_eq!(retained.concat(), vec![0x5a; 6 * 1024]);
        assert_eq!(
            sandbox.call::<i32>("ReleaseGuestByteChunks", ()).unwrap(),
            6 * 1024
        );
    }

    #[test]
    fn retained_clone_is_ready_for_first_request() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox
            .call::<i32>(
                "RetainGuestByteChunks",
                vec![Bytes::from(vec![0x5a; 6 * 1024])],
            )
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        let mut clone =
            Sandbox::from_snapshot(snapshot, crate::HostFunctions::default(), None).unwrap();

        let expected = vec![0x3c; 24 * 1024];
        let actual: Vec<u8> = clone.call("EchoGuestVecBytes", expected.clone()).unwrap();
        assert_eq!(actual, expected);

        let retained: Vec<Bytes> = clone.call("ReadRetainedGuestByteChunks", ()).unwrap();
        assert_eq!(retained.concat(), vec![0x5a; 6 * 1024]);
        assert_eq!(
            clone.call::<i32>("ReleaseGuestByteChunks", ()).unwrap(),
            6 * 1024
        );
    }

    #[test]
    fn test_trigger_exception_on_guest() {
        let mut multi_use_sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let res: Result<()> = multi_use_sandbox.call("TriggerException", ());

        assert!(res.is_err());

        match res.unwrap_err() {
            HyperlightError::GuestAborted(_, msg) => {
                // msg should indicate we got an invalid opcode exception
                #[cfg(target_arch = "x86_64")]
                assert!(msg.contains("InvalidOpcode"));
                #[cfg(target_arch = "aarch64")]
                assert!(msg.contains("0x2000000"));
            }
            e => panic!("Expected HyperlightError::GuestAborted but got {:?}", e),
        }
    }

    fn create_many_on_threads_test<const NUM_THREADS: usize, const SANDBOXES_PER_THREAD: usize>() {
        // barrier to make sure all threads start their work simultaneously
        let start_barrier = Arc::new(Barrier::new(NUM_THREADS + 1));
        let mut thread_handles = vec![];

        for _ in 0..NUM_THREADS {
            let barrier = start_barrier.clone();

            let handle = thread::spawn(move || {
                barrier.wait();

                for _ in 0..SANDBOXES_PER_THREAD {
                    let guest_path = simple_guest_as_pathbuf();
                    let mut sandbox = SandboxBuilder::from_file(guest_path).build().unwrap();

                    let result: i32 = sandbox.call("GetStatic", ()).unwrap();
                    assert_eq!(result, 0);
                }
            });

            thread_handles.push(handle);
        }

        start_barrier.wait();

        for handle in thread_handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn create_200_sandboxes() {
        create_many_on_threads_test::<20, 10>();
    }

    #[test]
    fn create_200_threads() {
        #[cfg(target_arch = "aarch64")]
        create_many_on_threads_test::<32, 1>();
        #[cfg(not(target_arch = "aarch64"))]
        create_many_on_threads_test::<200, 1>();
    }

    #[test]
    fn create_2000_sandboxes() {
        #[cfg(target_arch = "aarch64")]
        create_many_on_threads_test::<20, 100>();
        #[cfg(not(target_arch = "aarch64"))]
        create_many_on_threads_test::<200, 10>();
    }

    #[test]
    fn test_mmap() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let expected = b"hello world";
        let map_mem = page_aligned_memory(expected);
        let guest_base = 0x1_0000_0000; // Arbitrary guest base address

        unsafe {
            sbox.map_region(&region_for_memory(
                &map_mem,
                guest_base,
                MemoryRegionFlags::READ,
            ))
            .unwrap();
        }

        let _guard = map_mem.lock.try_read().unwrap();
        let actual: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base as u64, expected.len() as u64, true),
            )
            .unwrap();

        assert_eq!(actual, expected);
    }

    // Makes sure MemoryRegionFlags::READ | MemoryRegionFlags::EXECUTE executable but not writable
    #[test]
    fn test_mmap_write_exec() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        #[cfg(target_arch = "x86_64")]
        let expected = &[0x90, 0x90, 0x90, 0xC3]; // NOOP slide to RET
        #[cfg(target_arch = "aarch64")]
        let expected = &[0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
        let map_mem = page_aligned_memory(expected);
        let guest_base = 0x1_0000_0000; // Arbitrary guest base address

        unsafe {
            sbox.map_region(&region_for_memory(
                &map_mem,
                guest_base,
                MemoryRegionFlags::READ | MemoryRegionFlags::EXECUTE,
            ))
            .unwrap();
        }

        let _guard = map_mem.lock.try_read().unwrap();

        // Execute should pass since memory is executable
        let succeed = sbox
            .call::<bool>(
                "ExecMappedBuffer",
                (guest_base as u64, expected.len() as u64),
            )
            .unwrap();
        assert!(succeed, "Expected execution of mapped buffer to succeed");

        // write should fail because the memory is mapped as read-only
        let err = sbox
            .call::<bool>(
                "WriteMappedBuffer",
                (guest_base as u64, expected.len() as u64),
            )
            .unwrap_err();

        match err {
            HyperlightError::MemoryAccessViolation(addr, ..) if addr == guest_base as u64 => {}
            _ => panic!("Expected MemoryAccessViolation error"),
        };
    }

    fn page_aligned_memory(src: &[u8]) -> GuestSharedMemory {
        let page_size = page_size::get();
        let len = src.len().div_ceil(page_size) * page_size;

        let mut mem = ExclusiveSharedMemory::new(len).unwrap();
        mem.copy_from_slice(src, 0).unwrap();

        let (_, guest_mem) = mem.build();

        guest_mem
    }

    fn region_for_memory(
        mem: &GuestSharedMemory,
        guest_base: usize,
        flags: MemoryRegionFlags,
    ) -> MemoryRegion {
        let len = mem.mem_size();
        MemoryRegion {
            host_region: mem.host_region_base()..mem.host_region_end(),
            guest_region: guest_base..(guest_base + len),
            flags,
            region_type: MemoryRegionType::Heap,
        }
    }

    fn allocate_guest_memory() -> GuestSharedMemory {
        let mut data = vec![0; 2 * page_size::get()];
        data[..b"test data for snapshot".len()].copy_from_slice(b"test data for snapshot");
        page_aligned_memory(&data)
    }

    /// Asserts that `handle` is the sandbox's interrupt handle and kills a
    /// spinning guest call through it.
    fn assert_handle_kills_spin(
        sandbox: &mut Sandbox,
        handle: &Arc<dyn crate::hypervisor::InterruptHandle>,
    ) {
        assert!(Arc::ptr_eq(handle, &sandbox.interrupt_handle()));
        let done = Arc::new(AtomicBool::new(false));
        let killer = {
            let done = done.clone();
            let handle = handle.clone();
            thread::spawn(move || {
                // A kill before the guest runs can be cleared, so retry.
                while !done.load(Ordering::Acquire) && !handle.kill() {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
            })
        };
        let error = sandbox.call::<i32>("Spin", ()).unwrap_err();
        done.store(true, Ordering::Release);
        killer.join().unwrap();
        assert!(matches!(error, HyperlightError::ExecutionCanceledByHost()));
    }

    /// Returns a snapshot in which `GetStatic` returns 42.
    fn static_42_snapshot() -> Arc<Snapshot> {
        let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        source.snapshot().unwrap()
    }

    /// Fails the snapshot mapping during `restore()`. `snapshot` must come
    /// from another sandbox so restore remaps it.
    #[cfg(not(gdb))]
    fn make_unrecoverable(sandbox: &mut Sandbox, snapshot: Arc<Snapshot>) {
        sandbox
            .vm
            .inject_vm_faults([VmOperation::Map(MemoryRegionType::Snapshot)]);
        sandbox.restore(snapshot).unwrap_err();
        assert_eq!(sandbox.status(), SandboxStatus::Unrecoverable);
    }

    /// Installs a page table root finder and returns the flag it sets.
    fn flagging_pt_root_finder(sandbox: &mut Sandbox) -> Arc<AtomicBool> {
        let called = Arc::new(AtomicBool::new(false));
        let flag = called.clone();
        sandbox.set_pt_root_finder(Box::new(move |_, _, root| {
            flag.store(true, Ordering::Relaxed);
            Ok(vec![root])
        }));
        called
    }

    #[test]
    fn snapshot_restore_handles_remapping_correctly() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        // 1. Take snapshot 1 with no additional regions mapped
        let snapshot1 = sbox.snapshot().unwrap();
        assert_eq!(sbox.vm.get_mapped_regions().count(), 0);

        // 2. Map a memory region
        let map_mem = allocate_guest_memory();
        let guest_base = 0x200000000_usize;
        let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);

        unsafe { sbox.map_region(&region).unwrap() };
        assert_eq!(sbox.vm.get_mapped_regions().count(), 1);
        let orig_read = sbox
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    guest_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    true,
                ),
            )
            .unwrap();

        // 3. Take snapshot 2 with 1 region mapped
        let snapshot2 = sbox.snapshot().unwrap();
        assert_eq!(sbox.vm.get_mapped_regions().count(), 0);

        // 4. Re(store to snapshot 1 (should unmap the region)
        sbox.restore(snapshot1.clone()).unwrap();
        assert_eq!(sbox.vm.get_mapped_regions().count(), 0);
        let is_mapped = sbox
            .call::<bool>("CheckMapped", (guest_base as u64,))
            .unwrap();
        assert!(!is_mapped);

        // 5. Restore forward to snapshot 2 (should have folded the
        //    region into the snapshot)
        sbox.restore(snapshot2.clone()).unwrap();
        assert_eq!(sbox.vm.get_mapped_regions().count(), 0);
        let is_mapped = sbox
            .call::<bool>("CheckMapped", (guest_base as u64,))
            .unwrap();
        assert!(is_mapped);

        // Verify the region is the same
        let new_read = sbox
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    guest_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    false,
                ),
            )
            .unwrap();
        assert_eq!(new_read, orig_read);
    }

    /// `map_region` invalidates the cached snapshot without running the guest,
    /// and its pages are not in guest VA space until a later call maps them. So
    /// the next capture walks the same page tables the previous one built, finds
    /// every page already backed by a layer, and materializes nothing.
    #[test]
    #[cfg(not(unshared_snapshot_mem))]
    fn capture_without_guest_progress_reuses_every_layer() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let first = sbox.snapshot().unwrap();
        assert!(
            !first.snapshot_memory().layers().is_empty(),
            "the first capture materializes the initialization delta"
        );

        let map_mem = allocate_guest_memory();
        let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` remains alive until capture removes the mapping.
        unsafe { sbox.map_region(&region).unwrap() };

        let second = sbox.snapshot().unwrap();
        assert!(
            !Arc::ptr_eq(&first, &second),
            "map_region must invalidate the cached snapshot"
        );
        assert_eq!(sbox.vm.get_mapped_regions().count(), 0);

        // Every data-bearing layer is shared with the previous snapshot.
        for layer in second.snapshot_memory().layers().iter() {
            assert!(
                first
                    .snapshot_memory()
                    .layers()
                    .iter()
                    .any(|previous| Arc::ptr_eq(previous, layer)),
                "capture copied a page it could have shared"
            );
        }

        assert_eq!(
            second.snapshot_memory().layers().len(),
            first.snapshot_memory().layers().len()
        );

        sbox.restore(second).unwrap();
        assert_eq!(
            sbox.call::<String>("Echo", "hello".to_string()).unwrap(),
            "hello"
        );
    }

    /// Compaction copies mapped-region pages into the snapshot blob,
    /// so cross-instance restore preserves their contents without the
    /// target ever mapping the region.
    #[test]
    fn snapshot_restore_across_sandboxes_preserves_mapped_region_contents() {
        let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let map_mem = allocate_guest_memory();
        let guest_base = 0x200000000_usize;
        let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);
        unsafe { source.map_region(&region).unwrap() };

        // do_map=true installs the guest PTE for the region.
        let orig_read = source
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    guest_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    true,
                ),
            )
            .unwrap();

        let snapshot = source.snapshot().unwrap();

        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        assert_eq!(target.vm.get_mapped_regions().count(), 0);

        target.restore(snapshot).unwrap();
        assert_eq!(target.vm.get_mapped_regions().count(), 0);

        // Snapshot PTEs resolve to GPAs in the snapshot blob, so the
        // data is readable without re-mapping.
        let new_read = target
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    guest_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    false,
                ),
            )
            .unwrap();
        assert_eq!(new_read, orig_read);
    }

    #[test]
    fn snapshot_restore_across_sandboxes() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let mut sandbox2 = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();
        assert_eq!(sandbox2.call::<i32>("GetStatic", ()).unwrap(), 0);

        let snapshot = sandbox.snapshot().unwrap();
        sandbox2.restore(snapshot).unwrap();
        assert_virtq_attached(&sandbox2);
        assert_eq!(sandbox2.call::<i32>("GetStatic", ()).unwrap(), 42);
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_restore_keeps_current_base_mappings() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        sandbox.restore(snapshot.clone()).unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();
        let mappings = sandbox.vm.base_mapping_state();
        let fault_plan = sandbox
            .vm
            .inject_vm_faults([VmOperation::Unmap(MemoryRegionType::Snapshot)]);

        sandbox.restore(snapshot).unwrap();

        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        let new_mappings = sandbox.vm.base_mapping_state();
        // Snapshot mapping must be identical (no remap).
        assert_eq!(new_mappings.0, mappings.0);
        // On Windows, scratch is freshly allocated each restore so the
        // base address may change, but the size must stay the same.
        assert_eq!(new_mappings.1.map(|m| m.1), mappings.1.map(|m| m.1));
        assert!(!fault_plan.is_consumed());
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 0);
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_capture_mapping_failure_is_unrecoverable() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let recovery_snapshot = sandbox.snapshot().unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();
        let fault_plan = sandbox
            .vm
            .inject_vm_faults([VmOperation::Map(MemoryRegionType::Snapshot)]);

        let error = sandbox.snapshot().err().unwrap();

        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(fault_plan.is_consumed());
        assert_eq!(sandbox.status(), SandboxStatus::Unrecoverable);
        assert!(matches!(
            sandbox.restore(recovery_snapshot),
            Err(HyperlightError::UnrecoverableSandbox)
        ));
        assert!(matches!(
            sandbox.call::<i32>("GetStatic", ()),
            Err(HyperlightError::UnrecoverableSandbox)
        ));
        assert!(matches!(
            sandbox.snapshot(),
            Err(HyperlightError::UnrecoverableSandbox)
        ));
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_restore_mapping_failure_is_unrecoverable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let mappings = target.vm.base_mapping_state();
        let fault_plan = target
            .vm
            .inject_vm_faults([VmOperation::Map(MemoryRegionType::Snapshot)]);

        let error = target.restore(snapshot.clone()).unwrap_err();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert_eq!(target.status(), SandboxStatus::Unrecoverable);
        assert_eq!(target.vm.base_mapping_state(), (Vec::new(), mappings.1));
        assert!(fault_plan.is_consumed());

        assert!(matches!(
            target.restore(snapshot.clone()),
            Err(HyperlightError::UnrecoverableSandbox)
        ));
        assert!(matches!(
            target.call::<i32>("GetStatic", ()),
            Err(HyperlightError::UnrecoverableSandbox)
        ));
        assert!(matches!(
            target.snapshot(),
            Err(HyperlightError::UnrecoverableSandbox)
        ));

        let map_mem = allocate_guest_memory();
        let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        assert!(matches!(
            unsafe { target.map_region(&region) },
            Err(HyperlightError::UnrecoverableSandbox)
        ));

        target.recreate(snapshot).unwrap();
        assert_eq!(target.status(), SandboxStatus::Ready);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
    }

    #[test]
    #[cfg(not(gdb))]
    fn recreate_failure_leaves_sandbox_unchanged() {
        let snapshot = static_42_snapshot();
        let incompatible = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_function("Add", |a: i32, b: i32| a + b)
            .build()
            .unwrap()
            .snapshot()
            .unwrap();
        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let interrupt_handle = target.interrupt_handle();
        make_unrecoverable(&mut target, snapshot.clone());
        let finder_called = flagging_pt_root_finder(&mut target);

        assert!(matches!(
            target.recreate(incompatible),
            Err(HyperlightError::SnapshotHostFunctionMismatch { .. })
        ));
        assert_eq!(target.status(), SandboxStatus::Unrecoverable);
        assert!(!interrupt_handle.dropped());

        target.recreate(snapshot).unwrap();
        assert_eq!(target.status(), SandboxStatus::Ready);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
        target.snapshot().unwrap();
        assert!(finder_called.load(Ordering::Relaxed));
    }

    #[test]
    fn recreate_never_reports_handle_dropped() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let watcher = {
            let done = done.clone();
            let handle = sandbox.interrupt_handle();
            thread::spawn(move || {
                let mut seen_dropped = false;
                while !done.load(Ordering::Acquire) {
                    seen_dropped |= handle.dropped();
                }
                seen_dropped
            })
        };

        for _ in 0..5 {
            sandbox.recreate(snapshot.clone()).unwrap();
        }
        done.store(true, Ordering::Release);
        assert!(!watcher.join().unwrap());
    }

    #[test]
    fn recreate_clears_poison() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = sandbox.snapshot().unwrap();
        sandbox
            .call::<()>("guest_panic", "poison".to_string())
            .unwrap_err();
        assert_eq!(sandbox.status(), SandboxStatus::Poisoned);

        sandbox.recreate(snapshot).unwrap();
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 42);
    }

    #[test]
    fn recreate_keeps_host_state_and_interrupt_handle() {
        use tracing_core::LevelFilter;

        let snapshot = static_42_snapshot();
        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .host_function("Echo42", || 42i64)
            .build()
            .unwrap();
        target.log_level(LevelFilter::ERROR).unwrap();
        let finder_called = flagging_pt_root_finder(&mut target);
        let map_mem = allocate_guest_memory();
        let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` is page-aligned and outlives every use of `target`.
        unsafe { target.map_region(&region).unwrap() };
        let interrupt_handle = target.interrupt_handle();

        target.recreate(snapshot.clone()).unwrap();

        assert_eq!(target.status(), SandboxStatus::Ready);
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(
            target.config.get_max_guest_log_level(),
            Some(LevelFilter::ERROR)
        );
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
        assert_eq!(
            target
                .call::<i64>(
                    "CallGivenParamlessHostFuncThatReturnsI64",
                    "Echo42".to_string(),
                )
                .unwrap(),
            42
        );
        target.snapshot().unwrap();
        assert!(finder_called.load(Ordering::Relaxed));

        let next_guest_cid = target.next_guest_cid;
        target.recreate(snapshot).unwrap();
        assert_eq!(target.next_guest_cid, next_guest_cid);
        assert!(!interrupt_handle.dropped());
        assert_handle_kills_spin(&mut target, &interrupt_handle);
        drop(target);
        assert!(interrupt_handle.dropped());
    }

    #[test]
    #[cfg(not(gdb))]
    fn scratch_mapping_failure_clears_mapping_state() {
        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let snapshot_mapping = target.vm.base_mapping_state().0;
        let scratch = ExclusiveSharedMemory::new(target.mem_mgr.scratch_mem.mem_size()).unwrap();
        let (_, scratch) = scratch.build();
        let fault_plan = target
            .vm
            .inject_vm_faults([VmOperation::Map(MemoryRegionType::Scratch)]);

        target.vm.update_scratch_mapping(scratch).unwrap_err();
        assert_eq!(target.vm.base_mapping_state(), (snapshot_mapping, None));
        assert!(fault_plan.is_consumed());
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_restore_unmapping_failure_is_unrecoverable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let mappings = target.vm.base_mapping_state();
        let fault_plan = target
            .vm
            .inject_vm_faults([VmOperation::Unmap(MemoryRegionType::Snapshot)]);

        let error = target.restore(snapshot).unwrap_err();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert_eq!(target.status(), SandboxStatus::Unrecoverable);
        assert_eq!(target.vm.base_mapping_state(), mappings);
        assert!(fault_plan.is_consumed());
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_restore_dynamic_unmapping_failure_is_recoverable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let map_mem = allocate_guest_memory();
        let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        unsafe { target.map_region(&region).unwrap() };
        let fault_plan = target
            .vm
            .inject_vm_faults([VmOperation::Unmap(MemoryRegionType::Heap)]);

        let error = target.restore(snapshot.clone()).unwrap_err();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(target.status().is_poisoned());
        assert_eq!(target.vm.get_mapped_regions().count(), 1);
        assert!(fault_plan.is_consumed());

        target.restore(snapshot).unwrap();
        assert_eq!(target.status(), SandboxStatus::Ready);
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_restore_partial_dynamic_unmapping_failure_is_recoverable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let first_mem = allocate_guest_memory();
        let first_region =
            region_for_memory(&first_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        unsafe { target.map_region(&first_region).unwrap() };
        let (mapped_path, _) =
            create_test_file("hyperlight_test_partial_dynamic_unmapping.bin", &[0; 4096]);
        target.map_file_cow(&mapped_path, 0x300000000).unwrap();
        let second_region = target.vm.get_mapped_regions().last().unwrap().clone();
        let fault_plan = target
            .vm
            .inject_vm_faults([VmOperation::Unmap(MemoryRegionType::MappedFile)]);

        let error = target.restore(snapshot.clone()).unwrap_err();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(target.status().is_poisoned());
        assert_eq!(
            target.vm.get_mapped_regions().collect::<Vec<_>>(),
            vec![&second_region]
        );
        assert!(fault_plan.is_consumed());

        target.restore(snapshot).unwrap();
        assert_eq!(target.status(), SandboxStatus::Ready);
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
        std::fs::remove_file(mapped_path).unwrap();
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_capture_dynamic_unmapping_failure_is_recoverable() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let recovery_snapshot = sandbox.snapshot().unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();

        let map_mem = allocate_guest_memory();
        let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` remains alive until restore removes the mapping.
        unsafe { sandbox.map_region(&region).unwrap() };
        let fault_plan = sandbox
            .vm
            .inject_vm_faults([VmOperation::Unmap(MemoryRegionType::Heap)]);

        let error = sandbox.snapshot().err().unwrap();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(sandbox.status().is_poisoned());
        assert!(fault_plan.is_consumed());

        sandbox.restore(recovery_snapshot).unwrap();
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        assert_eq!(sandbox.vm.get_mapped_regions().count(), 0);
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 0);
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_restore_vcpu_reset_failure_is_recoverable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        #[cfg(target_arch = "x86_64")]
        let reset_operations = [
            VmOperation::SetRegs,
            VmOperation::SetDebugRegs,
            VmOperation::ResetXsave,
            VmOperation::SetSregs,
        ];
        #[cfg(target_arch = "aarch64")]
        let reset_operations = [VmOperation::ResetVcpu];

        for reset_operation in reset_operations {
            let path = simple_guest_as_pathbuf();
            let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
                .unwrap()
                .evolve()
                .unwrap();
            let fault_plan = target.vm.inject_vm_faults([reset_operation]);

            let error = target.restore(snapshot.clone()).unwrap_err();
            assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
            assert!(target.status().is_poisoned());
            assert!(fault_plan.is_consumed());
            let (snapshot_mappings, scratch_mapping) = target.vm.base_mapping_state();
            assert!(!snapshot_mappings.is_empty());
            assert_eq!(
                scratch_mapping,
                Some((
                    target.mem_mgr.scratch_mem.base_addr(),
                    target.mem_mgr.scratch_mem.mem_size(),
                ))
            );

            target.restore(snapshot.clone()).unwrap();
            assert_eq!(target.status(), SandboxStatus::Ready);
            assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
        }
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_capture_page_table_switch_failure_is_recoverable() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let recovery_snapshot = sandbox.snapshot().unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();

        let fault_plan = sandbox.vm.inject_vm_faults([VmOperation::SetSregs]);

        let error = sandbox.snapshot().err().unwrap();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(sandbox.status().is_poisoned());
        assert!(fault_plan.is_consumed());

        sandbox.restore(recovery_snapshot).unwrap();
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 0);
    }

    #[test]
    #[cfg(not(gdb))]
    fn snapshot_capture_does_not_reset_vcpu() {
        #[cfg(target_arch = "x86_64")]
        let reset_operations = [
            VmOperation::SetRegs,
            VmOperation::SetDebugRegs,
            VmOperation::ResetXsave,
            VmOperation::SetMsrs,
        ];
        #[cfg(target_arch = "aarch64")]
        let reset_operations = [VmOperation::ResetVcpu];

        for resize in [false, true] {
            for reset_operation in reset_operations {
                let path = simple_guest_as_pathbuf();
                let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
                    .unwrap()
                    .evolve()
                    .unwrap();
                sandbox.call::<i32>("AddToStatic", 42i32).unwrap();
                let mut options = SnapshotOptions::default();
                if resize {
                    options = scratch(sandbox.mem_mgr.layout.get_scratch_size() * 2);
                }
                let fault_plan = sandbox.vm.inject_vm_faults([reset_operation]);

                sandbox.snapshot_with_options(&options).unwrap();

                assert!(!fault_plan.is_consumed());
                assert_eq!(sandbox.status(), SandboxStatus::Ready);
            }
        }
    }

    #[test]
    fn snapshot_capture_reclaims_internal_scratch_pages() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        sandbox.call::<i32>("AddToStatic", 42i32).unwrap();

        sandbox.snapshot().unwrap();

        let allocator_offset = sandbox.mem_mgr.scratch_mem.mem_size()
            - hyperlight_common::layout::SCRATCH_TOP_ALLOCATOR_OFFSET as usize;
        assert_eq!(
            sandbox
                .mem_mgr
                .scratch_mem
                .read::<u64>(allocator_offset)
                .unwrap(),
            sandbox.mem_mgr.first_free_scratch_gpa()
        );
    }

    #[test]
    fn snapshot_capture_zeroes_reclaimed_scratch() {
        let path = simple_guest_as_pathbuf();
        let mut sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let page_gva = 0x4000_0000_u64;
        let page_size = hyperlight_common::vmem::PAGE_SIZE;
        assert!(sandbox.call::<bool>("MapZeroInitPage", page_gva).unwrap());
        let allocator_offset = sandbox.mem_mgr.scratch_mem.mem_size()
            - hyperlight_common::layout::SCRATCH_TOP_ALLOCATOR_OFFSET as usize;
        let used_end = sandbox
            .mem_mgr
            .scratch_mem
            .read::<u64>(allocator_offset)
            .unwrap();
        let before = sandbox
            .mem_mgr
            .scratch_mem
            .with_contents(|scratch| scratch.to_vec())
            .unwrap();
        sandbox.snapshot().unwrap();

        let scratch_base =
            hyperlight_common::layout::scratch_base_gpa(sandbox.mem_mgr.scratch_mem.mem_size());
        let free_start =
            usize::try_from(sandbox.mem_mgr.first_free_scratch_gpa() - scratch_base).unwrap();
        let free_end = usize::try_from(used_end - scratch_base).unwrap();
        let after = sandbox
            .mem_mgr
            .scratch_mem
            .with_contents(|scratch| scratch.to_vec())
            .unwrap();
        assert!(before[free_start..free_end].iter().any(|&byte| byte != 0));
        assert!(after[free_start..free_end].iter().all(|&byte| byte == 0));

        let page = sandbox
            .call::<Vec<u8>>("ReadMappedBuffer", (page_gva, page_size as u64, false))
            .unwrap();
        assert_eq!(page, vec![0; page_size]);
    }

    /// The guest writes the allocator value that bounds install's scratch zeroing.
    /// Out-of-range values must not zero memory outside free scratch.
    #[test]
    fn snapshot_capture_clamps_guest_allocator_value() {
        use hyperlight_common::layout::{
            SCRATCH_TOP_ALLOCATOR_OFFSET, SCRATCH_TOP_SIZE_OFFSET, scratch_base_gpa,
        };

        for allocator in [0, u64::MAX] {
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            sbox.snapshot().unwrap();
            let scratch_size = sbox.mem_mgr.scratch_mem.mem_size();
            let first_free = sbox.mem_mgr.first_free_scratch_gpa();
            let marker_offset =
                usize::try_from(first_free - scratch_base_gpa(scratch_size)).unwrap();
            let marker = 0x1234_5678_9abc_def0_u64;
            let scratch = &sbox.mem_mgr.scratch_mem;
            scratch.write(marker_offset, marker).unwrap();
            scratch
                .write(
                    scratch_size - SCRATCH_TOP_ALLOCATOR_OFFSET as usize,
                    allocator,
                )
                .unwrap();
            // The getter holds a corrupt allocator to the scratch the guest
            // can allocate.
            let arena = sbox.mem_mgr.layout.get_transport_arena().base_addr();
            let allocated = if allocator == 0 {
                0
            } else {
                arena - first_free
            };
            assert_eq!(sbox.scratch_allocated_bytes().unwrap(), allocated);

            // `map_region` drops the cached snapshot without running the guest.
            let map_mem = allocate_guest_memory();
            let region = region_for_memory(&map_mem, 0x200000000_usize, MemoryRegionFlags::READ);
            // SAFETY: `map_mem` remains alive until capture removes the mapping.
            unsafe { sbox.map_region(&region).unwrap() };
            sbox.snapshot().unwrap();

            let scratch = &sbox.mem_mgr.scratch_mem;
            assert_eq!(sbox.mem_mgr.first_free_scratch_gpa(), first_free);
            let expected = if allocator == 0 { marker } else { 0 };
            assert_eq!(scratch.read::<u64>(marker_offset).unwrap(), expected);
            assert_eq!(
                scratch
                    .read::<u64>(scratch_size - SCRATCH_TOP_SIZE_OFFSET as usize)
                    .unwrap(),
                scratch_size as u64
            );
            assert_eq!(
                sbox.call::<String>("Echo", "hello\n".to_string()).unwrap(),
                "hello\n"
            );
        }
    }

    #[test]
    #[cfg(all(target_arch = "x86_64", not(gdb)))]
    fn snapshot_restore_msr_failure_is_recoverable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 42i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let fault_plan = target.vm.inject_vm_faults([VmOperation::SetMsrs]);

        let error = target.restore(snapshot.clone()).unwrap_err();
        assert!(matches!(error, HyperlightError::HyperlightVmError(_)));
        assert!(target.status().is_poisoned());
        assert!(fault_plan.is_consumed());
        let (snapshot_mappings, scratch_mapping) = target.vm.base_mapping_state();
        assert!(!snapshot_mappings.is_empty());
        assert_eq!(
            scratch_mapping,
            Some((
                target.mem_mgr.scratch_mem.base_addr(),
                target.mem_mgr.scratch_mem.mem_size(),
            ))
        );

        target.restore(snapshot).unwrap();
        assert_eq!(target.status(), SandboxStatus::Ready);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
    }

    #[test]
    fn snapshot_restore_accepts_different_configured_layout() {
        type Configure = fn(&mut SandboxConfiguration);
        type LayoutValue = fn(&crate::mem::layout::SandboxMemoryLayout) -> usize;
        let cases: &[(&str, Configure, LayoutValue)] = &[
            (
                "G2H queue size",
                |cfg| cfg.set_g2h_queue_size(128),
                |layout| layout.get_g2h_queue_size(),
            ),
            (
                "H2G queue size",
                |cfg| cfg.set_h2g_queue_size(64),
                |layout| layout.get_h2g_queue_size(),
            ),
            (
                "G2H buffer size",
                |cfg| cfg.set_g2h_buffer_size(0x2000),
                |layout| layout.get_g2h_buffer_size(),
            ),
            (
                "H2G buffer size",
                |cfg| cfg.set_h2g_buffer_size(0x2000),
                |layout| layout.get_h2g_buffer_size(),
            ),
            (
                "G2H pool pages",
                |cfg| cfg.set_g2h_pool_pages(16),
                |layout| layout.get_g2h_pool_pages(),
            ),
            (
                "H2G pool pages",
                |cfg| cfg.set_h2g_pool_pages(16),
                |layout| layout.get_h2g_pool_pages(),
            ),
            (
                "scratch",
                |cfg| cfg.set_scratch_size(0x90_000),
                |layout| layout.get_scratch_size(),
            ),
        ];

        for (name, configure, layout_value) in cases {
            for incoming_is_larger in [true, false] {
                let mut custom_cfg = SandboxConfiguration::default();
                configure(&mut custom_cfg);
                let (source_cfg, target_cfg) = if incoming_is_larger {
                    (custom_cfg, SandboxConfiguration::default())
                } else {
                    (SandboxConfiguration::default(), custom_cfg)
                };

                let path = simple_guest_as_pathbuf();
                let mut source =
                    UninitializedSandbox::new(GuestBinary::FilePath(path), Some(source_cfg))
                        .unwrap()
                        .evolve()
                        .unwrap();

                let path = simple_guest_as_pathbuf();
                let mut target =
                    UninitializedSandbox::new(GuestBinary::FilePath(path), Some(target_cfg))
                        .unwrap()
                        .evolve()
                        .unwrap();

                let source_value = layout_value(&source.mem_mgr.layout);
                assert_ne!(source_value, layout_value(&target.mem_mgr.layout));

                source.call::<i32>("AddToStatic", 42i32).unwrap();
                target
                    .restore(source.snapshot().unwrap())
                    .unwrap_or_else(|err| panic!("restore with different {name} layout: {err}"));
                assert_eq!(layout_value(&target.mem_mgr.layout), source_value);
                assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
            }
        }
    }

    #[test]
    fn snapshot_restore_recovers_oom_with_larger_scratch() {
        let mut source_cfg = SandboxConfiguration::default();
        source_cfg.set_scratch_size(0x200_000);
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(source_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();

        assert!(target.call::<()>("ExhaustHeap", ()).is_err());
        assert!(target.status().is_poisoned());

        target.restore(snapshot).unwrap();
        assert!(!target.status().is_poisoned());
        target
            .call::<()>("AllocAndWritePattern", 0x100_000u64)
            .unwrap();
    }

    #[test]
    fn snapshot_restore_applies_smaller_scratch_limit() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let snapshot = source.snapshot().unwrap();

        let mut target_cfg = SandboxConfiguration::default();
        target_cfg.set_scratch_size(0x200_000);
        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(target_cfg))
            .unwrap()
            .evolve()
            .unwrap();

        target
            .call::<()>("AllocAndWritePattern", 0x100_000u64)
            .unwrap();
        target.restore(snapshot).unwrap();
        assert_eq!(
            target.mem_mgr.layout.get_scratch_size(),
            SandboxConfiguration::DEFAULT_SCRATCH_SIZE
        );
        assert!(
            target
                .call::<()>("AllocAndWritePattern", 0x100_000u64)
                .is_err()
        );
        assert!(target.status().is_poisoned());
    }

    #[test]
    fn snapshot_restore_applies_smaller_h2g_capacity() {
        let mut source_cfg = SandboxConfiguration::default();
        source_cfg.set_scratch_size(1024 * 1024);
        source_cfg.set_h2g_pool_pages(4);
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(source_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        let snapshot = source.snapshot().unwrap();
        let mut target_cfg = SandboxConfiguration::default();
        target_cfg.set_scratch_size(1024 * 1024);
        target_cfg.set_h2g_pool_pages(8);
        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(target_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        let large = "x".repeat(4 * hyperlight_common::vmem::PAGE_SIZE);

        assert_eq!(target.call::<String>("Echo", large.clone()).unwrap(), large);
        target.restore(snapshot).unwrap();
        assert_eq!(target.mem_mgr.layout.get_h2g_pool_pages(), 4);
        let error = target.call::<String>("Echo", large).unwrap_err();
        assert!(error.to_string().contains("H2G capacity"));
        assert!(!target.status().is_poisoned());
        assert_eq!(
            target.call::<String>("Echo", "small".to_string()).unwrap(),
            "small"
        );
    }

    #[test]
    fn snapshot_restore_alternates_different_layouts() {
        let mut small_cfg = SandboxConfiguration::default();
        small_cfg.set_scratch_size(0x70_000);
        let path = simple_guest_as_pathbuf();
        let mut small = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(small_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        small.call::<i32>("AddToStatic", 11i32).unwrap();
        let small_snapshot = small.snapshot().unwrap();

        let mut large_cfg = SandboxConfiguration::default();
        large_cfg.set_scratch_size(0x90_000);
        let path = simple_guest_as_pathbuf();
        let mut large = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(large_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        large.call::<i32>("AddToStatic", 22i32).unwrap();
        let large_snapshot = large.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();

        target.restore(small_snapshot.clone()).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 11);
        assert_eq!(target.mem_mgr.layout.get_scratch_size(), 0x70_000);

        target.restore(large_snapshot).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 22);
        assert_eq!(target.mem_mgr.layout.get_scratch_size(), 0x90_000);

        target.restore(small_snapshot).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 11);
        assert_eq!(target.mem_mgr.layout.get_scratch_size(), 0x70_000);
    }

    #[test]
    fn snapshot_restore_replaces_rust_guest_with_c_guest() {
        let mut source =
            UninitializedSandbox::new(GuestBinary::FilePath(c_simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        let mut target =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();

        assert_eq!(source.call::<i32>("StackAllocate", 256i32).unwrap(), 256);
        assert_eq!(target.call::<i32>("AddToStatic", 17i32).unwrap(), 17);
        target.set_pt_root_finder(Box::new(|_, _, root| Ok(vec![root])));
        assert!(target.pt_root_finder.is_some());

        assert_ne!(
            source.mem_mgr.layout.code_size(),
            target.mem_mgr.layout.code_size()
        );

        let snapshot = source.snapshot().unwrap();
        target.restore(snapshot).unwrap();
        assert_eq!(target.call::<i32>("StackAllocate", 512i32).unwrap(), 512);
        assert!(matches!(
            target.call::<i32>("GetStatic", ()),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "GetStatic"
        ));
    }

    #[test]
    fn active_page_table_root_is_first() {
        const ACTIVE: u64 = 0x1000;
        const OTHER: u64 = 0x2000;

        assert_eq!(
            normalize_page_table_roots(vec![OTHER, ACTIVE, ACTIVE], ACTIVE),
            vec![ACTIVE, OTHER]
        );
        assert_eq!(
            normalize_page_table_roots(vec![OTHER, OTHER], ACTIVE),
            vec![ACTIVE, OTHER]
        );
        assert_eq!(
            normalize_page_table_roots(vec![OTHER], ACTIVE),
            vec![ACTIVE, OTHER]
        );
        assert_eq!(normalize_page_table_roots(Vec::new(), ACTIVE), vec![ACTIVE]);
    }

    #[test]
    fn page_table_root_finder_reads_snapshot_memory() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let base = crate::mem::layout::SandboxMemoryLayout::BASE_ADDRESS as u64;
        let mut expected = [0; 16];
        sandbox
            .mem_mgr
            .shared_mem
            .read_snapshot_gpa(base, &mut expected)
            .unwrap();
        let invoked = Arc::new(AtomicBool::new(false));
        let callback_invoked = invoked.clone();
        sandbox.set_pt_root_finder(Box::new(move |snapshot, _, root| {
            let mut bytes = [0; 16];
            snapshot.read_exact(base, &mut bytes)?;
            assert_eq!(bytes, expected);
            callback_invoked.store(true, Ordering::Relaxed);
            Ok(vec![root])
        }));

        sandbox.snapshot().unwrap();
        assert!(invoked.load(Ordering::Relaxed));
    }

    #[test]
    fn page_table_root_finder_error_aborts_snapshot() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        sandbox.set_pt_root_finder(Box::new(|_, _, _| {
            Err(crate::new_error!("failed to discover page-table roots"))
        }));

        let error = sandbox.snapshot().err().unwrap();

        assert!(
            error
                .to_string()
                .contains("failed to discover page-table roots")
        );
        assert_eq!(sandbox.status(), SandboxStatus::Ready);
        assert!(sandbox.snapshot.is_none());
    }

    #[test]
    fn snapshot_restore_replaces_c_guest_with_rust_guest() {
        let mut source =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(source.call::<i32>("AddToStatic", 42i32).unwrap(), 42);
        let snapshot = source.snapshot().unwrap();

        let mut target =
            UninitializedSandbox::new(GuestBinary::FilePath(c_simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(target.call::<i32>("StackAllocate", 256i32).unwrap(), 256);

        target.restore(snapshot).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
        assert!(matches!(
            target.call::<i32>("StackAllocate", 512i32),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "StackAllocate"
        ));
    }

    #[test]
    fn snapshot_restore_alternates_c_and_rust_guests() {
        let mut c_source =
            UninitializedSandbox::new(GuestBinary::FilePath(c_simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(c_source.call::<i32>("StackAllocate", 256i32).unwrap(), 256);
        let c_snapshot = c_source.snapshot().unwrap();

        let mut rust_source =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        rust_source.call::<i32>("AddToStatic", 42i32).unwrap();
        let rust_snapshot = rust_source.snapshot().unwrap();

        let mut target =
            UninitializedSandbox::new(GuestBinary::FilePath(c_simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        assert_eq!(target.call::<i32>("StackAllocate", 256i32).unwrap(), 256);

        target.restore(rust_snapshot).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
        assert!(matches!(
            target.call::<i32>("StackAllocate", 512i32),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "StackAllocate"
        ));

        target.restore(c_snapshot).unwrap();
        assert_eq!(target.call::<i32>("StackAllocate", 512i32).unwrap(), 512);
        assert!(matches!(
            target.call::<i32>("GetStatic", ()),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "GetStatic"
        ));
    }

    #[test]
    fn snapshot_restore_keeps_target_host_function_implementation() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
        source
            .register_host_function("Echo42", || Ok(1i64))
            .unwrap();
        let mut source = source.evolve().unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
        target
            .register_host_function("Echo42", || Ok(42i64))
            .unwrap();
        let mut target = target.evolve().unwrap();

        target.restore(snapshot).unwrap();
        assert_eq!(
            target
                .call::<i64>(
                    "CallGivenParamlessHostFuncThatReturnsI64",
                    "Echo42".to_string(),
                )
                .unwrap(),
            42
        );
    }

    #[test]
    fn snapshot_restore_recovers_poison_with_different_guest() {
        let mut source =
            UninitializedSandbox::new(GuestBinary::FilePath(c_simple_guest_as_pathbuf()), None)
                .unwrap()
                .evolve()
                .unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        assert!(target.call::<()>("ExhaustHeap", ()).is_err());
        assert!(target.status().is_poisoned());

        target.restore(snapshot).unwrap();
        assert!(!target.status().is_poisoned());
        assert_eq!(target.call::<i32>("StackAllocate", 512i32).unwrap(), 512);
        assert!(matches!(
            target.call::<i32>("GetStatic", ()),
            Err(HyperlightError::GuestError(
                ErrorCode::GuestFunctionNotFound,
                name
            )) if name == "GetStatic"
        ));
    }

    /// Validation runs before any memory or vCPU mutation, so a
    /// rejected `restore` leaves the target usable.
    #[test]
    fn snapshot_restore_failure_leaves_target_usable() {
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
        source
            .register_host_function("Add", |a: i32, b: i32| Ok(a + b))
            .unwrap();
        let mut source = source.evolve().unwrap();

        let map_mem = allocate_guest_memory();
        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();

        target.call::<i32>("AddToStatic", 5i32).unwrap();
        let guest_base = 0x200000000_usize;
        let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` is page-aligned and outlives every use of `target`.
        unsafe { target.map_region(&region).unwrap() };
        target
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    guest_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    true,
                ),
            )
            .unwrap();
        let cached_snapshot = target.snapshot().unwrap();
        let bad_snapshot = source.snapshot().unwrap();
        let err = target.restore(bad_snapshot);
        assert!(matches!(
            err,
            Err(HyperlightError::SnapshotHostFunctionMismatch { missing, .. })
                if missing.iter().any(|name| name == "Add")
        ));

        assert!(Arc::ptr_eq(&target.snapshot().unwrap(), &cached_snapshot));
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert!(
            target
                .call::<bool>("CheckMapped", guest_base as u64)
                .unwrap()
        );
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 5);
        target.call::<i32>("AddToStatic", 3i32).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 8);

        let good_snapshot = target.snapshot().unwrap();
        target.call::<i32>("AddToStatic", 100i32).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 108);
        target.restore(good_snapshot).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 8);
    }

    /// `snapshot.regions()` is empty post-compaction, so restore
    /// unmaps anything the target had mapped.
    #[test]
    fn snapshot_restore_across_sandboxes_target_has_mapped_regions() {
        let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        source.call::<i32>("AddToStatic", 23i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let map_mem = allocate_guest_memory();
        let guest_base = 0x200000000_usize;
        let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);
        unsafe { target.map_region(&region).unwrap() };
        assert_eq!(target.vm.get_mapped_regions().count(), 1);

        target.restore(snapshot).unwrap();
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 23);
    }

    #[test]
    fn snapshot_restore_unmaps_regions_overlapping_incoming_layout() {
        let mut source_cfg = SandboxConfiguration::default();
        source_cfg.set_scratch_size(0x90_000);
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(source_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 23i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        assert!(
            snapshot.snapshot_memory().gpa_span_len() > target.mem_mgr.shared_mem.gpa_span_len()
        );

        let map_mem = allocate_guest_memory();
        let guest_base = crate::mem::layout::SandboxMemoryLayout::BASE_ADDRESS
            + target.mem_mgr.shared_mem.gpa_span_len();
        let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` is page-aligned and outlives every use of `target`.
        unsafe { target.map_region(&region).unwrap() };

        target.restore(snapshot).unwrap();
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 23);
    }

    #[test]
    fn snapshot_restore_unmaps_region_overlapping_incoming_scratch() {
        let incoming_scratch_size = 0x90_000;
        let mut source_cfg = SandboxConfiguration::default();
        source_cfg.set_scratch_size(incoming_scratch_size);
        let path = simple_guest_as_pathbuf();
        let mut source = UninitializedSandbox::new(GuestBinary::FilePath(path), Some(source_cfg))
            .unwrap()
            .evolve()
            .unwrap();
        source.call::<i32>("AddToStatic", 23i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let path = simple_guest_as_pathbuf();
        let mut target = UninitializedSandbox::new(GuestBinary::FilePath(path), None)
            .unwrap()
            .evolve()
            .unwrap();
        let guest_base =
            hyperlight_common::layout::scratch_base_gpa(incoming_scratch_size) as usize;
        let target_scratch_base =
            hyperlight_common::layout::scratch_base_gpa(SandboxConfiguration::DEFAULT_SCRATCH_SIZE)
                as usize;
        let map_mem = allocate_guest_memory();
        assert!(guest_base + map_mem.mem_size() <= target_scratch_base);
        let region = region_for_memory(&map_mem, guest_base, MemoryRegionFlags::READ);
        // SAFETY: `map_mem` is page-aligned and outlives every use of `target`.
        unsafe { target.map_region(&region).unwrap() };

        target.restore(snapshot).unwrap();
        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 23);
    }

    /// Compacted snapshot data is reachable at the source's GVA even
    /// when the target had a different region mapped at a different
    /// GVA.
    #[test]
    fn snapshot_restore_across_sandboxes_both_have_different_mapped_regions() {
        let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let source_mem = allocate_guest_memory();
        let source_base = 0x200000000_usize;
        let source_region = region_for_memory(&source_mem, source_base, MemoryRegionFlags::READ);
        unsafe { source.map_region(&source_region).unwrap() };
        let orig_read = source
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    source_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    true,
                ),
            )
            .unwrap();
        source.call::<i32>("AddToStatic", 9i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let target_mem = allocate_guest_memory();
        let target_base = 0x300000000_usize;
        let target_region = region_for_memory(&target_mem, target_base, MemoryRegionFlags::READ);
        unsafe { target.map_region(&target_region).unwrap() };
        assert_eq!(target.vm.get_mapped_regions().count(), 1);

        target.restore(snapshot).unwrap();

        assert_eq!(target.vm.get_mapped_regions().count(), 0);
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 9);

        let new_read = target
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (
                    source_base as u64,
                    hyperlight_common::vmem::PAGE_SIZE as u64,
                    false,
                ),
            )
            .unwrap();
        assert_eq!(new_read, orig_read);
    }

    /// Repeated restore of the same snapshot is idempotent.
    #[test]
    fn snapshot_restore_across_sandboxes_repeated() {
        let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        source.call::<i32>("AddToStatic", 7i32).unwrap();
        let snapshot = source.snapshot().unwrap();

        let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        target.restore(snapshot.clone()).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 7);

        target.call::<i32>("AddToStatic", 1000i32).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 1007);

        target.restore(snapshot).unwrap();
        assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 7);
    }

    /// Test that snapshot restore properly resets vCPU debug registers. This test verifies
    /// that restore() calls reset_vcpu().
    #[test]
    fn snapshot_restore_resets_debug_registers() {
        let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let snapshot = sandbox.snapshot().unwrap();

        // Verify DR0 is initially 0 (clean state)
        let dr0_initial: u64 = sandbox.call("GetDr0", ()).unwrap();
        assert_eq!(dr0_initial, 0, "DR0 should initially be 0");

        // Dirty DR0 by setting it to a known non-zero value, avoiding
        // bits that are reserved in aarch64 DBGBVR0_EL1
        const DIRTY_VALUE: u64 = 0xFFFF_FEDC_7654_3210;
        sandbox.call::<()>("SetDr0", DIRTY_VALUE).unwrap();

        // Validate that DR0 was in fact dirtied
        #[cfg(not(hvf))]
        {
            // This check does not work on hvf, because it relies on
            // state being persisted across sandbox calls in a system
            // register that is not usually supported by Hyperlight
            // (DBGBVR0), whereas hvf may (if there is a lot of
            // contention on the system) destroy and re-create its
            // vcpu, preserving only the "supported" hyperlight state
            // msrs.
            //
            // We could disable this test entirely on hvf, but a test
            // that occasionally checks for what it is meant to is
            // probably better than one that never does.
            let dr0_dirty: u64 = sandbox.call("GetDr0", ()).unwrap();
            assert_eq!(
                dr0_dirty, DIRTY_VALUE,
                "DR0 should be dirty after SetDr0 call"
            );
        }

        // Restore to the snapshot - this should reset vCPU state including debug registers
        sandbox.restore(snapshot).unwrap();

        let dr0_after_restore: u64 = sandbox.call("GetDr0", ()).unwrap();
        assert_eq!(
            dr0_after_restore, 0,
            "DR0 should be 0 after restore (reset_vcpu should have been called)"
        );
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn snapshot_restore_resets_xcr0() {
        let mut sandbox: Sandbox = {
            let path = simple_guest_as_pathbuf();
            let u_sbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
            u_sbox.evolve().unwrap()
        };

        assert_eq!(sandbox.call::<u64>("ReadXcr0", ()).unwrap(), 1);
        let snapshot = sandbox.snapshot().unwrap();

        sandbox.call::<()>("WriteXcr0", 3u64).unwrap();
        assert_eq!(sandbox.call::<u64>("ReadXcr0", ()).unwrap(), 3);

        sandbox.restore(snapshot).unwrap();

        assert_eq!(
            sandbox.call::<u64>("ReadXcr0", ()).unwrap(),
            1,
            "restore must reset XCR0"
        );
    }

    /// Test that stale abort buffer bytes from a previous call don't
    /// leak into the next call.
    #[test]
    fn stale_abort_buffer_does_not_leak_across_calls() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        // Simulate a partial abort
        sbox.mem_mgr.abort_buffer.extend_from_slice(&[0xAA; 1020]);

        let res = sbox.call::<String>("Echo", "hello".to_string());
        assert!(
            res.is_ok(),
            "Expected Ok after stale abort buffer, got: {:?}",
            res.unwrap_err()
        );

        // The buffer should be empty after the call.
        assert!(
            sbox.mem_mgr.abort_buffer.is_empty(),
            "abort_buffer should be empty after a guest call"
        );
    }

    #[test]
    fn test_sandbox_creation_various_sizes() {
        let test_cases: [(&str, usize); 3] = [
            ("small (8MiB scratch)", SMALL_SCRATCH_SIZE),
            ("medium (64MiB scratch)", MEDIUM_SCRATCH_SIZE),
            ("large (256MiB scratch)", LARGE_SCRATCH_SIZE),
        ];

        for (name, scratch_size) in test_cases {
            let path = simple_guest_as_pathbuf();
            let sbox = SandboxBuilder::from_file(path)
                .scratch_size(scratch_size)
                .build()
                .unwrap_or_else(|e| panic!("Failed to create {} sandbox: {}", name, e));

            drop(sbox);
        }
    }

    /// Helper: create a Sandbox from the simple guest with default config.
    #[cfg(feature = "trace_guest")]
    fn sandbox_for_gva_tests() -> Sandbox {
        let path = simple_guest_as_pathbuf();
        SandboxBuilder::from_file(path).build().unwrap()
    }

    /// Helper: read memory at `gva` of length `len` from the guest side via
    /// `ReadMappedBuffer(gva, len, false)` and from the host side via
    /// `read_guest_memory_by_gva`, then assert both views are identical.
    #[cfg(feature = "trace_guest")]
    fn assert_gva_read_matches(sbox: &mut Sandbox, gva: u64, len: usize) {
        // Guest reads via its own page tables
        let expected: Vec<u8> = sbox
            .call("ReadMappedBuffer", (gva, len as u64, true))
            .unwrap();
        assert_eq!(expected.len(), len);

        // Host reads by walking the same page tables
        let root_pt = sbox.vm.get_root_pt().unwrap();
        let actual = sbox
            .mem_mgr
            .read_guest_memory_by_gva(gva, len, root_pt)
            .unwrap();

        assert_eq!(
            actual, expected,
            "read_guest_memory_by_gva at GVA {:#x} (len {}) differs from guest ReadMappedBuffer",
            gva, len,
        );
    }

    /// Test reading a small buffer (< 1 page) from guest memory via GVA.
    /// Uses the guest code section which is already identity-mapped.
    #[test]
    #[cfg(feature = "trace_guest")]
    fn read_guest_memory_by_gva_single_page() {
        let mut sbox = sandbox_for_gva_tests();
        let code_gva = sbox.mem_mgr.layout.get_guest_code_gva() as u64;
        assert_gva_read_matches(&mut sbox, code_gva, 128);
    }

    /// Test reading exactly one full page (4096 bytes) from guest memory.
    /// Uses the guest code section
    #[test]
    #[cfg(feature = "trace_guest")]
    fn read_guest_memory_by_gva_full_page() {
        let mut sbox = sandbox_for_gva_tests();
        let code_gva = sbox.mem_mgr.layout.get_guest_code_gva() as u64;
        assert_gva_read_matches(&mut sbox, code_gva, 4096);
    }

    /// Test that a read starting at an odd (non-page-aligned) address and
    /// spanning two page boundaries returns correct data.
    #[test]
    #[cfg(feature = "trace_guest")]
    fn read_guest_memory_by_gva_unaligned_cross_page() {
        let mut sbox = sandbox_for_gva_tests();
        let code_gva = sbox.mem_mgr.layout.get_guest_code_gva() as u64;
        // Start 1 byte before the second page boundary and read 4097 bytes
        // (spans 2 full page boundaries).
        let start = code_gva + 4096 - 1;
        println!(
            "Testing unaligned cross-page read starting at {:#x} spanning 4097 bytes",
            start
        );
        assert_gva_read_matches(&mut sbox, start, 4097);
    }

    /// Test reading exactly two full pages (8192 bytes) from guest memory.
    #[test]
    #[cfg(feature = "trace_guest")]
    fn read_guest_memory_by_gva_two_full_pages() {
        let mut sbox = sandbox_for_gva_tests();
        let code_gva = sbox.mem_mgr.layout.get_guest_code_gva() as u64;
        assert_gva_read_matches(&mut sbox, code_gva, 4096 * 2);
    }

    /// Test reading a region that spans across a page boundary: starts
    /// 100 bytes before the end of the first page and reads 200 bytes
    /// into the second page.
    #[test]
    #[cfg(feature = "trace_guest")]
    fn read_guest_memory_by_gva_cross_page_boundary() {
        let mut sbox = sandbox_for_gva_tests();
        let code_gva = sbox.mem_mgr.layout.get_guest_code_gva() as u64;
        // Start 100 bytes before the first page boundary, read across it.
        let start = code_gva + 4096 - 100;
        assert_gva_read_matches(&mut sbox, start, 200);
    }

    /// Helper: create a temp file with known content, padded to be
    /// at least page-aligned (4096 bytes). Returns the path and the
    /// *original* content bytes (before padding).
    fn create_test_file(name: &str, content: &[u8]) -> (std::path::PathBuf, Vec<u8>) {
        use std::io::Write;

        let page_size = page_size::get();
        let padded_len = content.len().max(page_size).div_ceil(page_size) * page_size + page_size;
        let mut padded = vec![0u8; padded_len];
        padded[..content.len()].copy_from_slice(content);

        let temp_dir = std::env::temp_dir();
        let path = temp_dir.join(name);
        let _ = std::fs::remove_file(&path); // clean up from previous runs
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&padded).unwrap();
        (path, content.to_vec())
    }

    /// Tests the basic `map_file_cow` flow: map a file, read its content
    /// from the guest, and verify it matches.
    #[test]
    fn test_map_file_cow_basic() {
        let expected = b"hello world from map_file_cow";
        let (path, expected_bytes) =
            create_test_file("hyperlight_test_map_file_cow_basic.bin", expected);

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let guest_base: u64 = 0x1_0000_0000;
        let mapped_size = sbox.map_file_cow(&path, guest_base).unwrap();
        assert!(mapped_size > 0, "mapped_size should be positive");
        assert!(
            mapped_size >= expected.len() as u64,
            "mapped_size should be >= file content length"
        );

        // Read the content back from the guest
        let actual: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, true),
            )
            .unwrap();

        assert_eq!(
            actual, expected_bytes,
            "Guest should read back the exact file content"
        );

        // Clean up
        let _ = std::fs::remove_file(&path);
    }

    /// Tests that `map_file_cow` enforces read-only access: writing to
    /// the mapped region from the guest should cause a MemoryAccessViolation.
    #[test]
    fn test_map_file_cow_read_only_enforcement() {
        let content = &[0xBB; 4096];
        let (path, _) = create_test_file("hyperlight_test_map_file_cow_readonly.bin", content);

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let guest_base: u64 = 0x1_0000_0000;
        sbox.map_file_cow(&path, guest_base).unwrap();

        // Writing to the mapped region should fail with MemoryAccessViolation
        let err = sbox
            .call::<bool>("WriteMappedBuffer", (guest_base, content.len() as u64))
            .unwrap_err();

        match err {
            HyperlightError::MemoryAccessViolation(addr, ..) if addr == guest_base => {}
            _ => panic!(
                "Expected MemoryAccessViolation at guest_base, got: {:?}",
                err
            ),
        };

        // Clean up
        let _ = std::fs::remove_file(&path);
    }

    /// Tests that `map_file_cow` returns `PoisonedSandbox` when the
    /// sandbox is poisoned.
    #[test]
    fn test_map_file_cow_poisoned() {
        let (path, _) = create_test_file("hyperlight_test_map_file_cow_poison.bin", &[0xCC; 4096]);

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let snapshot = sbox.snapshot().unwrap();

        // Poison the sandbox
        let _ = sbox
            .call::<()>("guest_panic", "hello".to_string())
            .unwrap_err();
        assert!(sbox.status().is_poisoned());

        // map_file_cow should fail with PoisonedSandbox
        let err = sbox.map_file_cow(&path, 0x1_0000_0000).unwrap_err();
        assert!(matches!(err, HyperlightError::PoisonedSandbox));

        // Restore and verify map_file_cow works again
        sbox.restore(snapshot).unwrap();
        assert_eq!(sbox.status(), SandboxStatus::Ready);
        let result = sbox.map_file_cow(&path, 0x1_0000_0000);
        assert!(result.is_ok());

        let _ = std::fs::remove_file(&path);
    }

    /// Tests that two separate sandboxes can map the same file
    /// simultaneously and both read it correctly.
    #[test]
    fn test_map_file_cow_multi_vm_same_file() {
        let expected = b"shared file content across VMs";
        let (path, expected_bytes) =
            create_test_file("hyperlight_test_map_file_cow_multi_vm.bin", expected);

        let guest_base: u64 = 0x1_0000_0000;

        let mut sbox1 = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let mut sbox2 = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        // Map the same file into both sandboxes
        sbox1.map_file_cow(&path, guest_base).unwrap();
        sbox2.map_file_cow(&path, guest_base).unwrap();

        // Both should read the correct content
        let actual1: Vec<u8> = sbox1
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, true),
            )
            .unwrap();
        let actual2: Vec<u8> = sbox2
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, true),
            )
            .unwrap();

        assert_eq!(
            actual1, expected_bytes,
            "Sandbox 1 should read correct content"
        );
        assert_eq!(
            actual2, expected_bytes,
            "Sandbox 2 should read correct content"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Tests that multiple threads can each create a sandbox, map the
    /// same file, read it, and drop without errors.
    #[test]
    fn test_map_file_cow_multi_vm_threaded() {
        let expected = b"threaded file mapping test data";
        let (path, expected_bytes) =
            create_test_file("hyperlight_test_map_file_cow_threaded.bin", expected);

        const NUM_THREADS: usize = 5;
        let path = Arc::new(path);
        let expected_bytes = Arc::new(expected_bytes);
        let barrier = Arc::new(Barrier::new(NUM_THREADS));
        let mut handles = vec![];

        for _ in 0..NUM_THREADS {
            let path = path.clone();
            let expected_bytes = expected_bytes.clone();
            let barrier = barrier.clone();

            handles.push(thread::spawn(move || {
                barrier.wait();

                let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                    .build()
                    .unwrap();

                let guest_base: u64 = 0x1_0000_0000;
                sbox.map_file_cow(&path, guest_base).unwrap();

                let actual: Vec<u8> = sbox
                    .call(
                        "ReadMappedBuffer",
                        (guest_base, expected_bytes.len() as u64, true),
                    )
                    .unwrap();

                assert_eq!(actual, *expected_bytes);
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let _ = std::fs::remove_file(&*path);
    }

    /// Tests that file cleanup works after dropping a sandbox that used
    /// `map_file_cow` — the file should be deletable (no leaked handles).
    #[test]
    #[cfg(target_os = "windows")]
    fn test_map_file_cow_cleanup_no_handle_leak() {
        let (path, _) = create_test_file("hyperlight_test_map_file_cow_cleanup.bin", &[0xDD; 4096]);

        {
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            sbox.map_file_cow(&path, 0x1_0000_0000).unwrap();
            // sandbox dropped here
        }

        std::fs::remove_file(&path)
            .expect("File should be deletable after sandbox with map_file_cow is dropped");
    }

    /// Tests snapshot/restore cycle with map_file_cow:
    /// snapshot₁ (no file) → map file → snapshot₂ → restore₁ (unmapped)
    /// → restore₂ (data folded into snapshot).
    #[test]
    fn test_map_file_cow_snapshot_remapping_cycle() {
        let expected = b"snapshot remapping cycle test!";
        let (path, expected_bytes) =
            create_test_file("hyperlight_test_map_file_cow_snapshot_remap.bin", expected);

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let guest_base: u64 = 0x1_0000_0000;

        // 1. snapshot₁ — no file mapped
        let snapshot1 = sbox.snapshot().unwrap();

        // 2. Map the file
        sbox.map_file_cow(&path, guest_base).unwrap();

        // Verify we can read it
        let actual: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, true),
            )
            .unwrap();
        assert_eq!(actual, expected_bytes);

        // 3. snapshot₂ — file mapped (data folded into snapshot)
        let snapshot2 = sbox.snapshot().unwrap();

        // 4. Restore to snapshot₁ — file should be unmapped
        sbox.restore(snapshot1.clone()).unwrap();
        let is_mapped: bool = sbox.call("CheckMapped", (guest_base,)).unwrap();
        assert!(
            !is_mapped,
            "Region should be unmapped after restoring to snapshot₁"
        );

        // 5. Restore to snapshot₂ — data should still be readable
        //    (folded into snapshot memory, not the original file mapping)
        sbox.restore(snapshot2).unwrap();
        let is_mapped: bool = sbox.call("CheckMapped", (guest_base,)).unwrap();
        assert!(
            is_mapped,
            "Region should be mapped after restoring to snapshot₂"
        );
        let actual2: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, false),
            )
            .unwrap();
        assert_eq!(
            actual2, expected_bytes,
            "Data should be intact after snapshot₂ restore"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Tests that snapshot correctly captures map_file_cow data and
    /// restore brings it back.
    #[test]
    fn test_map_file_cow_snapshot_restore() {
        let expected = b"snapshot restore basic test!!";
        let (path, expected_bytes) =
            create_test_file("hyperlight_test_map_file_cow_snap_restore.bin", expected);

        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let guest_base: u64 = 0x1_0000_0000;
        sbox.map_file_cow(&path, guest_base).unwrap();

        // Read the content to verify mapping works
        let actual: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, true),
            )
            .unwrap();
        assert_eq!(actual, expected_bytes);

        // Take snapshot — folds file data into snapshot memory
        let snapshot = sbox.snapshot().unwrap();

        // Restore — the file-backed region is unmapped but data is in snapshot
        sbox.restore(snapshot).unwrap();

        // Data should still be readable from snapshot memory
        let actual2: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, false),
            )
            .unwrap();
        assert_eq!(
            actual2, expected_bytes,
            "Data should be readable after restore from snapshot"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Tests the deferred `map_file_cow` flow: map a file on
    /// `UninitializedSandbox` (before evolve), then evolve and verify
    /// the guest can read the mapped content.
    #[test]
    fn test_map_file_cow_deferred_basic() {
        let expected = b"deferred map_file_cow test data";
        let (path, expected_bytes) =
            create_test_file("hyperlight_test_map_file_cow_deferred.bin", expected);

        let guest_base: u64 = 0x1_0000_0000;

        let mut u_sbox =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap();

        // Map the file before evolving — this defers the VM-side work.
        let mapped_size = u_sbox.map_file_cow(&path, guest_base).unwrap();
        assert!(mapped_size > 0, "mapped_size should be positive");
        assert!(
            mapped_size >= expected.len() as u64,
            "mapped_size should be >= file content length"
        );

        // Evolve — deferred mappings are applied during this step.
        let mut sbox = u_sbox.evolve().unwrap();

        // Verify the guest can read the mapped content.
        let actual: Vec<u8> = sbox
            .call(
                "ReadMappedBuffer",
                (guest_base, expected_bytes.len() as u64, true),
            )
            .unwrap();

        assert_eq!(
            actual, expected_bytes,
            "Guest should read back the exact file content after deferred mapping"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Tests that dropping an `UninitializedSandbox` with pending
    /// deferred file mappings does not leak or crash — the
    /// `PreparedFileMapping::Drop` should clean up host resources.
    #[test]
    fn test_map_file_cow_deferred_drop_without_evolve() {
        let (path, _) = create_test_file(
            "hyperlight_test_map_file_cow_deferred_drop.bin",
            &[0xAA; 4096],
        );

        let guest_base: u64 = 0x1_0000_0000;

        {
            let mut u_sbox =
                UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                    .unwrap();

            u_sbox.map_file_cow(&path, guest_base).unwrap();
            // u_sbox dropped here without evolving — PreparedFileMapping::drop
            // should clean up host-side OS resources.
        }

        // If we get here without a crash/hang, cleanup worked.
        // On Windows, also verify the file handle was released.
        #[cfg(target_os = "windows")]
        std::fs::remove_file(&path)
            .expect("File should be deletable after dropping UninitializedSandbox");
        #[cfg(not(target_os = "windows"))]
        let _ = std::fs::remove_file(&path);
    }

    /// Tests that `prepare_file_cow` rejects unaligned `guest_base`
    /// addresses eagerly, before allocating any OS resources.
    #[test]
    fn test_map_file_cow_unaligned_guest_base() {
        let (path, _) =
            create_test_file("hyperlight_test_map_file_cow_unaligned.bin", &[0xBB; 4096]);

        let mut u_sbox =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap();

        // Use an intentionally unaligned address (page_size + 1).
        let unaligned_base: u64 = (page_size::get() + 1) as u64;
        let result = u_sbox.map_file_cow(&path, unaligned_base);
        assert!(
            result.is_err(),
            "map_file_cow should reject unaligned guest_base"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// Tests that `prepare_file_cow` rejects empty files.
    #[test]
    fn test_map_file_cow_empty_file() {
        let temp_dir = std::env::temp_dir();
        let path = temp_dir.join("hyperlight_test_map_file_cow_empty.bin");
        let _ = std::fs::remove_file(&path);
        std::fs::File::create(&path).unwrap(); // create empty file

        let mut u_sbox =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap();

        let guest_base: u64 = 0x1_0000_0000;
        let result = u_sbox.map_file_cow(&path, guest_base);
        assert!(result.is_err(), "map_file_cow should reject empty files");

        let _ = std::fs::remove_file(&path);
    }

    /// Tests that mapping two files to overlapping GPA ranges is rejected.
    #[test]
    fn test_map_file_cow_overlapping_mappings() {
        let (path1, _) =
            create_test_file("hyperlight_test_map_file_cow_overlap1.bin", &[0xAA; 4096]);
        let (path2, _) =
            create_test_file("hyperlight_test_map_file_cow_overlap2.bin", &[0xBB; 4096]);

        let guest_base: u64 = 0x1_0000_0000;

        let mut u_sbox =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap();

        // First mapping should succeed.
        u_sbox.map_file_cow(&path1, guest_base).unwrap();

        // Second mapping at the same address should fail (overlap).
        let result = u_sbox.map_file_cow(&path2, guest_base);
        assert!(
            result.is_err(),
            "map_file_cow should reject overlapping guest address ranges"
        );

        let _ = std::fs::remove_file(&path1);
        let _ = std::fs::remove_file(&path2);
    }

    /// Tests that `map_file_cow` rejects a guest_base that overlaps
    /// the sandbox's shared memory region.
    #[test]
    fn test_map_file_cow_shared_mem_overlap() {
        let (path, _) = create_test_file(
            "hyperlight_test_map_file_cow_overlap_shm.bin",
            &[0xCC; 4096],
        );

        let mut u_sbox =
            UninitializedSandbox::new(GuestBinary::FilePath(simple_guest_as_pathbuf()), None)
                .unwrap();

        // Use BASE_ADDRESS itself — smack in the middle of shared memory.
        let base_addr = crate::mem::layout::SandboxMemoryLayout::BASE_ADDRESS as u64;
        // page-align it (BASE_ADDRESS is 0x1000, already page-aligned)
        let result = u_sbox.map_file_cow(&path, base_addr);
        assert!(
            result.is_err(),
            "map_file_cow should reject guest_base inside shared memory"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(not(gdb))]
    fn map_region_failure_frees_its_slot() {
        let mem = allocate_guest_memory();
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();
        let region = region_for_memory(&mem, 0x200000000, MemoryRegionFlags::READ);
        let used_slots = sbox.vm.used_slot_count();
        let fault_plan = sbox
            .vm
            .inject_vm_faults([VmOperation::Map(MemoryRegionType::Heap)]);

        // SAFETY: `mem` outlives `sbox`.
        unsafe { sbox.map_region(&region) }.unwrap_err();
        assert!(fault_plan.is_consumed());
        assert_eq!(sbox.vm.used_slot_count(), used_slots);

        // SAFETY: `mem` outlives `sbox`.
        unsafe { sbox.map_region(&region).unwrap() };
        assert_eq!(sbox.vm.used_slot_count(), used_slots + 1);
    }

    #[test]
    fn map_region_rejects_overlapping_regions() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let mem1 = allocate_guest_memory();
        let mem2 = allocate_guest_memory();
        let guest_base: usize = 0x200000000;
        let region1 = region_for_memory(&mem1, guest_base, MemoryRegionFlags::READ);

        // First mapping should succeed
        unsafe { sbox.map_region(&region1).unwrap() };

        // Exact same range should fail
        let region2 = region_for_memory(&mem2, guest_base, MemoryRegionFlags::READ);
        let err = unsafe { sbox.map_region(&region2) }.unwrap_err();
        assert!(
            format!("{err:?}").contains("Overlapping"),
            "Expected Overlapping error, got: {err:?}"
        );
    }

    #[test]
    fn map_region_rejects_partial_overlap() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        // Use multi-page regions so partial overlap is geometrically possible
        let ps = page_size::get();
        let mem1 = page_aligned_memory(&vec![0xAA; ps * 2]); // 2 pages
        let mem2 = page_aligned_memory(&vec![0xBB; ps * 2]); // 2 pages
        let guest_base: usize = 0x200000000;
        let region1 = region_for_memory(&mem1, guest_base, MemoryRegionFlags::READ);

        unsafe { sbox.map_region(&region1).unwrap() };

        // region2 starts one page before region1, overlapping by one page
        let overlap_base = guest_base - ps;
        let region2 = region_for_memory(&mem2, overlap_base, MemoryRegionFlags::READ);
        let err = unsafe { sbox.map_region(&region2) }.unwrap_err();
        assert!(
            format!("{err:?}").contains("verlap"),
            "Expected overlap error for partial overlap, got: {err:?}"
        );
    }

    #[test]
    fn map_region_allows_adjacent_non_overlapping() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        let mem1 = allocate_guest_memory();
        let mem2 = allocate_guest_memory();
        let guest_base: usize = 0x200000000;
        let region1 = region_for_memory(&mem1, guest_base, MemoryRegionFlags::READ);
        let region_size = mem1.mem_size();

        unsafe { sbox.map_region(&region1).unwrap() };

        // Adjacent region (starts right after the first one ends) should succeed
        let adjacent_base = guest_base + region_size;
        let region2 = region_for_memory(&mem2, adjacent_base, MemoryRegionFlags::READ);
        unsafe { sbox.map_region(&region2).unwrap() };
    }

    #[test]
    fn map_region_rejects_overlap_with_snapshot() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        // Try to map at BASE_ADDRESS (0x1000) which overlaps the snapshot region
        let mem = allocate_guest_memory();
        let region = region_for_memory(
            &mem,
            crate::mem::layout::SandboxMemoryLayout::BASE_ADDRESS,
            MemoryRegionFlags::READ,
        );
        let err = unsafe { sbox.map_region(&region) }.unwrap_err();
        assert!(
            format!("{err:?}").contains("Overlapping"),
            "Expected Overlapping error for snapshot overlap, got: {err:?}"
        );
    }

    #[test]
    fn map_region_rejects_overlap_with_scratch() {
        let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
            .build()
            .unwrap();

        // The scratch region occupies the top of the GPA space
        let scratch_addr = hyperlight_common::layout::scratch_base_gpa(
            crate::sandbox::SandboxConfiguration::DEFAULT_SCRATCH_SIZE,
        ) as usize;
        let mem = allocate_guest_memory();
        let region = region_for_memory(&mem, scratch_addr, MemoryRegionFlags::READ);
        let err = unsafe { sbox.map_region(&region) }.unwrap_err();
        assert!(
            format!("{err:?}").contains("verlap"),
            "Expected overlap error for scratch region, got: {err:?}"
        );
    }

    #[cfg(target_arch = "x86_64")]
    mod msr_tests {
        use super::*;
        use crate::hypervisor::hyperlight_vm::{CreateHyperlightVmError, HyperlightVmError};
        use crate::hypervisor::regs::{
            MSR_APERF, MSR_BNDCFGS, MSR_CSTAR, MSR_DEBUGCTL, MSR_IA32_SSP,
            MSR_INTERRUPT_SSP_TABLE_ADDR, MSR_KERNEL_GS_BASE as KERNEL_GS_BASE, MSR_LSTAR,
            MSR_MPERF, MSR_MTRR_DEF_TYPE, MSR_MTRR_FIX64K_00000, MSR_PAT, MSR_PL0_SSP, MSR_PL1_SSP,
            MSR_PL2_SSP, MSR_PL3_SSP, MSR_S_CET, MSR_SFMASK, MSR_SPEC_CTRL, MSR_STAR,
            MSR_SYSENTER_CS as SYSENTER_CS, MSR_SYSENTER_EIP, MSR_SYSENTER_ESP, MSR_TSC,
            MSR_TSC_ADJUST, MSR_TSC_AUX, MSR_TSC_DEADLINE, MSR_TSX_CTRL, MSR_U_CET,
            MSR_UMWAIT_CONTROL, MSR_VIRT_SPEC_CTRL, MSR_XFD, MSR_XFD_ERR, MSR_XSS,
        };
        use crate::hypervisor::virtual_machine::{
            CreateVmError, RegisterError, ResetVcpuError, VmError,
        };
        use crate::sandbox::snapshot::Snapshot;

        fn assert_msr_not_declarable(error: &HyperlightError, expected: u32) {
            assert!(
                matches!(
                    error,
                    HyperlightError::HyperlightVmError(HyperlightVmError::Create(
                        CreateHyperlightVmError::Vm(VmError::CreateVm(
                            CreateVmError::MsrNotDeclarable { msr, .. }
                        ))
                    )) if *msr == expected
                ),
                "expected MsrNotAllowable for {expected:#x}, got: {error:?}"
            );
        }

        fn assert_snapshot_msr_index_invalid(error: &HyperlightError) {
            assert!(
                matches!(
                    error,
                    HyperlightError::HyperlightVmError(HyperlightVmError::Restore(
                        ResetVcpuError::Register(RegisterError::InvalidSnapshotMsrIndex { .. })
                    ))
                ),
                "expected InvalidSnapshotMsrIndex, got: {error:?}"
            );
        }

        #[test]
        fn kernel_gs_base_does_not_leak_through_swapgs() {
            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let original: u64 = sandbox.call("ReadKernelGsBaseViaSwapgs", ()).unwrap();
            let sentinel = if original == 0x0000_7AAA_5555_AAAA {
                0x0000_6BBB_4444_BBBB
            } else {
                0x0000_7AAA_5555_AAAA
            };
            let snapshot = sandbox.snapshot().unwrap();

            sandbox
                .call::<()>("WriteKernelGsBaseViaSwapgs", sentinel)
                .unwrap();
            assert_eq!(
                sandbox
                    .call::<u64>("ReadKernelGsBaseViaSwapgs", ())
                    .unwrap(),
                sentinel
            );

            sandbox.restore(snapshot).unwrap();
            assert_eq!(
                sandbox
                    .call::<u64>("ReadKernelGsBaseViaSwapgs", ())
                    .unwrap(),
                original,
                "KERNEL_GS_BASE leaked across restore"
            );
        }

        /// KVM ignores a host TSC write within one second of the value it
        /// expects, so restores closer together than that exercise the KVM path.
        /// The 500 ms gaps tolerate host stalls shorter than that.
        #[test]
        fn restore_rewinds_tsc() {
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            let snapshot = sbox.snapshot().unwrap();

            for restore in 0..3 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                let before: u64 = sbox.call("ReadTsc", ()).unwrap();
                sbox.restore(snapshot.clone()).unwrap();
                let after: u64 = sbox.call("ReadTsc", ()).unwrap();
                assert!(
                    after < before,
                    "restore {restore} did not rewind TSC (before={before}, after={after})"
                );
            }
        }

        /// KVM syncs a host TSC write of zero to the current offset.
        #[test]
        #[cfg(kvm)]
        fn restore_handles_zero_tsc() {
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            sbox.vm
                .restore_msrs(&[crate::hypervisor::regs::MsrEntry {
                    index: MSR_TSC,
                    value: 0,
                }])
                .unwrap();
            let tsc: u64 = sbox.call("ReadTsc", ()).unwrap();
            assert!(tsc < 1 << 62, "TSC jumped to {tsc:#x} after restoring zero");
        }

        #[test]
        fn snapshot_msr_values_survive_full_in_memory_lifecycle() {
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[KERNEL_GS_BASE])
                .unwrap()
                .build()
                .unwrap();
            let first = 0x1111;
            let second = 0x2222;
            let third = 0x3333;

            source
                .call::<()>("WriteMSR", (KERNEL_GS_BASE, first))
                .unwrap();
            assert_eq!(
                source.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                first
            );
            let first_snapshot = source.snapshot().unwrap();

            source
                .call::<()>("WriteMSR", (KERNEL_GS_BASE, second))
                .unwrap();
            assert_eq!(
                source.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                second
            );
            source.restore(first_snapshot.clone()).unwrap();
            assert_eq!(
                source.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                first
            );

            let mut clone = SandboxBuilder::from_snapshot(first_snapshot.clone())
                .guest_msrs(&[KERNEL_GS_BASE])
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(clone.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(), first);

            clone
                .call::<()>("WriteMSR", (KERNEL_GS_BASE, third))
                .unwrap();
            assert_eq!(clone.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(), third);
            let third_snapshot = clone.snapshot().unwrap();
            source.restore(third_snapshot.clone()).unwrap();
            assert_eq!(
                source.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                third
            );

            let mut second_clone = SandboxBuilder::from_snapshot(third_snapshot)
                .guest_msrs(&[KERNEL_GS_BASE])
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(
                second_clone.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                third
            );
            second_clone.restore(first_snapshot).unwrap();
            assert_eq!(
                second_clone.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                first
            );
        }

        #[test]
        fn equivalent_msr_configs_are_order_independent_across_sandboxes() {
            let source_order = [KERNEL_GS_BASE, SYSENTER_CS];
            let target_order = [SYSENTER_CS, KERNEL_GS_BASE];
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&source_order)
                .unwrap()
                .build()
                .unwrap();
            source
                .call::<()>("WriteMSR", (KERNEL_GS_BASE, 0x4444u64))
                .unwrap();
            assert_eq!(
                source.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                0x4444
            );
            source
                .call::<()>("WriteMSR", (SYSENTER_CS, 0x5555u64))
                .unwrap();
            assert_eq!(source.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), 0x5555);
            let snapshot = source.snapshot().unwrap();

            let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&target_order)
                .unwrap()
                .build()
                .unwrap();
            target
                .call::<()>("WriteMSR", (KERNEL_GS_BASE, 0xAAAAu64))
                .unwrap();
            assert_eq!(
                target.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                0xAAAA
            );
            target
                .call::<()>("WriteMSR", (SYSENTER_CS, 0xBBBBu64))
                .unwrap();
            assert_eq!(target.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), 0xBBBB);
            target.restore(snapshot.clone()).unwrap();
            assert_eq!(
                target.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                0x4444
            );
            assert_eq!(target.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), 0x5555);

            let mut clone = SandboxBuilder::from_snapshot(snapshot)
                .guest_msrs(&target_order)
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(
                clone.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                0x4444
            );
            assert_eq!(clone.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), 0x5555);
        }

        /// A restore succeeds when the destination declares a superset of the
        /// snapshot's guest MSRs. The snapshot's declared MSR keeps its saved
        /// value. An MSR the destination adds resets to the baseline.
        #[test]
        fn snapshot_restores_into_superset_guest_msrs() {
            const SYSENTER_ESP: u32 = 0x175;
            let sentinel: u64 = 0x1234;
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[SYSENTER_CS])
                .unwrap()
                .build()
                .unwrap();
            source
                .call::<()>("WriteMSR", (SYSENTER_CS, sentinel))
                .unwrap();
            let snapshot = source.snapshot().unwrap();

            let mut clone = SandboxBuilder::from_snapshot(snapshot.clone())
                .guest_msrs(&[SYSENTER_CS, SYSENTER_ESP])
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(clone.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), sentinel);
            let baseline: u64 = clone.call("ReadMSR", SYSENTER_ESP).unwrap();

            let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[SYSENTER_CS, SYSENTER_ESP])
                .unwrap()
                .build()
                .unwrap();
            target
                .call::<()>("WriteMSR", (SYSENTER_ESP, baseline ^ 0x55))
                .unwrap();
            target.restore(snapshot).unwrap();
            assert_eq!(
                target.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(),
                sentinel
            );
            // An MSR the destination adds resets to its baseline.
            assert_eq!(
                target.call::<u64>("ReadMSR", SYSENTER_ESP).unwrap(),
                baseline
            );
        }

        /// A restore is rejected when the snapshot captured an MSR the
        /// destination neither declares nor covers as a core MSR. The contract
        /// is the same on every backend. Both restore paths fail, and restore
        /// leaves the sandbox usable.
        #[test]
        fn snapshot_rejects_non_superset_guest_msrs() {
            const SYSENTER_ESP: u32 = 0x175;
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[SYSENTER_CS])
                .unwrap()
                .build()
                .unwrap();
            source
                .call::<()>("WriteMSR", (SYSENTER_CS, 0x1234u64))
                .unwrap();
            let snapshot = source.snapshot().unwrap();

            // A destination that declares nothing, and one that declares a
            // disjoint MSR, both reject because the snapshot's SYSENTER_CS is
            // neither declared by the destination nor a core MSR.
            for dest in [&[][..], &[SYSENTER_ESP][..]] {
                let err = SandboxBuilder::from_snapshot(snapshot.clone())
                    .guest_msrs(dest)
                    .unwrap()
                    .build()
                    .expect_err("from_snapshot must reject an unrestorable snapshot MSR");
                assert_snapshot_msr_index_invalid(&err);

                let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                    .guest_msrs(dest)
                    .unwrap()
                    .build()
                    .unwrap();
                let err = target
                    .restore(snapshot.clone())
                    .expect_err("restore must reject an unrestorable snapshot MSR");
                assert_snapshot_msr_index_invalid(&err);
                assert!(target.status().is_ready());
                assert_eq!(
                    target.call::<String>("Echo", "hi".to_string()).unwrap(),
                    "hi"
                );
            }
        }

        #[test]
        fn recreate_uses_declared_guest_msrs() {
            let sentinel: u64 = 0x1234;
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[SYSENTER_CS])
                .unwrap()
                .build()
                .unwrap();
            source
                .call::<()>("WriteMSR", (SYSENTER_CS, sentinel))
                .unwrap();
            let snapshot = source.snapshot().unwrap();

            let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[SYSENTER_CS])
                .unwrap()
                .build()
                .unwrap();
            target.recreate(snapshot).unwrap();
            assert_eq!(
                target.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(),
                sentinel
            );
        }

        /// The snapshot MSR check runs after the new VM exists. Its failure
        /// must not disturb the old VM or its interrupt handle.
        #[test]
        #[cfg(not(gdb))]
        fn recreate_failure_after_vm_creation_leaves_sandbox_unchanged() {
            let mut msr_source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[SYSENTER_CS])
                .unwrap()
                .build()
                .unwrap();
            msr_source
                .call::<()>("WriteMSR", (SYSENTER_CS, 0x1234u64))
                .unwrap();
            let msr_snapshot = msr_source.snapshot().unwrap();
            let snapshot = static_42_snapshot();
            let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            let interrupt_handle = target.interrupt_handle();
            make_unrecoverable(&mut target, snapshot.clone());

            let error = target.recreate(msr_snapshot).unwrap_err();
            assert_snapshot_msr_index_invalid(&error);
            assert_eq!(target.status(), SandboxStatus::Unrecoverable);
            assert!(!interrupt_handle.dropped());

            target.recreate(snapshot).unwrap();
            assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 42);
            assert_handle_kills_spin(&mut target, &interrupt_handle);
        }

        #[test]
        fn from_pre_init_snapshot_uses_local_msr_reset_set() {
            let mut config = SandboxConfiguration::default();
            config.guest_msrs(&[KERNEL_GS_BASE]).unwrap();
            let snapshot = Arc::new(
                Snapshot::from_binary(GuestBinary::FilePath(simple_guest_as_pathbuf()), config)
                    .unwrap(),
            );
            assert!(snapshot.msrs().is_none());

            let mut sandbox = SandboxBuilder::from_snapshot(snapshot.clone())
                .guest_msrs(&[KERNEL_GS_BASE])
                .unwrap()
                .build()
                .unwrap();
            let baseline: u64 = sandbox.call("ReadMSR", KERNEL_GS_BASE).unwrap();
            sandbox
                .call::<()>("WriteMSR", (KERNEL_GS_BASE, baseline ^ 0x55))
                .unwrap();
            assert_eq!(
                sandbox.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap(),
                baseline ^ 0x55
            );
        }

        #[test]
        #[cfg(kvm)]
        fn guest_cannot_enable_x2apic_through_apic_base() {
            use crate::hypervisor::regs::APIC_BASE_X2APIC_ENABLE;
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            const MSR_IA32_APIC_BASE: u32 = 0x1B;
            const MSR_X2APIC_BASE: u32 = 0x800;
            const APIC_BASE_DEFAULT: u64 = 0xFEE0_0900;

            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            let snapshot = sandbox.snapshot().unwrap();

            let x2apic_base = APIC_BASE_DEFAULT | APIC_BASE_X2APIC_ENABLE;
            let result = sandbox.call::<()>("WriteMSR", (MSR_IA32_APIC_BASE, x2apic_base));
            assert!(
                matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                "guest enabled x2APIC through APIC_BASE: {result:?}"
            );
            assert!(sandbox.status().is_poisoned());
            sandbox.restore(snapshot).unwrap();
            assert!(!sandbox.status().is_poisoned());

            let result = sandbox.call::<()>("WriteMSR", (MSR_X2APIC_BASE, 1u64));
            assert!(
                matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                "x2APIC MSR access succeeded after restore: {result:?}"
            );
            assert!(sandbox.status().is_poisoned());
        }

        #[test]
        #[cfg(kvm)]
        fn denied_msr_access_poisons_sandbox() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            match get_available_hypervisor() {
                Some(HypervisorType::Kvm) => {}
                _ => {
                    return;
                }
            }

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let snapshot = sbox.snapshot().unwrap();
            let msr_index: u32 = 0xC000_0102; // IA32_KERNEL_GS_BASE

            let result = sbox.call::<u64>("ReadMSR", msr_index);
            assert!(
                matches!(&result, Err(HyperlightError::GuestAborted(_, _))),
                "RDMSR 0x{:X}: expected direct #GP, got: {:?}",
                msr_index,
                result
            );
            assert!(sbox.status().is_poisoned());

            sbox.restore(snapshot.clone()).unwrap();

            let result = sbox.call::<()>("WriteMSR", (msr_index, 0x5u64));
            assert!(
                matches!(&result, Err(HyperlightError::GuestAborted(_, _))),
                "WRMSR 0x{:X}: expected direct #GP, got: {:?}",
                msr_index,
                result
            );
            assert!(sbox.status().is_poisoned());
        }

        #[test]
        #[cfg(kvm)]
        fn batched_msr_probe_recovers_from_denied_reads() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            const KVM_CUSTOM_MSR: u32 = 0x4B56_4D00;
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[KERNEL_GS_BASE])
                .unwrap()
                .build()
                .unwrap();

            assert_eq!(
                sbox.call::<Vec<u8>>("ProbeReadableMSRs", (0u32, 4096u32))
                    .unwrap()
                    .len(),
                512
            );
            assert_eq!(
                sbox.call::<Vec<u8>>("ProbeReadableMSRs", (KERNEL_GS_BASE, 1u32))
                    .unwrap(),
                vec![1]
            );
            assert_eq!(
                sbox.call::<Vec<u8>>("ProbeReadableMSRs", (KVM_CUSTOM_MSR, 1u32))
                    .unwrap(),
                vec![0]
            );
            assert!(!sbox.status().is_poisoned());
            sbox.call::<u64>("ReadMSR", KERNEL_GS_BASE).unwrap();
        }

        #[test]
        #[cfg(target_arch = "x86_64")]
        fn nested_virtualization_is_hidden_from_guest() {
            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let features: u32 = sandbox.call("NestedVirtualizationCpuid", ()).unwrap();
            assert_eq!(features & 0b11, 0, "guest CPUID exposes VMX or SVM");
        }

        #[test]
        #[cfg(kvm)]
        fn nested_vmx_setup_msrs_are_denied() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let snapshot = sandbox.snapshot().unwrap();
            let vmx_basic: u32 = 0x480;
            let result = sandbox.call::<u64>("ReadMSR", vmx_basic);
            assert!(
                matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                "RDMSR 0x{vmx_basic:X}: expected direct #GP, got: {result:?}"
            );

            sandbox.restore(snapshot).unwrap();
            let feature_control: u32 = 0x3A;
            let result = sandbox.call::<()>("WriteMSR", (feature_control, 0x5u64));
            assert!(
                matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                "WRMSR 0x{feature_control:X}: expected direct #GP, got: {result:?}"
            );
        }

        /// The guest cannot enter VMX operation, so the nested VM-enter/exit
        /// path that loads and stores MSRs through dedicated VMCS fields is
        /// unreachable. VMX is hidden from guest CPUID on every backend, so
        /// `CR4.VMXE` is a reserved bit and the guest faults.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn guest_cannot_enter_vmx_operation() {
            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let result = sandbox.call::<()>("EnableVmxOperation", ());
            assert!(
                matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                "guest entered VMX operation via CR4.VMXE: {result:?}"
            );
            assert!(sandbox.status().is_poisoned());
        }

        /// Executing a VM-enter (`VMLAUNCH`) in the guest faults. The guest is
        /// never in VMX operation, so the instruction raises `#UD` before any
        /// VMCS-field MSR load or store can run. This exercises the instruction
        /// path directly, not just the `CR4.VMXE` prerequisite.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn guest_vmlaunch_faults() {
            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let result = sandbox.call::<()>("ExecuteVmlaunch", ());
            assert!(
                matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                "guest executed VMLAUNCH without faulting: {result:?}"
            );
            assert!(sandbox.status().is_poisoned());
        }

        /// x2APIC is denied at the MSR level and Hyperlight keeps the APIC in
        /// xAPIC mode, so the guest CPUID does not advertise x2APIC.
        #[test]
        #[cfg(kvm)]
        fn x2apic_is_hidden_from_guest_cpuid() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            assert!(
                !sandbox.call::<bool>("X2apicSupported", ()).unwrap(),
                "guest CPUID advertises x2APIC"
            );
        }

        /// A write-only command cannot enter the reset set.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn test_allow_non_resettable_msr_fails_creation() {
            // IA32_PRED_CMD, a write-only command MSR
            let err = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[0x49])
                .unwrap()
                .build()
                .unwrap_err();

            assert_msr_not_declarable(&err, 0x49);
        }

        /// Host support cannot authorize an unclassified MSR.
        #[test]
        #[cfg(kvm)]
        fn unclassified_declared_msr_rejected_at_creation() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            // IA32_MISC_ENABLE: host-probeable, not in MSR_TABLE
            let err = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[0x1A0])
                .unwrap()
                .build()
                .expect_err("an unclassified declared MSR must be rejected at creation");

            assert_msr_not_declarable(&err, 0x1A0);
        }

        #[test]
        #[cfg(target_arch = "x86_64")]
        fn test_multiple_guest_msrs_reset_across_restore() {
            // Resettable MSRs the guest may write once declared.
            let msrs: [u32; 4] = [0x174, 0x175, 0x176, 0xC000_0102];

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&msrs)
                .unwrap()
                .build()
                .unwrap();

            let baseline_snapshot = sbox.snapshot().unwrap();

            let value: u64 = 0x1000;
            for &msr in &msrs {
                sbox.call::<()>("WriteMSR", (msr, value)).unwrap();
                let read_value: u64 = sbox.call("ReadMSR", msr).unwrap();
                assert_eq!(read_value, value, "MSR 0x{msr:X} should be writable");
            }

            sbox.restore(baseline_snapshot).unwrap();
            for &msr in &msrs {
                let read_value: u64 = sbox.call("ReadMSR", msr).unwrap();
                assert_ne!(
                    read_value, value,
                    "MSR 0x{msr:X} should be reset to baseline across restore"
                );
            }
        }

        /// A declared guest write must not survive restore.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn test_declared_msr_does_not_leak_across_restore() {
            let msr_index: u32 = 0xC000_0102; // IA32_KERNEL_GS_BASE
            let sentinel: u64 = 0xCAFE_F00D;

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[msr_index])
                .unwrap()
                .build()
                .unwrap();

            let baseline = sbox.snapshot().unwrap();
            let original: u64 = sbox.call("ReadMSR", msr_index).unwrap();
            assert_ne!(
                original, sentinel,
                "test sentinel must differ from the baseline value"
            );

            sbox.call::<()>("WriteMSR", (msr_index, sentinel)).unwrap();
            assert_eq!(
                sbox.call::<u64>("ReadMSR", msr_index).unwrap(),
                sentinel,
                "sentinel should be observable before restore"
            );
            sbox.restore(baseline).unwrap();

            let after: u64 = sbox.call("ReadMSR", msr_index).unwrap();
            assert_ne!(after, sentinel, "sentinel leaked across restore");
            assert_eq!(after, original, "MSR not reset to its baseline value");
        }

        /// KVM denies DEBUGCTL through its filter and x2APIC through xAPIC mode.
        #[test]
        #[cfg(all(kvm, target_arch = "x86_64"))]
        fn test_debugctl_and_x2apic_msr_denied_by_default() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            for msr_index in [0x1D9_u32, 0x800] {
                let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                    .build()
                    .unwrap();

                let result = sbox.call::<()>("WriteMSR", (msr_index, 0x1u64));
                assert!(
                    matches!(&result, Err(HyperlightError::GuestAborted(_, _))),
                    "WRMSR 0x{msr_index:X}: expected direct #GP, got: {result:?}"
                );
                assert!(
                    sbox.status().is_poisoned(),
                    "sandbox should be poisoned after a denied WRMSR to 0x{msr_index:X}"
                );
            }
        }

        #[test]
        #[cfg(all(kvm, target_arch = "x86_64"))]
        fn all_kvm_custom_msrs_are_denied() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            const KVM_CUSTOM_MSR_START: u32 = 0x4B56_4D00;
            const KVM_CUSTOM_MSR_END: u32 = 0x4B56_4DFF;

            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            let snapshot = sandbox.snapshot().unwrap();

            for index in KVM_CUSTOM_MSR_START..=KVM_CUSTOM_MSR_END {
                let result = sandbox.call::<u64>("ReadMSR", index);
                assert!(
                    matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                    "RDMSR {index:#x} was not denied: {result:?}"
                );
                sandbox.restore(snapshot.clone()).unwrap();

                let result = sandbox.call::<()>("WriteMSR", (index, 1u64));
                assert!(
                    matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                    "WRMSR {index:#x} was not denied: {result:?}"
                );
                sandbox.restore(snapshot.clone()).unwrap();
            }
        }

        /// Unresettable feature-class MSRs must not retain guest writes. PMU,
        /// LBR, and FRED are perfmon or feature gated. The AMD virtualization
        /// MSRs are gated on nested-virt capability the sandbox never requests.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn unresettable_msr_classes_do_not_leak() {
            let cases: &[(u32, &str)] = &[
                (0xC1, "PMU IA32_PMC0"),
                (0x186, "PMU IA32_PERFEVTSEL0"),
                (0x38F, "PMU IA32_PERF_GLOBAL_CTRL"),
                (0x1C8, "LBR_SELECT"),
                (0x14CE, "arch-LBR IA32_LBR_CTL"),
                (0x1D4, "FRED IA32_FRED_CONFIG"),
                (0xC001_0114, "AMD VM_CR"),
                (0xC001_0117, "AMD VM_HSAVE_PA"),
            ];

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            for &(msr, _name) in cases {
                assert_msr_write_does_not_survive_restore(&mut sbox, msr, 0x1);
            }
        }

        /// A guest write to IA32_MISC_ENABLE leaves no retained state. Hyper-V
        /// drops the write on Intel and faults it on AMD.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn misc_enable_guest_write_does_not_survive_restore() {
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            assert_msr_write_does_not_survive_restore(&mut sbox, 0x1A0, 1u64 << 40);
        }

        /// Every stateful table entry needs runtime reset coverage.
        #[test]
        #[cfg(target_arch = "x86_64")]
        fn runtime_msr_table_entries_are_justified() {
            use crate::hypervisor::regs::resettable_msr_indices;

            #[cfg(kvm)]
            let is_kvm = matches!(
                crate::hypervisor::virtual_machine::get_available_hypervisor(),
                Some(crate::hypervisor::virtual_machine::HypervisorType::Kvm)
            );
            #[cfg(not(kvm))]
            let is_kvm = false;

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let reset_indices: Vec<u32> = sbox.vm.reset_set_indices();

            for index in resettable_msr_indices() {
                if !reset_indices.contains(&index) {
                    assert_omitted_msr_does_not_retain(&mut sbox, index);
                } else if is_kvm && index == KERNEL_GS_BASE {
                    // Direct WRMSR is denied. The dedicated SWAPGS test proves
                    // the instruction-side mutation is restored.
                } else if (index == MSR_TSC && !is_kvm) || matches!(index, MSR_MPERF | MSR_APERF) {
                    assert_guest_counter_is_writable_and_restored(&mut sbox, index);
                } else if let Some(test_value) = guest_write_test_value(index) {
                    assert_guest_msr_is_writable_and_restored(&mut sbox, index, test_value);
                } else {
                    assert!(
                        reset_exception_reason(index).is_some(),
                        "MSR 0x{index:X} is in the reset set without positive guest-write coverage or an explicit reason"
                    );
                }
            }
        }

        fn assert_omitted_msr_does_not_retain(sbox: &mut Sandbox, index: u32) {
            let baseline = sbox.snapshot().unwrap();
            let original: u64 = match sbox.call("ReadMSR", index) {
                Ok(value) => value,
                Err(_) => {
                    assert!(
                        sbox.status().is_poisoned(),
                        "0x{index:X}: fault did not poison sandbox"
                    );
                    sbox.restore(baseline).unwrap();
                    return;
                }
            };
            let preferred = guest_write_test_value(index).unwrap_or(original ^ 1);
            let candidates = [preferred, original ^ 1, original ^ 2, 0, 1, 0x1000];

            for candidate in candidates {
                if candidate == original {
                    continue;
                }
                if sbox.call::<()>("WriteMSR", (index, candidate)).is_err() {
                    assert!(
                        sbox.status().is_poisoned(),
                        "0x{index:X}: fault did not poison sandbox"
                    );
                    sbox.restore(baseline.clone()).unwrap();
                    continue;
                }
                let written: u64 = sbox.call("ReadMSR", index).unwrap_or_else(|error| {
                    panic!("0x{index:X}: read after successful write failed: {error:?}")
                });
                if written != original {
                    sbox.restore(baseline).unwrap();
                    let after: u64 = sbox.call("ReadMSR", index).unwrap();
                    assert_eq!(
                        after, original,
                        "0x{index:X}: guest retained a write but the MSR is absent from the reset set"
                    );
                    return;
                }
                sbox.restore(baseline.clone()).unwrap();
            }
        }

        fn guest_write_test_value(index: u32) -> Option<u64> {
            match index {
                SYSENTER_CS => Some(0x10),
                MSR_SYSENTER_ESP | MSR_SYSENTER_EIP => Some(0x1000),
                MSR_PAT => Some(0x0007_0406_0007_0406),
                MSR_STAR => Some(0x001B_0008_0000_0000),
                MSR_LSTAR | MSR_CSTAR => Some(0x1000),
                MSR_SFMASK => Some(0x200),
                KERNEL_GS_BASE => Some(0x1000),
                MSR_TSC_ADJUST => Some(0x1000),
                MSR_TSC_AUX => Some(0x5),
                MSR_MTRR_DEF_TYPE => Some(0xC00),
                0x200..=0x21F if index & 1 == 0 => Some(0x6), // MTRR_PHYSBASEn
                0x200..=0x21F => Some(0x800),                 // MTRR_PHYSMASKn
                MSR_MTRR_FIX64K_00000 | 0x258 | 0x259 | 0x268..=0x26F => {
                    Some(0x0606_0606_0606_0606)
                }
                _ => None,
            }
        }

        fn reset_exception_reason(index: u32) -> Option<&'static str> {
            match index {
                MSR_TSC => Some("KVM denies direct guest TSC MSR access"),
                MSR_IA32_SSP => Some(
                    "active SSP has no architectural RDMSR/WRMSR; covered by active_ssp_does_not_leak_across_restore",
                ),
                MSR_DEBUGCTL => Some("DEBUGCTL support depends on exposed debug features"),
                MSR_SPEC_CTRL => Some("SPEC_CTRL writable bits depend on mitigation features"),
                MSR_U_CET
                | MSR_S_CET
                | MSR_PL0_SSP
                | MSR_PL1_SSP
                | MSR_PL2_SSP
                | MSR_PL3_SSP
                | MSR_INTERRUPT_SSP_TABLE_ADDR => {
                    Some("CET writable state depends on exposed CET features")
                }
                MSR_TSX_CTRL => Some("TSX_CTRL writable bits depend on exposed TSX features"),
                MSR_XFD | MSR_XFD_ERR => Some("XFD writable bits depend on exposed XSAVE features"),
                MSR_UMWAIT_CONTROL => {
                    Some("UMWAIT_CONTROL writable bits depend on exposed WAITPKG features")
                }
                MSR_TSC_DEADLINE => {
                    Some("TSC_DEADLINE writable bits depend on exposed APIC-timer features")
                }
                MSR_BNDCFGS => Some("BNDCFGS writable bits depend on exposed MPX features"),
                MSR_XSS => Some("XSS writable bits depend on exposed XSAVE features"),
                MSR_VIRT_SPEC_CTRL => {
                    Some("VIRT_SPEC_CTRL writable bits depend on exposed AMD SSBD virtualization")
                }
                _ => None,
            }
        }

        fn assert_guest_msr_is_writable_and_restored(
            sbox: &mut Sandbox,
            index: u32,
            sentinel: u64,
        ) {
            let baseline = sbox.snapshot().unwrap();
            let original: u64 = sbox
                .call("ReadMSR", index)
                .unwrap_or_else(|error| panic!("0x{index:X}: guest RDMSR failed: {error:?}"));
            let value = if original == sentinel { 0 } else { sentinel };

            sbox.call::<()>("WriteMSR", (index, value))
                .unwrap_or_else(|error| panic!("0x{index:X}: guest WRMSR failed: {error:?}"));
            let written: u64 = sbox
                .call("ReadMSR", index)
                .unwrap_or_else(|error| panic!("0x{index:X}: guest read-back failed: {error:?}"));
            assert_eq!(written, value, "0x{index:X}: guest write did not stick");

            sbox.restore(baseline).unwrap();
            let restored: u64 = sbox.call("ReadMSR", index).unwrap();
            assert_eq!(
                restored, original,
                "0x{index:X}: restore did not recover the baseline"
            );
        }

        fn assert_guest_counter_is_writable_and_restored(sbox: &mut Sandbox, index: u32) {
            let baseline = sbox.snapshot().unwrap();
            let original: u64 = sbox.call("ReadMSR", index).unwrap();
            let jump = original.wrapping_add(1 << 60);

            sbox.call::<()>("WriteMSR", (index, jump)).unwrap();
            let written: u64 = sbox.call("ReadMSR", index).unwrap();
            assert!(
                written >= jump / 2,
                "0x{index:X}: guest write did not stick"
            );

            sbox.restore(baseline).unwrap();
            let restored: u64 = sbox.call("ReadMSR", index).unwrap();
            assert!(
                restored < jump / 2,
                "0x{index:X}: restore did not pull the counter below the guest-written jump"
            );
        }

        /// Verifies that a guest MSR write faults or resets to its baseline.
        #[cfg(target_arch = "x86_64")]
        fn assert_msr_write_does_not_survive_restore(sbox: &mut Sandbox, msr: u32, sentinel: u64) {
            let baseline = sbox.snapshot().unwrap();
            let original: u64 = match sbox.call("ReadMSR", msr) {
                Ok(v) => v,
                Err(_) => {
                    assert!(
                        sbox.status().is_poisoned(),
                        "0x{msr:X}: a faulting RDMSR should poison the sandbox"
                    );
                    sbox.restore(baseline).unwrap();
                    return;
                }
            };
            assert_ne!(
                original, sentinel,
                "0x{msr:X}: sentinel must differ from baseline"
            );

            if sbox.call::<()>("WriteMSR", (msr, sentinel)).is_err() {
                assert!(
                    sbox.status().is_poisoned(),
                    "0x{msr:X}: a faulting WRMSR should poison the sandbox"
                );
                sbox.restore(baseline).unwrap();
                return;
            }

            sbox.restore(baseline).unwrap();
            let after: u64 = sbox.call("ReadMSR", msr).unwrap();
            assert_eq!(
                after, original,
                "0x{msr:X}: MSR leaked across restore (expected 0x{original:X}, got 0x{after:X})"
            );
        }

        /// Audits Hyper-V MSR bitmap ranges for guest state retained by restore.
        #[test]
        #[ignore = "slow host-dependent hardware MSR audit"]
        #[cfg(target_arch = "x86_64")]
        fn test_no_msr_leaks_across_restore_full_window_sweep() {
            // Free-running counters use a magnitude check after restore.
            const FREE_RUNNING: &[u32] = &[
                0x10, // IA32_TIME_STAMP_COUNTER
                0xE7, // IA32_MPERF
                0xE8, // IA32_APERF
            ];

            #[cfg(kvm)]
            if matches!(
                crate::hypervisor::virtual_machine::get_available_hypervisor(),
                Some(crate::hypervisor::virtual_machine::HypervisorType::Kvm)
            ) {
                return;
            }

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            let baseline = sbox.snapshot().unwrap();

            // At least one retained write must exercise restore.
            let mut readable = 0usize;
            let mut exercised: Vec<u32> = Vec::new();
            let mut read_only: Vec<u32> = Vec::new();
            let mut masked_only: Vec<u32> = Vec::new();
            // Collect all free-running leaks for one diagnostic.
            let mut free_running_leaked: Vec<u32> = Vec::new();

            const PROBE_CHUNK_SIZE: u32 = 4096;
            // Architectural and low model-specific indices.
            let low = 0x0000_0000u32..=0x0000_1FFF;
            // Hyper-V synthetic indices.
            let hyperv_synthetic = 0x4000_0000u32..=0x4000_1FFF;
            // Extended and AMD model-specific indices.
            let extended = 0xC000_0000u32..=0xC001_FFFF;

            let mut readable_msrs = Vec::new();
            for window in [low, hyperv_synthetic, extended] {
                let window_end = *window.end();
                for chunk_start in window.step_by(PROBE_CHUNK_SIZE as usize) {
                    let chunk_len = PROBE_CHUNK_SIZE.min(window_end - chunk_start + 1);
                    let bitmap: Vec<u8> = sbox
                        .call("ProbeReadableMSRs", (chunk_start, chunk_len))
                        .unwrap();
                    assert_eq!(bitmap.len(), chunk_len.div_ceil(8) as usize);
                    readable_msrs.extend((0..chunk_len).filter_map(|offset| {
                        let byte = bitmap[offset as usize / 8];
                        (byte & (1 << (offset % 8)) != 0).then_some(chunk_start + offset)
                    }));
                }
            }

            for msr in readable_msrs {
                let original: u64 = sbox.call("ReadMSR", msr).unwrap();
                readable += 1;

                // A large jump distinguishes reset from normal counter progress.
                if FREE_RUNNING.contains(&msr) {
                    let jump = original.wrapping_add(1 << 60);
                    if sbox.call::<()>("WriteMSR", (msr, jump)).is_err() {
                        sbox.restore(baseline.clone()).unwrap();
                        read_only.push(msr);
                        continue;
                    }
                    let planted = match sbox.call::<u64>("ReadMSR", msr) {
                        Ok(v) => v,
                        Err(_) => {
                            sbox.restore(baseline.clone()).unwrap();
                            masked_only.push(msr);
                            continue;
                        }
                    };
                    if planted < jump / 2 {
                        sbox.restore(baseline.clone()).unwrap();
                        masked_only.push(msr);
                        continue;
                    }
                    sbox.restore(baseline.clone()).unwrap();
                    let after: u64 = sbox.call("ReadMSR", msr).unwrap();
                    if after < jump / 2 {
                        exercised.push(msr);
                    } else {
                        free_running_leaked.push(msr);
                    }
                    continue;
                }

                // Multiple candidates cover MSRs with restricted writable bits.
                let candidates = [
                    original ^ 0x55,
                    original ^ 0x1,
                    original ^ (1 << 12),
                    original ^ (1 << 20),
                    original ^ (1 << 32),
                    original.wrapping_add(1),
                    0,
                ];
                let mut planted = false;
                let mut saw_write = false;
                for cand in candidates {
                    if cand == original {
                        continue;
                    }
                    if sbox.call::<()>("WriteMSR", (msr, cand)).is_err() {
                        sbox.restore(baseline.clone()).unwrap();
                        continue;
                    }
                    saw_write = true;
                    match sbox.call::<u64>("ReadMSR", msr) {
                        Ok(v) if v != original => {
                            planted = true;
                            break;
                        }
                        _ => {
                            sbox.restore(baseline.clone()).unwrap();
                        }
                    }
                }

                if planted {
                    sbox.restore(baseline.clone()).unwrap();
                    match sbox.call::<u64>("ReadMSR", msr) {
                        Ok(after) => assert_eq!(
                            after, original,
                            "0x{msr:X}: a guest MSR write leaked across restore \
                         (expected 0x{original:X}, got 0x{after:X})"
                        ),
                        Err(e) => panic!("0x{msr:X}: read-back after restore failed: {e:?}"),
                    }
                    exercised.push(msr);
                } else if saw_write {
                    masked_only.push(msr);
                } else {
                    read_only.push(msr);
                }
            }

            let fmt = |v: &[u32]| {
                v.iter()
                    .map(|m| format!("0x{m:X}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            eprintln!(
                "full-window MSR sweep: readable={readable} exercised={} masked_only={} read_only={}",
                exercised.len(),
                masked_only.len(),
                read_only.len()
            );
            eprintln!("  exercised:   [{}]", fmt(&exercised));
            eprintln!("  masked_only: [{}]", fmt(&masked_only));
            eprintln!("  read_only:   [{}]", fmt(&read_only));
            eprintln!("  free_running_leaked: [{}]", fmt(&free_running_leaked));
            assert!(
                free_running_leaked.is_empty(),
                "free-running MSRs not reset across restore on this backend: [{}]",
                fmt(&free_running_leaked)
            );
            assert!(
                !exercised.is_empty(),
                "sweep was vacuous: no guest MSR write ever retained a value that restore \
             then rolled back, so the rollback path was never exercised"
            );
        }

        /// Active SSP is guest-writable state the Hyper-V backends reset
        /// across restore. Skips where the guest cannot use CET shadow
        /// stacks, which includes every KVM host.
        #[test]
        #[cfg(all(any(mshv3, target_os = "windows"), target_arch = "x86_64"))]
        fn active_ssp_does_not_leak_across_restore() {
            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();

            if !sbox.call::<bool>("CetShadowStackSupported", ()).unwrap() {
                return;
            }

            let baseline = sbox.snapshot().unwrap();
            let original: u64 = sbox.call("ReadActiveSsp", ()).unwrap();

            let mutated: u64 = sbox.call("IncrementActiveSsp", ()).unwrap();
            assert_ne!(mutated, original, "guest did not change active SSP");
            let seen: u64 = sbox.call("ReadActiveSsp", ()).unwrap();
            assert_eq!(seen, mutated, "guest did not observe its own SSP mutation");

            sbox.restore(baseline).unwrap();

            let after: u64 = sbox.call("ReadActiveSsp", ()).unwrap();
            assert_eq!(
                after, original,
                "active SSP leaked across restore (original=0x{original:X}, mutated=0x{mutated:X}, after=0x{after:X})"
            );
        }

        /// Hyperlight hides CET from KVM guests, so shadow stacks cannot be
        /// enabled and active SSP cannot be moved. Active SSP has no
        /// architectural MSR, so it is absent from the KVM reset set and the
        /// backend never restores it. Hiding CET keeps that gap unreachable.
        #[test]
        #[cfg(all(kvm, target_arch = "x86_64"))]
        fn kvm_does_not_expose_cet_to_guest() {
            use crate::hypervisor::virtual_machine::{HypervisorType, get_available_hypervisor};

            if !matches!(get_available_hypervisor(), Some(HypervisorType::Kvm)) {
                return;
            }

            let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .build()
                .unwrap();
            assert!(
                !sbox.call::<bool>("CetShadowStackSupported", ()).unwrap(),
                "KVM guest CPUID exposes CET shadow stacks"
            );

            // Some KVM hosts allow zero-valued CET MSRs without exposing CET to the guest.
            let declared = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_msrs(&[MSR_S_CET])
                .unwrap()
                .build();
            match declared {
                Ok(mut sbox) => {
                    const CET_SHSTK_EN: u64 = 1;
                    let result = sbox.call::<()>("WriteMSR", (MSR_S_CET, CET_SHSTK_EN));
                    assert!(
                        matches!(result, Err(HyperlightError::GuestAborted(_, _))),
                        "expected a guest abort when enabling CET shadow stacks: {result:?}"
                    );
                    assert!(sbox.status().is_poisoned());
                }
                Err(err) => assert_msr_not_declarable(&err, MSR_S_CET),
            }
        }
    }

    /// Tests for [`Sandbox::from_snapshot`] in-memory.
    mod from_snapshot {
        use std::assert_matches;
        use std::sync::Arc;

        use hyperlight_common::layout;
        use hyperlight_testing::simple_guest_as_pathbuf;

        use crate::func::Registerable;
        use crate::sandbox::SandboxConfiguration;
        use crate::sandbox::snapshot::Snapshot;
        use crate::{GuestBinary, HostFunctions, HyperlightError, Sandbox, SandboxBuilder};

        fn make_sandbox() -> Sandbox {
            let path = simple_guest_as_pathbuf();
            SandboxBuilder::from_file(path).build().unwrap()
        }

        /// Sandbox with an extra `Add(i32, i32) -> i32` host function.
        fn make_sandbox_with_add() -> Sandbox {
            let path = simple_guest_as_pathbuf();
            SandboxBuilder::from_file(path)
                .host_function("Add", |a: i32, b: i32| a + b)
                .build()
                .unwrap()
        }

        fn host_funcs_with_matching_add() -> HostFunctions {
            let mut hf = HostFunctions::default();
            hf.register_host_function("Add", |a: i32, b: i32| Ok(a + b))
                .unwrap();
            hf
        }

        #[test]
        fn round_trip_running_sandbox() {
            let mut sbox = make_sandbox();
            sbox.call::<i32>("AddToStatic", 11i32).unwrap();
            let snapshot = sbox.snapshot().unwrap();
            assert!(snapshot.virtq().is_some());
            let mut sbox2 = SandboxBuilder::from_snapshot(snapshot).build().unwrap();
            super::assert_virtq_attached(&sbox2);
            assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 11);
            let echoed: String = sbox2.call("Echo", "hi".to_string()).unwrap();
            assert_eq!(echoed, "hi");
        }

        #[test]
        fn cloning_uses_generated_bootstrap_images() {
            let mut sbox = make_sandbox();
            sbox.call::<i32>("AddToStatic", 1i32).unwrap();

            let layout = &sbox.mem_mgr.layout;
            let scratch_base = layout::scratch_base_gpa(layout.get_scratch_size());

            let ring_offset =
                (layout.get_transport_arena().g2h_ring_addr() - scratch_base) as usize;

            sbox.mem_mgr
                .scratch_mem
                .write::<u64>(ring_offset, 1)
                .unwrap();

            let snapshot = sbox.snapshot().unwrap();
            let mut clone = SandboxBuilder::from_snapshot(snapshot).build().unwrap();
            assert_eq!(clone.call::<i32>("GetStatic", ()).unwrap(), 1);
        }

        #[test]
        fn round_trip_pre_init_snapshot() {
            let path = simple_guest_as_pathbuf();
            let snap =
                Snapshot::from_binary(GuestBinary::FilePath(path), SandboxConfiguration::default())
                    .unwrap();
            assert!(snap.virtq().is_none());
            let mut sbox = SandboxBuilder::from_snapshot(Arc::new(snap))
                .build()
                .unwrap();
            assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 0);
        }

        /// `max_guest_log_level` configured through the
        /// `SandboxConfiguration` passed to `from_snapshot` is honored for a
        /// pre-init (`NextAction::Initialise`) snapshot: the guest runs its
        /// entrypoint with the configured filter, so a higher level lets more
        /// guest log messages through than a lower one. Before this was
        /// plumbed, `from_snapshot` always passed `None` (falling back to
        /// `RUST_LOG`), so both counts below would be equal.
        ///
        /// Ignored because it installs a process-global `log` logger; run
        /// in isolation via the `test-isolated` Justfile recipe.
        #[test]
        #[ignore]
        fn max_guest_log_level_is_honored_from_snapshot() {
            use hyperlight_common::log_level::GuestLogFilter;
            use hyperlight_testing::logger::{LOGGER, Logger};
            use tracing_core::LevelFilter;

            Logger::initialize_test_logger();
            LOGGER.set_max_level(log::LevelFilter::Trace);

            // Build a fresh pre-init sandbox with the given guest log level,
            // emit one guest log message at each level, and count how many
            // reached the host (guest logs carry target "hyperlight_guest").
            let count_guest_logs = |max_level: LevelFilter| -> usize {
                let snap = Snapshot::from_binary(
                    GuestBinary::FilePath(simple_guest_as_pathbuf()),
                    SandboxConfiguration::default(),
                )
                .unwrap();
                let mut config = SandboxConfiguration::default();
                config.set_max_guest_log_level(max_level);
                let mut sbox =
                    Sandbox::from_snapshot(Arc::new(snap), HostFunctions::default(), Some(config))
                        .unwrap();

                // Drop any log records emitted while the guest initialised.
                LOGGER.clear_log_calls();

                for level in [
                    LevelFilter::TRACE,
                    LevelFilter::DEBUG,
                    LevelFilter::INFO,
                    LevelFilter::WARN,
                    LevelFilter::ERROR,
                ] {
                    let encoded: u64 = GuestLogFilter::from(level).into();
                    sbox.call::<()>("LogMessage", ("hello".to_string(), encoded as i32))
                        .unwrap();
                }

                let count = (0..LOGGER.num_log_calls())
                    .filter_map(|i| LOGGER.get_log_call(i))
                    .filter(|c| c.target == "hyperlight_guest")
                    .count();
                LOGGER.clear_log_calls();
                count
            };

            let trace_count = count_guest_logs(LevelFilter::TRACE);
            let error_count = count_guest_logs(LevelFilter::ERROR);

            assert!(
                error_count >= 1,
                "an ERROR-level guest log must reach the host, got {error_count}"
            );
            assert!(
                trace_count > error_count,
                "TRACE must let more guest logs through than ERROR (trace={trace_count}, \
                 error={error_count}); equal counts mean max_guest_log_level was ignored"
            );
        }

        /// A configured log level overrides the level captured by an initialized snapshot.
        ///
        /// Ignored because it installs a process-global `log` logger; run
        /// in isolation via the `test-isolated` Justfile recipe.
        #[test]
        #[ignore]
        fn max_guest_log_level_overrides_initialized_snapshot() {
            use hyperlight_common::log_level::GuestLogFilter;
            use hyperlight_testing::logger::{LOGGER, Logger};
            use tracing_core::LevelFilter;

            Logger::initialize_test_logger();
            LOGGER.set_max_level(log::LevelFilter::Trace);

            let initialized_snapshot = |captured_level: LevelFilter| {
                SandboxBuilder::from_file(simple_guest_as_pathbuf())
                    .guest_log_level(captured_level)
                    .build()
                    .unwrap()
                    .snapshot()
                    .unwrap()
            };

            let count_guest_logs =
                |snapshot: Arc<Snapshot>, override_level: Option<LevelFilter>| -> usize {
                    let config = override_level.map(|level| {
                        let mut config = SandboxConfiguration::default();
                        config.set_max_guest_log_level(level);
                        config
                    });
                    let mut sandbox =
                        Sandbox::from_snapshot(snapshot, HostFunctions::default(), config).unwrap();

                    LOGGER.clear_log_calls();
                    for level in [
                        LevelFilter::TRACE,
                        LevelFilter::DEBUG,
                        LevelFilter::INFO,
                        LevelFilter::WARN,
                        LevelFilter::ERROR,
                    ] {
                        let encoded: u64 = GuestLogFilter::from(level).into();
                        sandbox
                            .call::<()>("LogMessage", ("hello".to_string(), encoded as i32))
                            .unwrap();
                    }

                    let count = (0..LOGGER.num_log_calls())
                        .filter_map(|i| LOGGER.get_log_call(i))
                        .filter(|call| call.target == "hyperlight_guest")
                        .count();
                    LOGGER.clear_log_calls();
                    count
                };

            let trace_snapshot = initialized_snapshot(LevelFilter::TRACE);
            let error_snapshot = initialized_snapshot(LevelFilter::ERROR);

            let captured_trace = count_guest_logs(trace_snapshot.clone(), None);
            let overridden_trace = count_guest_logs(trace_snapshot, Some(LevelFilter::ERROR));
            let captured_error = count_guest_logs(error_snapshot.clone(), None);
            let overridden_error = count_guest_logs(error_snapshot, Some(LevelFilter::TRACE));

            assert!(
                captured_trace > overridden_trace,
                "ERROR override should reduce TRACE snapshot logs (trace={}, error={})",
                captured_trace,
                overridden_trace
            );
            assert!(
                overridden_error > captured_error,
                "TRACE override should increase ERROR snapshot logs (trace={}, error={})",
                overridden_error,
                captured_error
            );
        }

        /// A runtime log-level override set on a Sandbox survives restore.
        ///
        /// Ignored because it installs a process-global `log` logger; run
        /// in isolation via the `test-isolated` Justfile recipe.
        #[test]
        #[ignore]
        fn max_guest_log_level_setter_survives_restore() {
            use hyperlight_common::log_level::GuestLogFilter;
            use hyperlight_testing::logger::{LOGGER, Logger};
            use tracing_core::LevelFilter;

            Logger::initialize_test_logger();
            LOGGER.set_max_level(log::LevelFilter::Trace);

            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_log_level(LevelFilter::TRACE)
                .build()
                .unwrap();
            let snapshot = source.snapshot().unwrap();
            let mut sandbox = SandboxBuilder::from_snapshot(snapshot.clone())
                .build()
                .unwrap();
            sandbox.log_level(LevelFilter::ERROR).unwrap();

            let count_guest_logs = |sandbox: &mut Sandbox| {
                LOGGER.clear_log_calls();
                for level in [
                    LevelFilter::TRACE,
                    LevelFilter::DEBUG,
                    LevelFilter::INFO,
                    LevelFilter::WARN,
                    LevelFilter::ERROR,
                ] {
                    let encoded: u64 = GuestLogFilter::from(level).into();
                    sandbox
                        .call::<()>("LogMessage", ("hello".to_string(), encoded as i32))
                        .unwrap();
                }
                let count = (0..LOGGER.num_log_calls())
                    .filter_map(|i| LOGGER.get_log_call(i))
                    .filter(|call| call.target == "hyperlight_guest")
                    .count();
                LOGGER.clear_log_calls();
                count
            };

            let before_restore = count_guest_logs(&mut sandbox);
            sandbox.restore(snapshot).unwrap();
            let after_restore = count_guest_logs(&mut sandbox);

            assert_eq!(before_restore, 1);
            assert_eq!(before_restore, after_restore);
        }

        /// Runtime log-level updates can disable and re-enable guest tracing.
        ///
        /// Ignored because it installs a process-global `log` logger. Run in
        /// isolation via the `test-isolated` Justfile recipe.
        #[test]
        #[ignore]
        fn max_guest_log_level_can_be_disabled_and_reenabled() {
            use hyperlight_common::log_level::GuestLogFilter;
            use hyperlight_testing::logger::{LOGGER, Logger};
            use tracing_core::LevelFilter;

            Logger::initialize_test_logger();
            LOGGER.set_max_level(log::LevelFilter::Trace);

            let mut sandbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_log_level(LevelFilter::TRACE)
                .build()
                .unwrap();
            let encoded: u64 = GuestLogFilter::Trace.into();
            let count_guest_logs = |sandbox: &mut Sandbox| {
                LOGGER.clear_log_calls();
                sandbox
                    .call::<()>("LogMessage", ("hello".to_string(), encoded as i32))
                    .unwrap();
                (0..LOGGER.num_log_calls())
                    .filter_map(|i| LOGGER.get_log_call(i))
                    .filter(|call| call.target == "hyperlight_guest")
                    .count()
            };

            assert!(count_guest_logs(&mut sandbox) > 0);
            sandbox.log_level(LevelFilter::OFF).unwrap();
            assert_eq!(count_guest_logs(&mut sandbox), 0);
            sandbox.log_level(LevelFilter::TRACE).unwrap();
            assert!(count_guest_logs(&mut sandbox) > 0);
        }

        /// Callsites reached while the guest runs at `OFF` still produce trace
        /// data once the level is raised, matching a guest started at `TRACE`.
        ///
        /// Ignored because it installs a process-global `log` logger. Run in
        /// isolation via the `test-isolated` Justfile recipe.
        #[test]
        #[ignore]
        fn max_guest_log_level_can_be_enabled_after_off_init() {
            use hyperlight_common::log_level::GuestLogFilter;
            use hyperlight_testing::logger::{LOGGER, Logger};
            use tracing_core::LevelFilter;

            Logger::initialize_test_logger();
            LOGGER.set_max_level(log::LevelFilter::Trace);

            let encoded: u64 = GuestLogFilter::Trace.into();
            let count_guest_logs = |sandbox: &mut Sandbox| {
                LOGGER.clear_log_calls();
                sandbox
                    .call::<()>("LogMessage", ("hello".to_string(), encoded as i32))
                    .unwrap();
                (0..LOGGER.num_log_calls())
                    .filter_map(|i| LOGGER.get_log_call(i))
                    .filter(|call| call.target == "hyperlight_guest")
                    .count()
            };

            let mut from_trace = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_log_level(LevelFilter::TRACE)
                .build()
                .unwrap();
            let _ = count_guest_logs(&mut from_trace);
            let expected = count_guest_logs(&mut from_trace);

            let mut from_off = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .guest_log_level(LevelFilter::OFF)
                .build()
                .unwrap();
            // Runs the guest at OFF so its callsites cache a disabled interest.
            assert_eq!(count_guest_logs(&mut from_off), 0);

            from_off.log_level(LevelFilter::TRACE).unwrap();
            assert_eq!(count_guest_logs(&mut from_off), expected);
        }

        /// Two sandboxes built from clones of one `Arc<Snapshot>` can
        /// each `restore` back to it, and stay memory-isolated from
        /// each other in between.
        #[test]
        fn arc_clone_isolation_and_restore_compat() {
            let mut sbox = make_sandbox();
            sbox.call::<i32>("AddToStatic", 3i32).unwrap();
            let snapshot = sbox.snapshot().unwrap();

            let mut a = SandboxBuilder::from_snapshot(snapshot.clone())
                .build()
                .unwrap();
            let mut b = SandboxBuilder::from_snapshot(snapshot.clone())
                .build()
                .unwrap();
            super::assert_virtq_attached(&a);
            super::assert_virtq_attached(&b);
            assert_eq!(a.call::<i32>("GetStatic", ()).unwrap(), 3);
            assert_eq!(b.call::<i32>("GetStatic", ()).unwrap(), 3);

            a.call::<i32>("AddToStatic", 7i32).unwrap();
            assert_eq!(a.call::<i32>("GetStatic", ()).unwrap(), 10);
            assert_eq!(b.call::<i32>("GetStatic", ()).unwrap(), 3);

            a.restore(snapshot.clone()).unwrap();
            b.restore(snapshot).unwrap();
            super::assert_virtq_attached(&a);
            super::assert_virtq_attached(&b);
            assert_eq!(a.call::<i32>("GetStatic", ()).unwrap(), 3);
            assert_eq!(b.call::<i32>("GetStatic", ()).unwrap(), 3);
        }

        #[test]
        fn accepts_matching_host_functions() {
            let mut sbox = make_sandbox_with_add();
            sbox.call::<i32>("AddToStatic", 5i32).unwrap();
            let snap = sbox.snapshot().unwrap();
            let mut sbox2 = SandboxBuilder::from_snapshot(snap)
                .host_functions(host_funcs_with_matching_add())
                .build()
                .unwrap();
            assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 5);
        }

        #[test]
        fn rejects_missing_host_function() {
            let mut sbox = make_sandbox_with_add();
            let snap = sbox.snapshot().unwrap();
            let err = SandboxBuilder::from_snapshot(snap)
                .build()
                .expect_err("missing `Add` must be rejected");
            assert!(
                matches!(
                    &err,
                    HyperlightError::SnapshotHostFunctionMismatch { missing, signature_mismatches }
                        if missing.iter().any(|n| n == "Add") && signature_mismatches.is_empty()
                ),
                "got: {:?}",
                err
            );
        }

        /// `restore` must also reject a snapshot whose required host
        /// functions are not a subset of the target sandbox's. This
        /// matters across sandboxes: a snapshot taken from a sandbox
        /// with `Add` registered cannot be restored into a layout
        /// compatible sandbox that lacks `Add`.
        #[test]
        fn restore_rejects_missing_host_function() {
            let mut sbox_with_add = make_sandbox_with_add();
            let snap = sbox_with_add.snapshot().unwrap();
            let mut sbox_without_add = make_sandbox();
            let err = sbox_without_add
                .restore(snap)
                .expect_err("missing `Add` must be rejected on restore");
            assert!(
                matches!(
                    &err,
                    HyperlightError::SnapshotHostFunctionMismatch { missing, .. }
                        if missing.iter().any(|n| n == "Add")
                ),
                "got: {:?}",
                err
            );
        }

        /// `restore` rejects a snapshot whose required host function
        /// shares a name with the target's but disagrees on signature.
        #[test]
        fn restore_rejects_signature_mismatch() {
            let mut sbox_with_add = make_sandbox_with_add();
            let snap = sbox_with_add.snapshot().unwrap();
            let path = simple_guest_as_pathbuf();
            let mut sbox_wrong_add = SandboxBuilder::from_file(path)
                .host_function("Add", |a: String, b: String| format!("{a}{b}"))
                .build()
                .unwrap();
            let err = sbox_wrong_add
                .restore(snap)
                .expect_err("signature mismatch on `Add` must be rejected on restore");
            assert!(
                matches!(
                    &err,
                    HyperlightError::SnapshotHostFunctionMismatch { missing, signature_mismatches }
                        if missing.is_empty() && signature_mismatches.iter().any(|s| s.contains("Add"))
                ),
                "got: {:?}",
                err
            );
        }

        /// `restore` rejects a snapshot whose tuple result has the
        /// registered element types in another order.
        #[test]
        fn restore_rejects_reordered_tuple_elements() {
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .host_function("Pair", || (1u32, true))
                .build()
                .unwrap();

            let snap = source.snapshot().unwrap();
            let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .host_function("Pair", || (true, 1u32))
                .build()
                .unwrap();

            let err = target
                .restore(snap)
                .expect_err("reordered tuple elements on `Pair` must be rejected on restore");

            assert_matches!(
                &err,
                HyperlightError::SnapshotHostFunctionMismatch { missing, signature_mismatches }
                    if missing.is_empty() && signature_mismatches.iter().any(|s| s.contains("Pair"))
            );
        }

        /// `restore` accepts a snapshot whose tuple result has the
        /// registered element types in the same order.
        #[test]
        fn restore_accepts_matching_tuple_elements() {
            let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .host_function("Pair", || (1u32, true))
                .build()
                .unwrap();

            source.call::<i32>("AddToStatic", 4i32).unwrap();
            let snap = source.snapshot().unwrap();

            let mut target = SandboxBuilder::from_file(simple_guest_as_pathbuf())
                .host_function("Pair", || (2u32, false))
                .build()
                .unwrap();

            target.restore(snap).unwrap();
            assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 4);
        }

        /// Cross-instance `restore` succeeds when the target registers
        /// a strict superset of the snapshot's host functions.
        #[test]
        fn restore_across_sandboxes_with_superset_host_funcs() {
            let mut source = make_sandbox_with_add();
            source.call::<i32>("AddToStatic", 17i32).unwrap();
            let snap = source.snapshot().unwrap();

            let path = simple_guest_as_pathbuf();
            let mut target = SandboxBuilder::from_file(path)
                .host_function("Add", |a: i32, b: i32| a + b)
                .host_function("Mul", |a: i32, b: i32| a * b)
                .build()
                .unwrap();

            target.restore(snap).unwrap();
            assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 17);
        }

        #[test]
        fn rejects_signature_mismatch() {
            let mut sbox = make_sandbox_with_add();
            let snap = sbox.snapshot().unwrap();
            let mut hf = HostFunctions::default();
            hf.register_host_function("Add", |a: String, b: String| Ok(format!("{a}{b}")))
                .unwrap();
            let err = SandboxBuilder::from_snapshot(snap)
                .host_functions(hf)
                .build()
                .expect_err("signature mismatch on `Add` must be rejected");
            assert!(
                matches!(
                    &err,
                    HyperlightError::SnapshotHostFunctionMismatch { missing, signature_mismatches }
                        if missing.is_empty() && signature_mismatches.iter().any(|s| s.contains("Add"))
                ),
                "got: {:?}",
                err
            );
        }

        /// Supplied host-function set may be a strict superset of the
        /// snapshot's required set.
        #[test]
        fn accepts_extra_host_functions() {
            let mut sbox = make_sandbox_with_add();
            sbox.call::<i32>("AddToStatic", 9i32).unwrap();
            let snap = sbox.snapshot().unwrap();
            let mut hf = host_funcs_with_matching_add();
            hf.register_host_function("Mul", |a: i32, b: i32| Ok(a * b))
                .unwrap();
            let mut sbox2 = SandboxBuilder::from_snapshot(snap)
                .host_functions(hf)
                .build()
                .unwrap();
            assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 9);
        }

        /// A sandbox built via `from_snapshot` can itself be snapshotted
        /// and restored, and its snapshots are restore-compatible with it.
        #[test]
        fn re_snapshot_after_from_snapshot() {
            let mut sbox = make_sandbox();
            sbox.call::<i32>("AddToStatic", 4i32).unwrap();
            let snap1 = sbox.snapshot().unwrap();

            let mut sbox2 = SandboxBuilder::from_snapshot(snap1).build().unwrap();
            sbox2.call::<i32>("AddToStatic", 6i32).unwrap();
            let snap2 = sbox2.snapshot().unwrap();

            sbox2.call::<i32>("AddToStatic", 100i32).unwrap();
            assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 110);

            sbox2.restore(snap2.clone()).unwrap();
            assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 10);

            let mut sbox3 = SandboxBuilder::from_snapshot(snap2).build().unwrap();
            assert_eq!(sbox3.call::<i32>("GetStatic", ()).unwrap(), 10);
        }

        /// The host function closure supplied to `from_snapshot` (not the
        /// original sandbox's closure) is the one invoked at runtime.
        #[test]
        fn supplied_host_function_is_callable() {
            let path = simple_guest_as_pathbuf();
            let mut sbox = SandboxBuilder::from_file(path)
                .host_function("Echo42", || 1i64)
                .build()
                .unwrap();
            let snap = sbox.snapshot().unwrap();

            let mut hf = HostFunctions::default();
            hf.register_host_function("Echo42", || Ok(42i64)).unwrap();
            let mut sbox2 = SandboxBuilder::from_snapshot(snap)
                .host_functions(hf)
                .build()
                .unwrap();

            let got: i64 = sbox2
                .call(
                    "CallGivenParamlessHostFuncThatReturnsI64",
                    "Echo42".to_string(),
                )
                .unwrap();
            assert_eq!(got, 42);
        }

        /// Pre-init snapshots record no required host functions, so any
        /// `HostFunctions` set is accepted.
        #[test]
        fn pre_init_snapshot_accepts_arbitrary_host_functions() {
            let path = simple_guest_as_pathbuf();
            let snap =
                Snapshot::from_binary(GuestBinary::FilePath(path), SandboxConfiguration::default())
                    .unwrap();
            let mut hf = HostFunctions::default();
            hf.register_host_function("Unrelated", |a: i32| Ok(a + 1))
                .unwrap();
            let mut sbox = SandboxBuilder::from_snapshot(Arc::new(snap))
                .host_functions(hf)
                .build()
                .unwrap();
            assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 0);
        }

        /// Snapshots taken from a sandbox built via `from_snapshot`
        /// must continue the generation counter of the snapshot they
        /// were constructed from, matching `restore`.
        #[test]
        fn snapshot_generation_propagates() {
            let mut sbox = make_sandbox();
            sbox.call::<i32>("AddToStatic", 1i32).unwrap();
            let snap1 = sbox.snapshot().unwrap();
            let gen1 = snap1.snapshot_generation();
            sbox.call::<i32>("AddToStatic", 1i32).unwrap();
            let snap2 = sbox.snapshot().unwrap();
            let gen2 = snap2.snapshot_generation();
            assert_eq!(gen2, gen1 + 1);

            let mut sbox2 = SandboxBuilder::from_snapshot(snap2).build().unwrap();
            sbox2.call::<i32>("AddToStatic", 1i32).unwrap();
            let snap3 = sbox2.snapshot().unwrap();
            assert_eq!(snap3.snapshot_generation(), gen2 + 1);
        }

        /// Registering a host function on an already-evolved
        /// `Sandbox` must invalidate its cached snapshot, so
        /// that the next `snapshot()` reflects the new required
        /// host-function set.
        #[test]
        fn late_register_invalidates_snapshot_cache() {
            let mut sbox = make_sandbox();
            // Force a cached snapshot to exist.
            let _ = sbox.snapshot().unwrap();

            sbox.register_host_function("Echo42", || Ok(42i64)).unwrap();

            // The next snapshot must include `Echo42` as a required
            // host function, so building a sandbox from it without
            // `Echo42` must fail.
            let snap = sbox.snapshot().unwrap();
            let err = SandboxBuilder::from_snapshot(snap)
                .build()
                .expect_err("late-registered `Echo42` must be required by the new snapshot");
            let msg = format!("{}", err);
            assert!(msg.contains("Echo42"), "got: {}", msg);
        }
    }
}
