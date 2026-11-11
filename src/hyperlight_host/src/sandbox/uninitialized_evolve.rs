// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.
use tracing::{Span, instrument};

#[allow(deprecated)]
use super::SandboxConfiguration;
#[cfg(all(gdb, target_arch = "aarch64"))]
use super::snapshot::NextAction;
use crate::hypervisor::hyperlight_vm::{HyperlightVm, HyperlightVmError};
use crate::hypervisor::virtual_machine::get_available_hypervisor;
use crate::mem::exe::LoadInfo;
use crate::mem::mgr::SandboxMemoryManager;
use crate::mem::shared_mem::GuestSharedMemory;
#[cfg(gdb)]
use crate::sandbox::config::DebugInfo;
#[cfg(feature = "mem_profile")]
use crate::sandbox::trace::MemTraceInfo;
#[cfg(target_os = "linux")]
use crate::signal_handlers::setup_signal_handlers;
#[allow(deprecated)]
use crate::{Result, Sandbox, UninitializedSandbox};

#[allow(deprecated)]
#[instrument(err(Debug), skip_all, parent = Span::current(), level = "Trace")]
pub(super) fn initialize_sandbox(u_sbox: UninitializedSandbox) -> Result<Sandbox> {
    let (hshm, gshm) = u_sbox.mgr.build()?;

    // Get the host page size. Narrowed to u32 because the guest ABI
    // stores it as u32, but widened back to usize
    // for host-side alignment calculations in set_up_hypervisor_partition.
    let page_size = u32::try_from(page_size::get())?;

    let mut vm = set_up_hypervisor_partition(
        gshm,
        &u_sbox.config,
        u_sbox.stack_top_gva,
        page_size as usize,
        u_sbox.load_info,
    )?;

    #[cfg(target_os = "linux")]
    setup_signal_handlers(&u_sbox.config)?;

    // Apply file mappings before guest initialization so it can read them.
    //
    // Each PreparedFileMapping is marked consumed immediately after
    // its map_region succeeds — on Windows, WhpVm::map_memory copies
    // the handle into its own cleanup list, so we must not let
    // PreparedFileMapping::drop also release it (double-close).
    // Unconsumed mappings (those after a failed map_region) are
    // cleaned up by Drop when `pending` goes out of scope.
    let pending = u_sbox.pending_file_mappings;
    for mut prepared in pending {
        let region = prepared.to_memory_region()?;
        unsafe { vm.map_region(&region) }.map_err(|e| {
            crate::HyperlightError::HyperlightVmError(HyperlightVmError::MapRegion(e))
        })?;

        // Mark consumed immediately after map_region succeeds.
        // On Windows, WhpVm::map_memory copies the file mapping handle
        // into its own `file_mappings` vec for cleanup on drop. If we
        // deferred mark_consumed(), both PreparedFileMapping::drop and
        // WhpVm::drop would release the same handle — a double-close.
        // For linux see https://github.com/hyperlight-dev/hyperlight/issues/1290.
        prepared.mark_consumed();
    }

    Sandbox::from_uninit(u_sbox.host_funcs, hshm, vm, u_sbox.config)
}

#[allow(deprecated)]
pub(crate) fn set_up_hypervisor_partition(
    mgr: SandboxMemoryManager<GuestSharedMemory>,
    config: &SandboxConfiguration,
    stack_top_gva: u64,
    page_size: usize,
    _load_info: LoadInfo,
) -> Result<HyperlightVm> {
    if let Some(hypervisor) = get_available_hypervisor() {
        hypervisor.resolve_memory_reset_strategy(config.get_memory_reset_strategy())?;
    }

    #[cfg(all(gdb, target_arch = "aarch64", kvm))]
    if config.get_guest_debug_info().is_some()
        && matches!(
            crate::hypervisor::virtual_machine::get_available_hypervisor(),
            Some(crate::hypervisor::virtual_machine::HypervisorType::Kvm)
        )
    {
        return Err(HyperlightVmError::Create(
            crate::hypervisor::virtual_machine::VmError::Debug(
                crate::hypervisor::gdb::DebugError::Unsupported("ARM64 KVM debugging"),
            )
            .into(),
        )
        .into());
    }
    #[cfg(all(gdb, target_arch = "aarch64"))]
    if config.get_guest_debug_info().is_some()
        && matches!(mgr.next_action, NextAction::Initialise(_))
        && _load_info.debug_vectors.is_none()
    {
        #[cfg(kvm)]
        let needs_vectors = !matches!(
            crate::hypervisor::virtual_machine::get_available_hypervisor(),
            Some(crate::hypervisor::virtual_machine::HypervisorType::Kvm)
        );
        #[cfg(not(kvm))]
        let needs_vectors = true;
        if needs_vectors {
            return Err(HyperlightVmError::Create(
                crate::hypervisor::virtual_machine::VmError::Debug(
                    crate::hypervisor::gdb::DebugError::Unsupported(
                        "guest binary lacks ARM64 debug vectors",
                    ),
                )
                .into(),
            )
            .into());
        }
    }
    // Create gdb thread if gdb is enabled and the configuration is provided
    #[cfg(gdb)]
    let gdb_conn = if let Some(DebugInfo { port }) = config.get_guest_debug_info() {
        use crate::hypervisor::gdb::create_gdb_thread;

        let gdb_conn = create_gdb_thread(port);

        // in case the gdb thread creation fails, we still want to continue
        // without gdb
        match gdb_conn {
            Ok(gdb_conn) => Some(gdb_conn),
            Err(e) => {
                tracing::error!("Could not create gdb connection: {:#}", e);

                None
            }
        }
    } else {
        None
    };

    #[cfg(feature = "mem_profile")]
    let trace_info = MemTraceInfo::new(_load_info.info)?;

    let vm = HyperlightVm::new(
        mgr.shared_mem,
        mgr.scratch_mem,
        mgr.layout.get_pt_base_gpa(),
        mgr.next_action,
        stack_top_gva,
        page_size,
        config,
        #[cfg(gdb)]
        gdb_conn,
        #[cfg(feature = "mem_profile")]
        trace_info,
    )
    .map_err(HyperlightVmError::Create)?;
    #[cfg(all(gdb, target_arch = "aarch64"))]
    let vm = {
        let mut vm = vm;
        vm.initialize_debug_vectors(_load_info.debug_vectors)
            .map_err(HyperlightVmError::Create)?;
        vm
    };
    Ok(vm)
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use std::assert_matches;
    use std::sync::Arc;

    use hyperlight_common::flatbuffer_wrappers::function_types::Bytes;
    use hyperlight_testing::tracing_subscriber::TracingSubscriber;
    use hyperlight_testing::{rust_guest_as_pathbuf, simple_guest_as_pathbuf};
    use tracing_core::LevelFilter;

    use super::initialize_sandbox;
    use crate::hypervisor::hyperlight_vm::{HyperlightVmError, InitializeError};
    use crate::sandbox::dispatch::GuestRequestError;
    use crate::sandbox::snapshot::Snapshot;
    use crate::sandbox::uninitialized::GuestBinary;
    use crate::{HyperlightError, Result, SandboxBuilder, UninitializedSandbox};

    #[test]
    fn test_evolve() {
        let guest_bin_paths = vec![simple_guest_as_pathbuf()];
        for guest_bin_path in guest_bin_paths {
            let u_sbox =
                UninitializedSandbox::new(GuestBinary::FilePath(guest_bin_path), None).unwrap();
            initialize_sandbox(u_sbox).unwrap();
        }
    }

    /// The log follows the host call and must arrive before the first guest call.
    fn check_startup_host_call_and_log(builder: SandboxBuilder) {
        let subscriber = TracingSubscriber::new(tracing::Level::INFO);
        let mut sandbox = tracing::subscriber::with_default(subscriber.clone(), || {
            builder
                .guest_log_level(LevelFilter::INFO)
                .host_function("InitialData", || vec![Bytes::copy_from_slice(b"startup")])
                .build()
                .unwrap()
        });

        let events = subscriber.get_events();
        let logs = events.iter().filter(|record| {
            let event = &record["event"];
            event["metadata"]["target"] == "hyperlight_guest"
                && event["message"] == "initial data loaded"
        });
        assert_eq!(logs.count(), 1);

        let data: Vec<Bytes> = sandbox.call("ReadInitialData", ()).unwrap();
        assert_eq!(data.concat(), b"startup");
    }

    #[test]
    fn evolve_handles_startup_host_call_and_log() {
        let path = simple_guest_as_pathbuf().with_file_name("simpleguest-initial-data");
        check_startup_host_call_and_log(SandboxBuilder::from_file(path));
    }

    #[test]
    fn from_snapshot_handles_startup_host_call_and_log() {
        let path = simple_guest_as_pathbuf().with_file_name("simpleguest-initial-data");
        let snapshot =
            Snapshot::from_binary(GuestBinary::FilePath(path), Default::default()).unwrap();

        check_startup_host_call_and_log(SandboxBuilder::from_snapshot(Arc::new(snapshot)));
    }

    /// No guest call should be needed to deliver startup posts.
    fn check_startup_posts(builder: SandboxBuilder) {
        let (send, recv) = std::sync::mpsc::channel();
        let _sandbox = builder
            .guest_log_level(LevelFilter::OFF)
            .host_function("HostRecord", move |value: i32| send.send(value).unwrap())
            .build()
            .unwrap();

        assert_eq!(recv.try_iter().collect::<Vec<_>>(), [0, 1, 2]);
    }

    #[test]
    fn evolve_drains_startup_posts() {
        let path = rust_guest_as_pathbuf("simpleguest-posts");
        check_startup_posts(SandboxBuilder::from_file(path));
    }

    #[test]
    fn pre_init_snapshot_drains_startup_posts() {
        let path = rust_guest_as_pathbuf("simpleguest-posts");
        let snapshot =
            Snapshot::from_binary(GuestBinary::FilePath(path), Default::default()).unwrap();

        check_startup_posts(SandboxBuilder::from_snapshot(Arc::new(snapshot)));
    }

    #[test]
    fn failed_startup_post_aborts_initialization() {
        let path = rust_guest_as_pathbuf("simpleguest-posts");
        let result = SandboxBuilder::from_file(path)
            .guest_log_level(LevelFilter::OFF)
            .host_function("HostRecord", |_: i32| -> Result<()> {
                Err(crate::new_error!("record failed"))
            })
            .build();

        assert_matches!(
            result,
            Err(HyperlightError::HyperlightVmError(
                HyperlightVmError::Initialize(InitializeError::GuestRequest(
                    GuestRequestError::PostFailed(name, reason)
                ))
            )) if name == "HostRecord" && reason.contains("record failed")
        );
    }

    #[test]
    fn busy_registry_during_startup_fails_initialization() {
        let path = simple_guest_as_pathbuf().with_file_name("simpleguest-initial-data");
        let sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
        let registry = sandbox.host_funcs.clone();
        let _guard = registry.lock().unwrap();

        assert_matches!(
            sandbox.evolve(),
            Err(HyperlightError::HyperlightVmError(
                HyperlightVmError::Initialize(InitializeError::GuestRequest(
                    GuestRequestError::LockFailed(..)
                ))
            ))
        );
    }

    #[test]
    fn evolve_rejects_incomplete_initialization() {
        let path = simple_guest_as_pathbuf().with_file_name("simpleguest-incomplete-init");
        let sandbox = UninitializedSandbox::new(GuestBinary::FilePath(path), None).unwrap();
        let err = sandbox.evolve().unwrap_err();

        assert_matches!(
            err,
            HyperlightError::TransportError(msg)
                if msg == "Guest did not complete initialization"
        );
    }

    #[test]
    fn from_snapshot_rejects_incomplete_initialization() {
        let path = simple_guest_as_pathbuf().with_file_name("simpleguest-incomplete-init");
        let snapshot =
            Snapshot::from_binary(GuestBinary::FilePath(path), Default::default()).unwrap();

        let err = SandboxBuilder::from_snapshot(Arc::new(snapshot))
            .build()
            .unwrap_err();

        assert_matches!(
            err,
            HyperlightError::TransportError(msg)
                if msg == "Guest did not complete initialization"
        );
    }

    #[cfg(all(gdb, target_arch = "aarch64"))]
    #[test]
    fn missing_debug_vectors_does_not_reserve_the_debug_port() {
        #[cfg(kvm)]
        if matches!(
            crate::hypervisor::virtual_machine::get_available_hypervisor(),
            Some(crate::hypervisor::virtual_machine::HypervisorType::Kvm)
        ) {
            return;
        }
        let listener = std::net::TcpListener::bind("localhost:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut config = crate::sandbox::SandboxConfiguration::default();
        config.set_guest_debug_info(crate::sandbox::config::DebugInfo {
            port: address.port(),
        });
        let mut guest = UninitializedSandbox::new(
            GuestBinary::FilePath(simple_guest_as_pathbuf()),
            Some(config),
        )
        .unwrap();
        guest.load_info.debug_vectors = None;
        assert!(initialize_sandbox(guest).is_err());
        std::net::TcpListener::bind(address).expect("failed setup retained the GDB listener");
    }
}
