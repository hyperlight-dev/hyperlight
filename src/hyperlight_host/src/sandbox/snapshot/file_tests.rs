// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 The Hyperlight Authors.

//! Tests for the OCI Image Layout snapshot format (`super::file`).

#![cfg(test)]

use std::sync::Arc;

use hyperlight_testing::{c_simple_guest_as_pathbuf, simple_guest_as_pathbuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::file::digest::HashState;
use crate::func::Registerable;
use crate::mem::shared_mem::{ReadonlySharedMemory, SharedMemory as _};
use crate::sandbox::snapshot::{
    OciDigest, OciReference, OciTag, Snapshot, SnapshotBlob, SnapshotMemory,
};
use crate::{GuestBinary, HostFunctions, Sandbox, SandboxBuilder, UninitializedSandbox};

fn create_test_sandbox() -> Sandbox {
    let path = simple_guest_as_pathbuf();
    SandboxBuilder::from_file(path).build().unwrap()
}

fn create_c_test_sandbox() -> Sandbox {
    let path = c_simple_guest_as_pathbuf();
    SandboxBuilder::from_file(path).build().unwrap()
}

fn snapshot_with_shared_blobs(snapshot: &Snapshot, base: Option<&Snapshot>) -> Snapshot {
    let source = snapshot.snapshot_memory();
    let mut memory = SnapshotMemory::new(
        source.layers().to_vec().into_boxed_slice(),
        source.page_table_blob().clone(),
    )
    .unwrap();
    if let Some(base) = base {
        memory.inherit_base(base.snapshot_memory());
    }
    Snapshot {
        state: Arc::new(super::SnapshotState {
            memory: Arc::new(memory),
            ..(*snapshot.state).clone()
        }),
        metadata: snapshot.metadata.clone(),
    }
}

/// Startup replies survive release in the source guest, restore, and OCI loading.
#[test]
fn retained_initial_data_survives_snapshots() {
    use hyperlight_common::flatbuffer_wrappers::function_types::Bytes;

    let path = simple_guest_as_pathbuf().with_file_name("simpleguest-initial-data");
    let expected: Vec<u8> = (0..6 * 1024).map(|i| (i % 251) as u8).collect();
    let data = expected.clone();
    let mut sandbox = SandboxBuilder::from_file(path)
        .host_function("InitialData", move || vec![Bytes::copy_from_slice(&data)])
        .build()
        .unwrap();
    let actual: Vec<Bytes> = sandbox.call("ReadInitialData", ()).unwrap();
    assert_eq!(actual.concat(), expected);

    let snapshot = sandbox.snapshot().unwrap();
    sandbox.call::<()>("ClearInitialData", ()).unwrap();
    let actual: Vec<Bytes> = sandbox.call("ReadInitialData", ()).unwrap();
    assert!(actual.is_empty());

    sandbox.restore(snapshot.clone()).unwrap();
    let actual: Vec<Bytes> = sandbox.call("ReadInitialData", ()).unwrap();
    assert_eq!(actual.concat(), expected);

    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(dir.path(), &tag).unwrap();
    drop(sandbox);
    drop(snapshot);

    let loaded = Arc::new(Snapshot::checked_load(dir.path(), tag).unwrap());
    let mut restored = SandboxBuilder::from_snapshot(loaded.clone())
        .host_function("InitialData", Vec::<Bytes>::new)
        .build()
        .unwrap();
    let mut fork = SandboxBuilder::from_snapshot(loaded)
        .host_function("InitialData", Vec::<Bytes>::new)
        .build()
        .unwrap();

    restored.call::<()>("ClearInitialData", ()).unwrap();
    let actual: Vec<Bytes> = fork.call("ReadInitialData", ()).unwrap();
    assert_eq!(actual.concat(), expected);
}

#[test]
fn retained_h2g_bootstrap_survives_oci_round_trip() {
    use hyperlight_common::flatbuffer_wrappers::function_types::Bytes;

    let mut sandbox = create_test_sandbox();
    sandbox
        .call::<i32>(
            "RetainGuestByteChunks",
            vec![Bytes::from(vec![0x5a; 6 * 1024])],
        )
        .unwrap();

    let snapshot = sandbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();

    snapshot.save(dir.path(), &tag).unwrap();
    drop(sandbox);
    drop(snapshot);

    let loaded = Arc::new(Snapshot::checked_load(dir.path(), tag).unwrap());
    let mut restored = SandboxBuilder::from_snapshot(loaded).build().unwrap();

    let length: i32 = restored
        .call("ByteChunksLen", vec![Bytes::from(vec![0x3c; 24 * 1024])])
        .unwrap();

    assert_eq!(length, 24 * 1024);

    let retained: Vec<Bytes> = restored.call("ReadRetainedGuestByteChunks", ()).unwrap();
    assert_eq!(retained.concat(), vec![0x5a; 6 * 1024]);

    let res = restored.call::<i32>("ReleaseGuestByteChunks", ()).unwrap();
    assert_eq!(res, 6 * 1024);
}

fn random_sequence(sandbox: &mut Sandbox) -> [i32; 4] {
    std::array::from_fn(|_| sandbox.call("NextRandom", ()).unwrap())
}

fn random_long_sequence(sandbox: &mut Sandbox) -> [i64; 4] {
    std::array::from_fn(|_| sandbox.call("NextRandomLong", ()).unwrap())
}

fn libc_rng_reseed_request(sandbox: &Sandbox) -> u64 {
    let scratch_size = sandbox.mem_mgr.scratch_mem.mem_size();
    sandbox
        .mem_mgr
        .scratch_mem
        .read::<u64>(
            scratch_size - hyperlight_common::layout::SCRATCH_TOP_LIBC_RNG_SEED_OFFSET as usize,
        )
        .unwrap()
}

fn create_snapshot() -> Arc<Snapshot> {
    let mut sbox = create_test_sandbox();
    sbox.snapshot().unwrap()
}

#[test]
fn compact_sparse_memory_round_trips_with_both_loaders() {
    let original = create_snapshot();
    let memory = original.snapshot_memory();
    let mut page_tables = memory.page_table_bytes().to_vec();
    let mut live_gpa = None;
    for bytes in page_tables.as_chunks_mut::<{ super::PTE_SIZE }>().0 {
        let entry = super::vmem::PageTableEntry::from_le_bytes(*bytes);
        let gpa = entry & super::vmem::PTE_ADDR_MASK;
        if entry & super::vmem::PAGE_PRESENT != 0
            && memory.resolve(gpa, super::PAGE_SIZE).is_some()
            && *live_gpa.get_or_insert(gpa) != gpa
        {
            *bytes = (entry & !super::vmem::PAGE_PRESENT).to_le_bytes();
        }
    }
    let live_gpa = live_gpa.unwrap();
    let (layer, offset) = memory.resolve(live_gpa, super::PAGE_SIZE).unwrap();
    let expected = &memory.layers()[layer].memory().as_slice()[offset..offset + super::PAGE_SIZE];
    let sparse = Snapshot {
        state: Arc::new(super::SnapshotState {
            memory: Arc::new(
                SnapshotMemory::new(
                    memory.layers().to_vec().into_boxed_slice(),
                    super::memory::tests::page_tables_from_bytes(&page_tables),
                )
                .unwrap(),
            ),
            ..(*original.state).clone()
        }),
        metadata: original.metadata.clone(),
    };
    let compacted = sparse.compact(None).unwrap();
    let layer = &compacted.snapshot_memory().layers()[0];
    assert_eq!(layer.data_len(), super::memory::host_page_size());
    assert!(layer.data_len() < sparse.state.layout.get_memory_size().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let tag = OciTag::new("sparse").unwrap();
    compacted.save(directory.path(), &tag).unwrap();
    for checked in [false, true] {
        let loaded = if checked {
            Snapshot::checked_load(directory.path(), tag.clone())
        } else {
            Snapshot::load(directory.path(), tag.clone())
        }
        .unwrap();
        assert_eq!(loaded.snapshot_memory().layers().len(), 1);
        assert_eq!(
            &loaded.snapshot_memory().layers()[0].memory().as_slice()[..super::PAGE_SIZE],
            expected
        );
    }
}

#[test]
fn compaction_resets_ancestry_and_can_recover_config_save_capacity() {
    let root = create_snapshot();
    let selected = snapshot_with_shared_blobs(&root, Some(&root));
    let mut bloated = snapshot_with_shared_blobs(&root, None);
    Arc::get_mut(&mut Arc::get_mut(&mut bloated.state).unwrap().memory)
        .unwrap()
        .bases = (1..=30_000)
        .map(uuid::Uuid::from_u128)
        .chain(std::iter::once(selected.snapshot_memory().id))
        .collect();
    let directory = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();

    // Ancestry can exceed the config size limit even without adding memory layers.
    for checked in [false, true] {
        let error = if checked {
            bloated.checked_save(directory.path(), &tag)
        } else {
            bloated.save(directory.path(), &tag)
        }
        .unwrap_err();
        assert!(error.to_string().contains("config blob"), "{error}");
        assert!(
            error.to_string().contains("1048576 byte maximum"),
            "{error}"
        );
    }

    // Standalone compaction recovers save capacity but invalidates prior bases.
    let cleared = bloated.compact(None).unwrap();
    assert!(cleared.snapshot_memory().bases.is_empty());
    cleared.save(directory.path(), &tag).unwrap();
    cleared.checked_save(directory.path(), &tag).unwrap();
    assert!(root.load_in_lineage(directory.path(), tag.clone()).is_err());

    // Base-relative compaction retains only the chosen base's ancestry and ID.
    let anchored = bloated.compact(Some(&selected)).unwrap();
    let mut expected = selected.snapshot_memory().bases.clone();
    expected.push(selected.snapshot_memory().id);
    assert_eq!(anchored.snapshot_memory().bases, expected);
    anchored.save(directory.path(), &tag).unwrap();
    root.load_in_lineage(directory.path(), tag.clone()).unwrap();
    selected
        .checked_load_in_lineage(directory.path(), tag.clone())
        .unwrap();
    assert!(bloated.load_in_lineage(directory.path(), tag).is_err());
}

#[test]
fn compact_round_trip_preserves_base_blobs_and_execution_state() {
    let mut sandbox = create_test_sandbox();
    let base = sandbox.snapshot().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let tag = OciTag::new("base").unwrap();
    base.save(directory.path(), &tag).unwrap();
    let loaded_base = Snapshot::checked_load(directory.path(), tag).unwrap();

    for preserve in [false, true] {
        sandbox.restore(base.clone()).unwrap();
        let mut last = base.clone();
        for value in 1..=35 {
            assert_eq!(sandbox.call::<i32>("AddToStatic", 1i32).unwrap(), value);
            let captured = sandbox
                .snapshot()
                .unwrap()
                .with_metadata("compact-test", &value)
                .unwrap();
            let compacted = captured.compact(preserve.then_some(&loaded_base)).unwrap();
            let mut expected_bases = Vec::new();
            if preserve {
                expected_bases.clone_from(&loaded_base.snapshot_memory().bases);
                expected_bases.push(loaded_base.snapshot_memory().id);
            }
            assert_eq!(compacted.snapshot_memory().bases, expected_bases);
            let limit = if preserve {
                base.snapshot_memory().layers().len() + 1
            } else {
                1
            };
            assert!(compacted.snapshot_memory().layers().len() <= limit);
            assert_eq!(
                compacted.snapshot_generation(),
                captured.snapshot_generation()
            );
            assert_eq!(compacted.virtq(), captured.virtq());
            assert_eq!(
                serde_json::to_value(compacted.sregs()).unwrap(),
                serde_json::to_value(captured.sregs()).unwrap()
            );
            assert_eq!(
                compacted.metadata::<i32>("compact-test").unwrap(),
                Some(value)
            );
            // Debug gdb builds copy all pages, so an identical base blob need not survive.
            #[cfg(not(unshared_snapshot_mem))]
            if preserve && value == 1 {
                let blobs: Vec<_> = compacted.snapshot_memory().blobs().collect();
                assert!(
                    blobs
                        .iter()
                        .any(|blob| matches!(blob.hash.get().unwrap(), HashState::Verified(_)))
                );
                let uncached_bytes: usize = blobs
                    .iter()
                    .filter(|blob| !matches!(blob.hash.get().unwrap(), HashState::Verified(_)))
                    .map(|blob| blob.memory().as_slice().len())
                    .sum();
                let before = super::file::test_hashed_bytes();
                compacted
                    .save(directory.path(), &OciTag::new("compacted-cache").unwrap())
                    .unwrap();
                let hashed_bytes = super::file::test_hashed_bytes() - before;
                assert!(hashed_bytes >= uncached_bytes);
                assert!(hashed_bytes < uncached_bytes + 64 * 1024);
            }
            sandbox.restore(compacted.clone()).unwrap();
            last = compacted;
        }
        #[cfg(not(unshared_snapshot_mem))]
        if preserve {
            assert!(last.snapshot_memory().layers().iter().any(|layer| {
                loaded_base.snapshot_memory().layers().iter().any(|base| {
                    Arc::ptr_eq(layer, base)
                        || (layer.gpa_start() == base.gpa_start()
                            && layer.memory().as_slice() == base.memory().as_slice())
                })
            }));
        }
        let output = tempfile::tempdir().unwrap();
        let tag = OciTag::new("compacted").unwrap();
        last.save(output.path(), &tag).unwrap();
        let loaded = Arc::new(Snapshot::checked_load(output.path(), tag).unwrap());
        assert_eq!(loaded.snapshot_generation(), last.snapshot_generation());
        let mut restored = SandboxBuilder::from_snapshot(loaded).build().unwrap();
        assert_eq!(restored.call::<i32>("GetStatic", ()).unwrap(), 35);
        assert_eq!(restored.call::<i32>("AddToStatic", 1i32).unwrap(), 36);
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TestMetadata {
    format_version: u32,
    runtime: String,
}

/// `Result::unwrap_err` requires `T: Debug`, but `Snapshot` is not
/// `Debug`. This wrapper is the test-side equivalent.
#[track_caller]
fn unwrap_err_snapshot(r: crate::Result<Snapshot>) -> crate::HyperlightError {
    match r {
        Err(e) => e,
        Ok(_) => panic!("expected snapshot load to fail"),
    }
}

/// Locate the single config blob inside `oci_dir`. Returns its full
/// path. Used by tests that mutate the on-disk JSON.
fn find_config_blob(oci_dir: &std::path::Path) -> std::path::PathBuf {
    let manifest_bytes = std::fs::read(oci_dir.join("index.json")).unwrap();
    let index: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest_path = oci_dir.join("blobs").join("sha256").join(manifest_digest);
    let manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let cfg_digest = manifest["config"]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    oci_dir.join("blobs").join("sha256").join(cfg_digest)
}

/// Locate the snapshot (layer 0) blob inside `oci_dir`.
fn find_snapshot_blob(oci_dir: &std::path::Path) -> std::path::PathBuf {
    let index: Value =
        serde_json::from_slice(&std::fs::read(oci_dir.join("index.json")).unwrap()).unwrap();
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest_path = oci_dir.join("blobs").join("sha256").join(manifest_digest);
    let manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let snap_digest = manifest["layers"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    oci_dir.join("blobs").join("sha256").join(snap_digest)
}

// In-memory `from_snapshot` round-trips.

#[test]
fn from_snapshot_already_initialized_in_memory() {
    let snapshot = create_snapshot();
    let mut sbox2 = Sandbox::from_snapshot(snapshot, HostFunctions::default(), None).unwrap();
    let result: i32 = sbox2.call("GetStatic", ()).unwrap();
    assert_eq!(result, 0);
}

#[test]
fn from_snapshot_in_memory_pre_init() {
    let snap = Snapshot::from_binary(
        GuestBinary::FilePath(simple_guest_as_pathbuf()),
        crate::sandbox::SandboxConfiguration::default(),
    )
    .unwrap();
    let mut sbox = Sandbox::from_snapshot(Arc::new(snap), HostFunctions::default(), None).unwrap();
    assert_eq!(libc_rng_reseed_request(&sbox), 0);
    let result: i32 = sbox.call("GetStatic", ()).unwrap();
    assert_eq!(result, 0);
}

#[test]
fn snapshot_metadata_is_immutable_and_shares_state() {
    let snapshot = create_snapshot();
    let metadata = TestMetadata {
        format_version: 1,
        runtime: "test".to_string(),
    };

    let with_metadata = snapshot
        .with_metadata("snapshot-metadata-namespace-v1", &metadata)
        .unwrap();

    assert!(Arc::ptr_eq(&snapshot.state, &with_metadata.state));
    assert_eq!(
        snapshot
            .metadata::<TestMetadata>("snapshot-metadata-namespace-v1")
            .unwrap(),
        None
    );
    assert_eq!(
        with_metadata
            .metadata::<TestMetadata>("snapshot-metadata-namespace-v1")
            .unwrap(),
        Some(metadata)
    );
}

#[test]
fn snapshot_metadata_namespaces_are_independent() {
    let snapshot = create_snapshot();
    let first = snapshot.with_metadata("first", &1_u32).unwrap();
    let second = first.with_metadata("second", &2_u32).unwrap();
    let replaced = second.with_metadata("first", &3_u32).unwrap();

    assert_eq!(second.metadata::<u32>("first").unwrap(), Some(1));
    assert_eq!(replaced.metadata::<u32>("first").unwrap(), Some(3));
    assert_eq!(replaced.metadata::<u32>("second").unwrap(), Some(2));
}

// Round-trip via OCI layout on disk.

#[test]
fn save_rejects_malformed_existing_index_without_writing_blobs() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malformed-index");

    std::fs::create_dir(&path).unwrap();

    std::fs::write(
        path.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();

    std::fs::write(path.join("index.json"), b"not-json").unwrap();

    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();

    assert!(err.to_string().contains("index.json"));

    assert_eq!(std::fs::read(path.join("index.json")).unwrap(), b"not-json");

    assert!(
        !path.join("blobs").exists(),
        "save wrote snapshot blobs before validating the index"
    );

    assert!(
        !path.join(".hyperlight-index.lock").exists(),
        "save created a lock file before validating the index"
    );
}

#[test]
fn concurrent_snapshot_saves_preserve_all_tags() {
    use std::collections::HashSet;
    use std::sync::Barrier;
    use std::thread;

    const WRITERS: usize = 8;

    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concurrent");
    let barrier = Arc::new(Barrier::new(WRITERS));

    let handles: Vec<_> = (0..WRITERS)
        .map(|i| {
            let snapshot = Arc::clone(&snapshot);
            let barrier = Arc::clone(&barrier);
            let path = path.clone();

            thread::spawn(move || {
                let tag = format!("writer-{i}");
                barrier.wait();
                snapshot.save(&path, &OciTag::new(&tag).unwrap()).unwrap();
            })
        })
        .collect();

    for handle in handles {
        handle.join().unwrap();
    }

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();

    let tags: HashSet<String> = index["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|manifest| {
            manifest["annotations"]["org.opencontainers.image.ref.name"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();

    assert_eq!(tags.len(), WRITERS);

    for i in 0..WRITERS {
        assert!(
            tags.contains(&format!("writer-{i}")),
            "missing snapshot tag writer-{i}"
        );
    }
}

#[test]
fn round_trip_save_load_call() {
    let snapshot = create_snapshot();

    let dir = tempfile::tempdir().unwrap();
    let oci = dir.path().join("snap");
    snapshot
        .save(&oci, &OciTag::new("latest").unwrap())
        .unwrap();

    let loaded = Snapshot::checked_load(&oci, OciTag::new("latest").unwrap()).unwrap();
    let mut sbox2 =
        Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();

    let result: String = sbox2.call("Echo", "hello\n".to_string()).unwrap();
    assert_eq!(result, "hello\n");
}

#[test]
fn snapshot_metadata_round_trip() {
    let metadata = TestMetadata {
        format_version: 1,
        runtime: "test".to_string(),
    };
    let snapshot = create_snapshot()
        .with_metadata("snapshot-metadata-namespace-v1", &metadata)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata");

    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    let config: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    assert_eq!(
        config["metadata"],
        serde_json::json!({
            "snapshot-metadata-namespace-v1": {
                "format_version": 1,
                "runtime": "test",
            }
        })
    );
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();

    assert_eq!(
        loaded
            .metadata::<TestMetadata>("snapshot-metadata-namespace-v1")
            .unwrap(),
        Some(metadata)
    );
    assert_eq!(
        loaded.layout().get_guest_code_gva(),
        snapshot.layout().get_guest_code_gva()
    );
}

#[test]
fn snapshot_without_metadata_omits_config_field() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata");

    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    let config: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();

    assert!(config.get("metadata").is_none());
    assert_eq!(loaded.metadata::<Value>("missing").unwrap(), None);
}

#[test]
fn layered_writer_preserves_blobs_and_transport_geometry() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let manifest: Value =
        serde_json::from_slice(&std::fs::read(manifest_path(&path)).unwrap()).unwrap();
    let config: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    let layers = manifest["layers"].as_array().unwrap();
    assert_eq!(
        manifest["config"]["mediaType"],
        "application/vnd.hyperlight.snapshot.config.v8+json"
    );
    // `artifactType` mirrors `config.mediaType` so registries that surface
    // the distribution-spec referrers API report a useful type, and tooling
    // that falls back to `config.mediaType` sees the same value.
    assert_eq!(
        manifest["artifactType"],
        "application/vnd.hyperlight.snapshot.config.v8+json"
    );
    assert_eq!(config["abi_version"], 14);
    let blobs = snapshot.snapshot_memory().blobs().collect::<Vec<_>>();
    assert_eq!(layers.len(), blobs.len());

    for (index, blob) in blobs.iter().enumerate() {
        assert_eq!(
            layers[index]["mediaType"],
            "application/vnd.hyperlight.snapshot.memory.v2"
        );
        let bytes = std::fs::read(blob_path(&path, &layers[index])).unwrap();
        assert_eq!(bytes, blob.memory().as_slice());
        assert_eq!(config["layers"][index]["data_len"], blob.data_len());
        assert_eq!(
            config["layers"][index]["page_table_len"],
            blob.page_table_len()
        );
    }
    let page_table_layer = config["page_table_layer"].as_u64().unwrap() as usize;
    assert!(Arc::ptr_eq(
        blobs[page_table_layer],
        snapshot.snapshot_memory().page_table_blob()
    ));
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(
        loaded.snapshot_memory().layers().len(),
        snapshot.snapshot_memory().layers().len()
    );
    assert_eq!(
        loaded.layout().get_g2h_queue_size(),
        snapshot.layout().get_g2h_queue_size()
    );
    assert_eq!(
        loaded.layout().get_h2g_queue_size(),
        snapshot.layout().get_h2g_queue_size()
    );
    assert_eq!(
        loaded.layout().get_g2h_buffer_size(),
        snapshot.layout().get_g2h_buffer_size()
    );
    assert_eq!(
        loaded.layout().get_h2g_buffer_size(),
        snapshot.layout().get_h2g_buffer_size()
    );
    assert_eq!(
        loaded.layout().get_g2h_pool_pages(),
        snapshot.layout().get_g2h_pool_pages()
    );
    assert_eq!(
        loaded.layout().get_h2g_pool_pages(),
        snapshot.layout().get_h2g_pool_pages()
    );
}

#[test]
fn layered_snapshot_recapture_round_trip() {
    let mut snapshot = Arc::try_unwrap(create_snapshot()).ok().unwrap();
    let source = &snapshot.state.memory.layers()[0];
    let data = source.memory().as_slice();
    let data_len = source.data_len();
    let page_size = page_size::get();
    let boundary = (data_len / 2 / page_size) * page_size;
    assert!(boundary > 0 && boundary < data_len);
    let base = source.gpa_start();
    let scratch_base =
        hyperlight_common::layout::scratch_base_gpa(snapshot.layout().get_scratch_size());
    let mut layers = [(0, boundary), (boundary, data_len)]
        .map(|(start, end)| {
            let blob = SnapshotBlob::new(
                ReadonlySharedMemory::from_bytes(&data[start..end], end - start).unwrap(),
                base + start as u64,
                0,
                scratch_base,
            )
            .unwrap();
            Arc::new(blob)
        })
        .to_vec();
    layers.extend_from_slice(&snapshot.state.memory.layers()[1..]);
    let page_tables =
        super::memory::tests::page_tables_from_bytes(snapshot.state.memory.page_table_bytes());
    Arc::get_mut(&mut snapshot.state).unwrap().memory =
        Arc::new(SnapshotMemory::new(layers.into_boxed_slice(), page_tables).unwrap());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(manifest_path(&path)).unwrap()).unwrap();
    let layers = manifest["layers"].as_array().unwrap();
    let data_layers = snapshot.state.memory.layers().len();
    // The data layers, then a blob with only page tables.
    assert_eq!(layers.len(), data_layers + 1);

    for layer in layers {
        assert_eq!(layer["mediaType"], super::file::MT_SNAPSHOT_V2);
    }

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.snapshot_memory().layers().len(), data_layers);
    let mut sandbox =
        Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
    assert_eq!(
        sandbox
            .call::<String>("Echo", "layers".to_string())
            .unwrap(),
        "layers"
    );
    let initial = sandbox.call::<i32>("GetStatic", ()).unwrap();
    assert_eq!(
        sandbox.call::<i32>("AddToStatic", 42).unwrap(),
        initial + 42
    );
    let captured = sandbox.snapshot().unwrap();
    captured
        .save(&path, &OciTag::new("captured").unwrap())
        .unwrap();
    assert_eq!(sandbox.call::<i32>("AddToStatic", 1).unwrap(), initial + 43);

    let loaded = Snapshot::checked_load(&path, OciTag::new("captured").unwrap()).unwrap();
    let mut restored =
        Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
    assert_eq!(restored.call::<i32>("GetStatic", ()).unwrap(), initial + 42);
    assert_eq!(
        restored.call::<i32>("AddToStatic", 1).unwrap(),
        initial + 43
    );
}

#[test]
fn save_trusts_existing_blob_name_without_verifying_contents() {
    let snapshot = create_snapshot();

    let dir = tempfile::tempdir().unwrap();
    let oci = dir.path().join("snap");
    snapshot
        .save(&oci, &OciTag::new("latest").unwrap())
        .unwrap();

    // Overwrite the snapshot blob with wrong bytes of the same
    // length, simulating on-disk corruption.
    let snap_path = find_snapshot_blob(&oci);
    let len = std::fs::metadata(&snap_path).unwrap().len() as usize;
    std::fs::write(&snap_path, vec![0xAAu8; len]).unwrap();

    let before = super::file::test_hashed_bytes();
    snapshot
        .save(&oci, &OciTag::new("latest").unwrap())
        .unwrap();
    assert!(super::file::test_hashed_bytes() - before < len);
    assert_eq!(std::fs::read(&snap_path).unwrap(), vec![0xAAu8; len]);
    let error = unwrap_err_snapshot(Snapshot::checked_load(&oci, OciTag::new("latest").unwrap()));
    assert!(error.to_string().contains("digest mismatch"));
}

#[test]
fn checked_save_rehashes_memory_and_existing_blobs() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    let digest = snapshot.save(dir.path(), &tag).unwrap();
    let memory_bytes: usize = snapshot
        .state
        .memory
        .blobs()
        .map(|blob| blob.memory().as_slice().len())
        .sum();

    for _ in 0..2 {
        let before = super::file::test_hashed_bytes();
        let checked_digest = snapshot.checked_save(dir.path(), &tag).unwrap();
        assert!(super::file::test_hashed_bytes() - before >= 2 * memory_bytes);
        assert_eq!(checked_digest, digest);
    }
    Snapshot::checked_load(dir.path(), tag).unwrap();
}

#[test]
fn computed_blob_hash_mismatch_blocks_all_later_access() {
    let hash = super::file::digest::BlobHash::verified(hex::encode(Sha256::digest(
        b"original immutable bytes",
    )));
    let error = hash.verify_bytes(b"different bytes").unwrap_err();
    assert!(error.to_string().contains("digest mismatch"), "{error}");
    assert!(hash.get().is_err());
    assert!(hash.verify_bytes(b"original immutable bytes").is_err());
}

#[test]
fn blob_hash_verifies_open_file_once_and_rejects_later_corruption() {
    use std::io::{Seek, SeekFrom, Write};

    use super::file::digest::BlobHash;

    let bytes = b"immutable file bytes";
    let digest = hex::encode(Sha256::digest(bytes));
    let hash = BlobHash::declared(digest.clone());
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    let before = super::file::test_hashed_bytes();
    assert_eq!(
        hash.verify_file(&mut file).unwrap(),
        HashState::Verified(digest.as_str())
    );
    assert_eq!(super::file::test_hashed_bytes() - before, bytes.len());
    assert_eq!(file.stream_position().unwrap(), 0);

    file.write_all(b"corrupted file bytes").unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    let error = hash.verify_file(&mut file).unwrap_err();
    assert!(error.to_string().contains("digest mismatch"), "{error}");
    assert!(hash.get().is_err());
    assert_eq!(file.stream_position().unwrap(), 0);
}

#[test]
fn concurrent_blob_hash_verification_cannot_revive_invalid_hash() {
    use super::file::digest::BlobHash;

    let expected = hex::encode(Sha256::digest(b"immutable bytes"));
    for declared in [false, true] {
        let hash = if declared {
            BlobHash::declared(expected.clone())
        } else {
            BlobHash::unknown()
        };
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for index in 0..8 {
                let hash = &hash;
                let barrier = &barrier;
                let bytes: &[u8] = if index % 2 == 0 {
                    b"immutable bytes"
                } else {
                    b"corrupted bytes"
                };
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..16 {
                        let _ = hash.verify_bytes(bytes);
                    }
                });
            }
        });
        assert!(hash.get().is_err());
        assert!(hash.verify_bytes(b"immutable bytes").is_err());
    }
}

#[test]
fn checked_save_rejects_corrupt_destination_without_changing_files_or_index() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.checked_save(dir.path(), &tag).unwrap();
    let index = std::fs::read(dir.path().join("index.json")).unwrap();
    let path = find_snapshot_blob(dir.path());
    let len = std::fs::metadata(&path).unwrap().len() as usize;
    let new_tag = OciTag::new("must-not-publish").unwrap();
    for size in [len, len - 1] {
        let corrupt = vec![0xAAu8; size];
        std::fs::write(&path, &corrupt).unwrap();
        let error = snapshot.checked_save(dir.path(), &new_tag).unwrap_err();
        assert!(error.to_string().contains("mismatch"), "{error}");
        if size != len {
            assert!(snapshot.save(dir.path(), &new_tag).is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
        assert_eq!(std::fs::read(dir.path().join("index.json")).unwrap(), index);
    }
}

#[test]
fn save_reuses_hashes_across_saves_and_checked_loads() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(dir.path(), &tag).unwrap();
    let blob_len = std::fs::metadata(find_snapshot_blob(dir.path()))
        .unwrap()
        .len() as usize;

    let before = super::file::test_hashed_bytes();
    snapshot.save(dir.path(), &tag).unwrap();
    assert!(super::file::test_hashed_bytes() - before < blob_len);

    let loaded = Snapshot::checked_load(dir.path(), tag.clone()).unwrap();
    let before = super::file::test_hashed_bytes();
    loaded.save(dir.path(), &tag).unwrap();
    assert!(super::file::test_hashed_bytes() - before < blob_len);
    let loaded = Arc::new(Snapshot::checked_load(dir.path(), tag).unwrap());
    let mut sandbox = Sandbox::from_snapshot(loaded, HostFunctions::default(), None).unwrap();
    assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 0);
}

#[test]
fn lineage_requires_whole_base_provenance_without_retaining_unused_layers() {
    let base = create_snapshot();
    let unrelated = snapshot_with_shared_blobs(&base, None);
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    unrelated.save(dir.path(), &tag).unwrap();

    // Identical shared blobs do not establish lineage.
    for checked in [false, true] {
        let result = if checked {
            base.checked_load_in_lineage(dir.path(), tag.clone())
        } else {
            base.load_in_lineage(dir.path(), tag.clone())
        };
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("ancestor relationship")
        );
    }

    // Clearing ancestry prevents compaction from reintroducing an unrelated base.
    let packed = unrelated.compact(None).unwrap();
    assert!(packed.compact(Some(&base)).is_err());

    // A declared base remains eligible even when none of its blobs are retained.
    let descendant = snapshot_with_shared_blobs(&packed, Some(&base));
    let compacted = descendant.compact(Some(&base)).unwrap();
    assert!(compacted.snapshot_memory().blobs().all(|blob| {
        !base
            .snapshot_memory()
            .blobs()
            .any(|base| Arc::ptr_eq(blob, base))
    }));
    compacted.save(dir.path(), &tag).unwrap();
    base.load_in_lineage(dir.path(), tag.clone()).unwrap();
    base.checked_load_in_lineage(dir.path(), tag.clone())
        .unwrap();

    // Removing provenance must revoke eligibility despite compatible memory.
    rewrite_config(dir.path(), |config| {
        config.as_object_mut().unwrap().remove("bases");
    });
    assert!(base.load_in_lineage(dir.path(), tag.clone()).is_err());
    assert!(base.checked_load_in_lineage(dir.path(), tag).is_err());
}

#[test]
fn lineage_preserves_saved_base_identity_through_uncompacted_captures() {
    let mut sandbox = create_test_sandbox();
    let base = sandbox.snapshot().unwrap();
    let base_dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    base.save(base_dir.path(), &tag).unwrap();
    let loaded_base = Snapshot::checked_load(base_dir.path(), tag.clone()).unwrap();
    let mut restored = SandboxBuilder::from_snapshot(base.clone()).build().unwrap();
    let mut directories = Vec::new();

    // Restore/capture descendants remain eligible against a separately loaded base.
    for value in 1..=3 {
        assert_eq!(restored.call::<i32>("AddToStatic", 1i32).unwrap(), value);
        let captured = restored.snapshot().unwrap();
        let dir = tempfile::tempdir().unwrap();
        captured.save(dir.path(), &tag).unwrap();
        let ordinary = loaded_base
            .load_in_lineage(dir.path(), tag.clone())
            .unwrap();
        let checked = loaded_base
            .checked_load_in_lineage(dir.path(), tag.clone())
            .unwrap();
        assert_eq!(ordinary.snapshot_memory().id, captured.snapshot_memory().id);
        assert_eq!(checked.snapshot_memory().id, captured.snapshot_memory().id);
        restored.restore(Arc::new(checked)).unwrap();
        directories.push(dir);
    }
    assert_eq!(restored.call::<i32>("GetStatic", ()).unwrap(), 3);
    drop(restored);
    drop(directories);

    // Repeated live-source captures also inherit ancestry without an explicit restore.
    let mut previous = base;
    for value in 1..=3 {
        assert_eq!(sandbox.call::<i32>("AddToStatic", 1i32).unwrap(), value);
        let captured = sandbox.snapshot().unwrap();
        let dir = tempfile::tempdir().unwrap();
        captured.save(dir.path(), &tag).unwrap();
        loaded_base
            .load_in_lineage(dir.path(), tag.clone())
            .unwrap();
        previous
            .checked_load_in_lineage(dir.path(), tag.clone())
            .unwrap();
        previous = captured;
    }
}

#[test]
fn lineage_loads_ancestors_with_missing_blobs_and_preserves_target_state() {
    let ancestor = create_snapshot().with_metadata("state", &1_u32).unwrap();
    let child = snapshot_with_shared_blobs(&ancestor, Some(&ancestor));
    let descendant = snapshot_with_shared_blobs(&child, Some(&child))
        .with_metadata("state", &2_u32)
        .unwrap();
    let descendant_dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    descendant.save(descendant_dir.path(), &tag).unwrap();

    for checked in [false, true] {
        let source = if checked {
            Snapshot::checked_load(descendant_dir.path(), tag.clone())
        } else {
            Snapshot::load(descendant_dir.path(), tag.clone())
        }
        .unwrap();
        let ancestor_dir = tempfile::tempdir().unwrap();
        ancestor.save(ancestor_dir.path(), &tag).unwrap();
        let mut memory_bytes = 0;
        for blob in source.snapshot_memory().blobs() {
            let digest = blob.hash.get().unwrap().as_digest().unwrap();
            std::fs::remove_file(ancestor_dir.path().join("blobs/sha256").join(digest)).unwrap();
            memory_bytes += blob.memory().as_slice().len();
        }
        assert!(Snapshot::load(ancestor_dir.path(), tag.clone()).is_err());
        let before = super::file::test_hashed_bytes();
        let loaded = if checked {
            source.checked_load_in_lineage(ancestor_dir.path(), tag.clone())
        } else {
            source.load_in_lineage(ancestor_dir.path(), tag.clone())
        }
        .unwrap();
        assert!(super::file::test_hashed_bytes() - before < memory_bytes);
        assert_eq!(loaded.snapshot_memory().id, ancestor.snapshot_memory().id);
        assert_eq!(
            loaded.snapshot_memory().bases,
            ancestor.snapshot_memory().bases
        );
        assert_eq!(loaded.metadata::<u32>("state").unwrap(), Some(1));
        for (loaded, source) in loaded
            .snapshot_memory()
            .blobs()
            .zip(source.snapshot_memory().blobs())
        {
            assert!(Arc::ptr_eq(loaded, source));
        }
    }
}

#[test]
fn lineage_rejects_siblings_with_shared_ancestry_and_memory() {
    let ancestor = create_snapshot();
    let first = snapshot_with_shared_blobs(&ancestor, Some(&ancestor));
    let second = snapshot_with_shared_blobs(&ancestor, Some(&ancestor));
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    second.save(dir.path(), &tag).unwrap();

    for checked in [false, true] {
        let error = if checked {
            first.checked_load_in_lineage(dir.path(), tag.clone())
        } else {
            first.load_in_lineage(dir.path(), tag.clone())
        }
        .err()
        .unwrap();
        assert!(
            error.to_string().contains("ancestor relationship"),
            "{error}"
        );
    }
}

#[test]
fn lineage_restores_ancestor_execution_state() {
    let mut sandbox = create_test_sandbox();
    let ancestor = sandbox.snapshot().unwrap();
    assert_eq!(sandbox.call::<i32>("AddToStatic", 1_i32).unwrap(), 1);
    let descendant = sandbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    ancestor.save(dir.path(), &tag).unwrap();

    for checked in [false, true] {
        let loaded = if checked {
            descendant.checked_load_in_lineage(dir.path(), tag.clone())
        } else {
            descendant.load_in_lineage(dir.path(), tag.clone())
        }
        .unwrap();
        let mut restored = SandboxBuilder::from_snapshot(Arc::new(loaded))
            .build()
            .unwrap();
        assert_eq!(restored.call::<i32>("GetStatic", ()).unwrap(), 0);
    }
}

#[test]
fn malformed_snapshot_provenance_is_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    for (id, bases) in [
        (serde_json::json!("not-an-id"), serde_json::json!([])),
        (
            serde_json::json!(snapshot.snapshot_memory().id.to_string()),
            serde_json::json!(["not-an-id"]),
        ),
        (
            serde_json::json!(uuid::Uuid::nil().to_string()),
            serde_json::json!([]),
        ),
        (
            serde_json::json!(snapshot.snapshot_memory().id.to_string()),
            serde_json::json!([snapshot.snapshot_memory().id.to_string()]),
        ),
        (
            serde_json::Value::Null,
            serde_json::json!([snapshot.snapshot_memory().id.to_string()]),
        ),
        (serde_json::Value::Null, serde_json::json!([])),
    ] {
        snapshot.save(dir.path(), &tag).unwrap();
        rewrite_config(dir.path(), |config| {
            config["snapshot_id"] = id;
            config["bases"] = bases;
        });
        assert!(Snapshot::load(dir.path(), tag.clone()).is_err());
        assert!(Snapshot::checked_load(dir.path(), tag.clone()).is_err());
    }
    snapshot.save(dir.path(), &tag).unwrap();
    rewrite_config(dir.path(), |config| {
        config.as_object_mut().unwrap().remove("snapshot_id");
        config.as_object_mut().unwrap().remove("bases");
    });
    assert!(Snapshot::load(dir.path(), tag.clone()).is_err());
    assert!(Snapshot::checked_load(dir.path(), tag).is_err());
}

#[test]
fn load_reuses_declared_digests_without_promoting_them_to_verified() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(dir.path(), &tag).unwrap();
    let memory_bytes: usize = snapshot
        .snapshot_memory()
        .blobs()
        .map(|blob| blob.memory().as_slice().len())
        .sum();
    let before = super::file::test_hashed_bytes();
    let base = Snapshot::load(dir.path(), tag.clone()).unwrap();

    // Ordinary loading retains declared digests without hashing memory or verifying them.
    assert!(super::file::test_hashed_bytes() - before < memory_bytes);
    assert!(
        base.snapshot_memory()
            .blobs()
            .all(|blob| { matches!(blob.hash.get().unwrap(), HashState::Declared(_)) })
    );

    // Omit the base files: ordinary lineage loading can reuse declarations,
    // whereas checked loading requires verified digests.
    let other = tempfile::tempdir().unwrap();
    let before = super::file::test_hashed_bytes();
    let derived = snapshot_with_shared_blobs(&base, Some(&base));
    derived.save(other.path(), &tag).unwrap();
    assert!(super::file::test_hashed_bytes() - before < memory_bytes);
    for blob in base.snapshot_memory().blobs() {
        let HashState::Declared(digest) = blob.hash.get().unwrap() else {
            panic!("ordinary load must retain a declared hash");
        };
        std::fs::remove_file(other.path().join("blobs/sha256").join(digest)).unwrap();
    }
    assert!(
        base.checked_load_in_lineage(other.path(), tag.clone())
            .is_err()
    );
    let loaded = base.load_in_lineage(other.path(), tag.clone()).unwrap();
    for (layer, base) in loaded
        .snapshot_memory()
        .blobs()
        .zip(base.snapshot_memory().blobs())
    {
        assert!(Arc::ptr_eq(layer, base));
    }
    // Checked saving must hash the shared memory rather than trust its declarations.
    let checked_dir = tempfile::tempdir().unwrap();
    let before = super::file::test_hashed_bytes();
    loaded.checked_save(checked_dir.path(), &tag).unwrap();
    assert!(super::file::test_hashed_bytes() - before >= memory_bytes);
    assert!(
        base.snapshot_memory()
            .blobs()
            .all(|blob| matches!(blob.hash.get().unwrap(), HashState::Verified(_)))
    );
    Snapshot::checked_load(checked_dir.path(), tag).unwrap();
}

#[test]
fn load_accepts_wrong_content_digest_but_rejects_wrong_size() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(dir.path(), &tag).unwrap();
    let path = find_snapshot_blob(dir.path());

    // Corrupt content without changing its size or declared digest.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(Snapshot::checked_load(dir.path(), tag.clone()).is_err());
    let trusted = Snapshot::load(dir.path(), tag.clone()).unwrap();
    let derived = snapshot_with_shared_blobs(&trusted, Some(&trusted));
    let derived_dir = tempfile::tempdir().unwrap();
    derived.save(derived_dir.path(), &tag).unwrap();
    assert!(
        trusted
            .checked_load_in_lineage(derived_dir.path(), tag.clone())
            .is_err()
    );
    // Ordinary save preserves the declaration; checked save rejects the mismatch.
    let output = tempfile::tempdir().unwrap();
    trusted.save(output.path(), &tag).unwrap();
    assert!(Snapshot::checked_load(output.path(), tag.clone()).is_err());
    let index = std::fs::read(output.path().join("index.json")).unwrap();
    let error = trusted.checked_save(output.path(), &tag).unwrap_err();
    assert!(error.to_string().contains("digest mismatch"), "{error}");
    assert_eq!(
        std::fs::read(output.path().join("index.json")).unwrap(),
        index
    );

    // Release all shared mappings before truncation (required on Windows).
    // Unlike a content mismatch, a size mismatch must fail even ordinary loading.
    drop(derived);
    drop(trusted);
    bytes.pop();
    std::fs::write(path, bytes).unwrap();
    assert!(Snapshot::load(dir.path(), tag).is_err());
}

#[test]
fn checked_save_rejects_bad_declaration_and_blocks_shared_reuse() {
    let snapshot = create_snapshot();
    let base_dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(base_dir.path(), &tag).unwrap();

    // Load bytes whose actual digest differs from the unchanged declaration.
    let path = find_snapshot_blob(base_dir.path());
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(path, bytes).unwrap();
    let base = Snapshot::load(base_dir.path(), tag.clone()).unwrap();
    let derived = snapshot_with_shared_blobs(&base, Some(&base));
    let declared_dir = tempfile::tempdir().unwrap();
    derived.save(declared_dir.path(), &tag).unwrap();
    for blob in base.snapshot_memory().blobs() {
        let HashState::Declared(digest) = blob.hash.get().unwrap() else {
            panic!("ordinary load must retain a declared hash");
        };
        std::fs::remove_file(declared_dir.path().join("blobs/sha256").join(digest)).unwrap();
    }

    // Verification must fail without publishing a corrected snapshot.
    let output = tempfile::tempdir().unwrap();
    let error = base.checked_save(output.path(), &tag).unwrap_err();
    assert!(error.to_string().contains("digest mismatch"), "{error}");
    assert!(!output.path().join("index.json").exists());

    // Shared references must not fall back to trusting the rejected declaration.
    let error = derived.save(output.path(), &tag).unwrap_err();
    assert!(error.to_string().contains("digest mismatch"), "{error}");
    assert!(
        base.load_in_lineage(declared_dir.path(), tag.clone())
            .is_err()
    );
    assert!(
        base.checked_load_in_lineage(declared_dir.path(), tag.clone())
            .is_err()
    );

    assert!(!output.path().join("index.json").exists());
}

#[test]
fn checked_lineage_resolves_missing_blobs_without_rehashing() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(dir.path(), &tag).unwrap();
    let base = Snapshot::checked_load(dir.path(), tag.clone()).unwrap();
    let uncached = Snapshot::load(dir.path(), tag.clone()).unwrap();
    let other = tempfile::tempdir().unwrap();
    let derived = snapshot_with_shared_blobs(&snapshot, Some(&snapshot));
    derived.save(other.path(), &tag).unwrap();

    // Remove base blobs from the descendant so only a verified base can supply them.
    let memory_bytes: usize = base
        .snapshot_memory()
        .blobs()
        .map(|blob| {
            let HashState::Verified(digest) = blob.hash.get().unwrap() else {
                panic!("checked load must verify the blob hash");
            };
            std::fs::remove_file(other.path().join("blobs/sha256").join(digest)).unwrap();
            blob.memory().as_slice().len()
        })
        .sum();

    assert!(Snapshot::checked_load(other.path(), tag.clone()).is_err());
    assert!(
        uncached
            .checked_load_in_lineage(other.path(), tag.clone())
            .is_err()
    );

    // Reuse the verified base without rehashing, then restore the complete target state.
    let before = super::file::test_hashed_bytes();
    let loaded = base
        .checked_load_in_lineage(other.path(), tag.clone())
        .unwrap();
    assert!(super::file::test_hashed_bytes() - before < memory_bytes);
    for (loaded, base) in loaded
        .snapshot_memory()
        .blobs()
        .zip(base.snapshot_memory().blobs())
    {
        assert!(Arc::ptr_eq(loaded, base));
    }
    let before = super::file::test_hashed_bytes();
    loaded.save(other.path(), &tag).unwrap();
    assert!(super::file::test_hashed_bytes() - before < memory_bytes);
    let mut sandbox = SandboxBuilder::from_snapshot(Arc::new(loaded))
        .build()
        .unwrap();
    assert_eq!(sandbox.call::<i32>("AddToStatic", 1i32).unwrap(), 1);
}

#[test]
#[cfg(not(unshared_snapshot_mem))]
fn checked_lineage_retains_shared_layers_and_verifies_new_memory() {
    let mut sandbox = create_test_sandbox();
    let base = sandbox.snapshot().unwrap();
    let base_dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    base.save(base_dir.path(), &tag).unwrap();
    let base = Arc::new(Snapshot::checked_load(base_dir.path(), tag.clone()).unwrap());
    sandbox.restore(base.clone()).unwrap();

    // Each checkpoint shares the verified base while preserving newly changed state.
    let mut last_dir = None;
    for value in 1..=3 {
        assert_eq!(sandbox.call::<i32>("AddToStatic", 1i32).unwrap(), value);
        let captured = sandbox.snapshot().unwrap();
        assert!(captured.snapshot_memory().layers().iter().any(|layer| {
            base.snapshot_memory()
                .layers()
                .iter()
                .any(|base| Arc::ptr_eq(layer, base))
        }));
        let compacted = captured.compact(Some(&base)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        compacted.save(dir.path(), &tag).unwrap();
        let loaded = Arc::new(
            base.checked_load_in_lineage(dir.path(), tag.clone())
                .unwrap(),
        );
        assert!(loaded.snapshot_memory().layers().iter().any(|layer| {
            base.snapshot_memory()
                .layers()
                .iter()
                .any(|base| Arc::ptr_eq(layer, base))
        }));
        assert!(
            loaded.snapshot_memory().layers().len() <= base.snapshot_memory().layers().len() + 1
        );
        sandbox.restore(loaded).unwrap();
        last_dir = Some(dir);
    }
    assert_eq!(sandbox.call::<i32>("GetStatic", ()).unwrap(), 3);
    drop(sandbox);

    // New layers are not covered by the base's verification and must be checked.
    let dir = last_dir.unwrap();
    let loaded = base
        .checked_load_in_lineage(dir.path(), tag.clone())
        .unwrap();
    let new_blob = loaded
        .snapshot_memory()
        .blobs()
        .find(|blob| {
            !base
                .snapshot_memory()
                .blobs()
                .any(|base| Arc::ptr_eq(blob, base))
        })
        .unwrap();
    let HashState::Verified(digest) = new_blob.hash.get().unwrap() else {
        panic!("checked lineage loading must verify the new blob hash");
    };
    let path = dir.path().join("blobs/sha256").join(digest);
    drop(loaded);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(path, bytes).unwrap();
    let error = base.checked_load_in_lineage(dir.path(), tag).err().unwrap();
    assert!(error.to_string().contains("digest mismatch"), "{error}");
}

#[test]
fn save_trusts_replaced_files_and_writes_new_destinations() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(dir.path(), &tag).unwrap();
    let blob = find_snapshot_blob(dir.path());
    let replacement = dir.path().join("replacement");
    std::fs::copy(&blob, &replacement).unwrap();
    std::fs::rename(replacement, &blob).unwrap();
    let blob_len = std::fs::metadata(&blob).unwrap().len() as usize;
    let before = super::file::test_hashed_bytes();
    snapshot.save(dir.path(), &tag).unwrap();
    assert!(super::file::test_hashed_bytes() - before < blob_len);

    let other = tempfile::tempdir().unwrap();
    snapshot.save(other.path(), &tag).unwrap();
    Snapshot::checked_load(other.path(), tag).unwrap();
}

#[test]
fn snapshot_and_pt_size_round_trip() {
    let snap = create_snapshot();
    let original_snapshot_size = snap.snapshot_memory().gpa_span_len();
    let original_pt_size = snap.snapshot_memory().page_table_len();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("running");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(
        loaded.snapshot_memory().gpa_span_len(),
        original_snapshot_size
    );
    assert_eq!(loaded.snapshot_memory().page_table_len(), original_pt_size);
}

#[test]
fn snapshot_generation_round_trip() {
    let mut sbox = create_test_sandbox();
    sbox.call::<String>("Echo", "a".to_string()).unwrap();
    let snap1 = sbox.snapshot().unwrap();
    sbox.call::<String>("Echo", "b".to_string()).unwrap();
    sbox.call::<String>("Echo", "c".to_string()).unwrap();
    let snap3 = sbox.snapshot().unwrap();
    let gen1 = snap1.snapshot_generation();
    let gen3 = snap3.snapshot_generation();
    assert_ne!(gen1, gen3);

    let dir = tempfile::tempdir().unwrap();
    let p1 = dir.path().join("s1");
    let p3 = dir.path().join("s3");
    snap1.save(&p1, &OciTag::new("latest").unwrap()).unwrap();
    snap3.save(&p3, &OciTag::new("latest").unwrap()).unwrap();

    let loaded1 = Snapshot::checked_load(&p1, OciTag::new("latest").unwrap()).unwrap();
    let loaded3 = Snapshot::checked_load(&p3, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded1.snapshot_generation(), gen1);
    assert_eq!(loaded3.snapshot_generation(), gen3);
}

/// A disk round-trip preserves captured MSR reset state.
#[cfg(target_arch = "x86_64")]
#[test]
fn msrs_round_trip_via_disk() {
    let snap = create_snapshot();
    let original = snap.msrs().cloned();
    assert!(
        original.as_ref().is_some_and(|m| !m.is_empty()),
        "a running snapshot should capture a non-empty MSR reset set"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.msrs(), original.as_ref());
}

/// A config with no `msrs` key is rejected.
#[cfg(target_arch = "x86_64")]
#[test]
fn snapshot_without_msrs_key_is_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let obj = cfg.as_object_mut().unwrap();
        assert!(
            obj.remove("msrs").is_some(),
            "a running x86_64 snapshot config should carry msrs to remove"
        );
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "missing field `msrs`");
}

/// A snapshot whose reset set includes a declared guest MSR carries that
/// MSR's guest-written value across a disk round-trip. Loading with a
/// matching config restores the value, and restore-in-place returns it
/// after an overwrite.
#[cfg(target_arch = "x86_64")]
#[test]
fn disk_snapshot_restores_declared_msr_value() {
    const SYSENTER_CS: u32 = 0x174;
    let sentinel: u64 = 0xDEAD_BEEF;

    let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .guest_msrs(&[SYSENTER_CS])
        .unwrap()
        .build()
        .unwrap();
    source
        .call::<()>("WriteMSR", (SYSENTER_CS, sentinel))
        .unwrap();
    let snap = source.snapshot().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap());

    let mut sbox = SandboxBuilder::from_snapshot(loaded.clone())
        .guest_msrs(&[SYSENTER_CS])
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(sbox.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), sentinel);

    sbox.call::<()>("WriteMSR", (SYSENTER_CS, sentinel ^ 0x55))
        .unwrap();
    sbox.restore(loaded).unwrap();
    assert_eq!(sbox.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), sentinel);
}

/// A disk snapshot restores into a destination that declares a superset of the
/// snapshot's guest MSRs.
#[cfg(target_arch = "x86_64")]
#[test]
fn disk_snapshot_restores_into_superset_guest_msrs() {
    const SYSENTER_CS: u32 = 0x174;
    const SYSENTER_ESP: u32 = 0x175;
    let sentinel: u64 = 0xDEAD_BEEF;

    let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .guest_msrs(&[SYSENTER_CS])
        .unwrap()
        .build()
        .unwrap();
    source
        .call::<()>("WriteMSR", (SYSENTER_CS, sentinel))
        .unwrap();
    let snap = source.snapshot().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap());

    let mut sbox = SandboxBuilder::from_snapshot(loaded)
        .guest_msrs(&[SYSENTER_CS, SYSENTER_ESP])
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(sbox.call::<u64>("ReadMSR", SYSENTER_CS).unwrap(), sentinel);
}

/// A disk snapshot is rejected when it captured an MSR the destination neither
/// declares nor covers as a core MSR. The destination declares nothing, so the
/// snapshot's declared MSR is outside its restorable set. The contract is the
/// same on every backend.
#[cfg(target_arch = "x86_64")]
#[test]
fn disk_snapshot_non_superset_guest_msrs_rejected() {
    const SYSENTER_CS: u32 = 0x174;
    let sentinel: u64 = 0x1234;

    let mut source = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .guest_msrs(&[SYSENTER_CS])
        .unwrap()
        .build()
        .unwrap();
    source
        .call::<()>("WriteMSR", (SYSENTER_CS, sentinel))
        .unwrap();
    let snap = source.snapshot().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap());

    let err = Sandbox::from_snapshot(loaded.clone(), HostFunctions::default(), None)
        .expect_err("loading a snapshot MSR the destination cannot restore must fail");
    assert!(
        format!("{err:?}").contains("InvalidSnapshotMsrIndex"),
        "expected an MSR reset-set mismatch, got: {err:?}"
    );

    let mut target = create_test_sandbox();
    let err = target
        .restore(loaded)
        .expect_err("restore of a snapshot MSR the destination cannot restore must fail");
    assert!(
        format!("{err:?}").contains("InvalidSnapshotMsrIndex"),
        "expected an MSR reset-set mismatch, got: {err:?}"
    );
    assert!(target.status().is_ready());
}

#[cfg(target_arch = "x86_64")]
#[test]
fn restore_x2apic_snapshot_preserves_target() {
    use crate::hypervisor::regs::APIC_BASE_X2APIC_ENABLE;

    let mut snapshot = create_snapshot();
    let state = Arc::get_mut(&mut Arc::get_mut(&mut snapshot).unwrap().state).unwrap();
    state.sregs.as_mut().unwrap().apic_base |= APIC_BASE_X2APIC_ENABLE;

    let mut target = create_test_sandbox();
    target.call::<i32>("AddToStatic", 5i32).unwrap();
    let cached = target.snapshot().unwrap();

    let error = target.restore(snapshot).unwrap_err();
    assert!(
        format!("{error:?}").contains("InvalidSnapshotApicBase"),
        "expected an APIC base rejection, got: {error:?}"
    );
    assert!(target.status().is_ready());
    assert!(Arc::ptr_eq(target.snapshot.as_ref().unwrap(), &cached));
    assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 5);
}

#[test]
fn pre_init_snapshot_cannot_be_persisted() {
    let snap = Snapshot::from_binary(
        GuestBinary::FilePath(simple_guest_as_pathbuf()),
        crate::sandbox::SandboxConfiguration::default(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("preinit");
    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{}", err);
    assert!(
        msg.contains("pre-init snapshots cannot be persisted"),
        "expected pre-init rejection, got: {}",
        msg
    );
    assert!(
        !path.exists(),
        "a rejected save must not create the layout directory"
    );
}

// Restore semantics.

#[test]
fn restore_from_loaded_snapshot() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap());
    let mut sbox2 = Sandbox::from_snapshot(loaded.clone(), HostFunctions::default(), None).unwrap();

    sbox2.call::<i32>("AddToStatic", 5i32).unwrap();
    assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 5);

    sbox2.restore(loaded).unwrap();
    assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 0);
}

#[test]
fn restore_missing_transport_preserves_target() {
    // Remove transport from a snapshot with valid memory and vCPU state.
    let mut bad_snapshot = create_snapshot();
    let snapshot = Arc::get_mut(&mut bad_snapshot).unwrap();
    Arc::get_mut(&mut snapshot.state).unwrap().virtq = None;

    // Seed guest state and read the mapped file before caching the snapshot.
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), vec![0x5a; page_size::get() * 2]).unwrap();

    let mut target = create_test_sandbox();
    target.call::<i32>("AddToStatic", 5i32).unwrap();

    let guest_base = 0x200000000_u64;
    target.map_file_cow(file.path(), guest_base).unwrap();

    let args = (guest_base, hyperlight_common::vmem::PAGE_SIZE as u64, true);
    let expected = vec![0x5a; hyperlight_common::vmem::PAGE_SIZE];
    assert_eq!(
        target.call::<Vec<u8>>("ReadMappedBuffer", args).unwrap(),
        expected
    );

    let cached = target.snapshot().unwrap();
    let generation = target.mem_mgr.snapshot_count;

    // Reject the restore without changing the target's live or cached state.
    let error = target.restore(bad_snapshot).unwrap_err();

    assert!(
        error.to_string().contains("no canonical transport state"),
        "{error}"
    );
    assert!(target.status().is_ready());
    assert!(Arc::ptr_eq(target.snapshot.as_ref().unwrap(), &cached));
    assert_eq!(target.mem_mgr.snapshot_count, generation);
    assert_eq!(
        target
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (guest_base, hyperlight_common::vmem::PAGE_SIZE as u64, false),
            )
            .unwrap(),
        expected
    );
    assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 5);
}

#[test]
fn load_invalid_transport_layout_preserves_target() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    let tag = OciTag::new("latest").unwrap();
    snapshot.save(&path, &tag).unwrap();

    rewrite_config(&path, |cfg| {
        cfg["layout"]["h2g_queue_size"] = Value::from(3);
    });

    // Seed guest state and read the mapped file before caching the snapshot.
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), vec![0x5a; page_size::get() * 2]).unwrap();

    let mut target = create_test_sandbox();
    target.call::<i32>("AddToStatic", 5i32).unwrap();

    let guest_base = 0x200000000_u64;
    target.map_file_cow(file.path(), guest_base).unwrap();

    let args = (guest_base, hyperlight_common::vmem::PAGE_SIZE as u64, true);
    let expected = vec![0x5a; hyperlight_common::vmem::PAGE_SIZE];
    assert_eq!(
        target.call::<Vec<u8>>("ReadMappedBuffer", args).unwrap(),
        expected
    );
    let cached = target.snapshot().unwrap();
    let generation = target.mem_mgr.snapshot_count;

    let error = Snapshot::load(&path, tag)
        .and_then(|snapshot| target.restore(Arc::new(snapshot)))
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("h2g_queue_size (3) is not a valid transport value"),
        "{error}"
    );
    assert!(target.status().is_ready());
    assert!(Arc::ptr_eq(target.snapshot.as_ref().unwrap(), &cached));
    assert_eq!(target.mem_mgr.snapshot_count, generation);

    assert_eq!(
        target
            .call::<Vec<u8>>(
                "ReadMappedBuffer",
                (guest_base, hyperlight_common::vmem::PAGE_SIZE as u64, false),
            )
            .unwrap(),
        expected
    );
    assert_eq!(target.call::<i32>("GetStatic", ()).unwrap(), 5);
}

/// Independent loads of the same image are structurally identical, so a
/// sandbox built from one accepts a restore from the other.
#[test]
fn restore_across_independent_oci_loads_succeeds() {
    let snap1 = create_snapshot();

    let dir = tempfile::tempdir().unwrap();
    let p1 = dir.path().join("snap1");
    snap1.save(&p1, &OciTag::new("latest").unwrap()).unwrap();
    let p2 = dir.path().join("snap2");
    snap1.save(&p2, &OciTag::new("latest").unwrap()).unwrap();

    let loaded1 = Arc::new(Snapshot::checked_load(&p1, OciTag::new("latest").unwrap()).unwrap());
    let loaded2 = Arc::new(Snapshot::checked_load(&p2, OciTag::new("latest").unwrap()).unwrap());

    let mut sbox = Sandbox::from_snapshot(loaded2, HostFunctions::default(), None).unwrap();
    sbox.restore(loaded1).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 0);
}

#[test]
fn cow_does_not_mutate_backing_file() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    // Hash every blob file to verify nothing changes after a CoW write
    // through the loaded sandbox.
    let blobs_dir = path.join("blobs").join("sha256");
    let snapshot_before: std::collections::BTreeMap<_, _> = std::fs::read_dir(&blobs_dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let bytes = std::fs::read(e.path()).unwrap();
            (e.file_name(), bytes)
        })
        .collect();

    {
        let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
        let mut sbox =
            Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
        sbox.call::<i32>("AddToStatic", 99).unwrap();
    }

    let snapshot_after: std::collections::BTreeMap<_, _> = std::fs::read_dir(&blobs_dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let bytes = std::fs::read(e.path()).unwrap();
            (e.file_name(), bytes)
        })
        .collect();
    assert_eq!(
        snapshot_before, snapshot_after,
        "CoW writes must not mutate any blob in the OCI layout"
    );
}

// Architecture, hypervisor, and ABI gating.

/// Compute sha256 of `bytes` and return the lowercase hex digest.
fn sha256_hex(bytes: &[u8]) -> String {
    let arr: [u8; 32] = Sha256::digest(bytes).into();
    hex::encode(arr)
}

fn rewrite_config<F: FnOnce(&mut Value)>(oci_dir: &std::path::Path, mutate: F) {
    // Mutate the config blob and rewrite the manifest and index so blob
    // filenames, descriptor sizes, and descriptor digests stay consistent.
    // For tests that target the digest layer directly, write raw bytes.
    let cfg_path = find_config_blob(oci_dir);
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    mutate(&mut cfg);
    let new_cfg_bytes = serde_json::to_vec_pretty(&cfg).unwrap();
    let new_cfg_hex = sha256_hex(&new_cfg_bytes);
    let blobs_dir = oci_dir.join("blobs").join("sha256");
    let new_cfg_path = blobs_dir.join(&new_cfg_hex);
    std::fs::write(&new_cfg_path, &new_cfg_bytes).unwrap();
    if new_cfg_path != cfg_path {
        std::fs::remove_file(&cfg_path).ok();
    }

    let mp = manifest_path(oci_dir);
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    manifest["config"]["digest"] = Value::from(format!("sha256:{}", new_cfg_hex));
    manifest["config"]["size"] = Value::from(new_cfg_bytes.len() as u64);
    let new_manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let new_manifest_hex = sha256_hex(&new_manifest_bytes);
    let new_manifest_path = blobs_dir.join(&new_manifest_hex);
    std::fs::write(&new_manifest_path, &new_manifest_bytes).unwrap();
    if new_manifest_path != mp {
        std::fs::remove_file(&mp).ok();
    }

    let index_path = oci_dir.join("index.json");
    let mut index: Value = serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["manifests"][0]["digest"] = Value::from(format!("sha256:{}", new_manifest_hex));
    index["manifests"][0]["size"] = Value::from(new_manifest_bytes.len() as u64);
    std::fs::write(index_path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
}

/// Locate the manifest blob path inside `oci_dir`.
fn manifest_path(oci_dir: &std::path::Path) -> std::path::PathBuf {
    let index: Value =
        serde_json::from_slice(&std::fs::read(oci_dir.join("index.json")).unwrap()).unwrap();
    let digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    oci_dir.join("blobs").join("sha256").join(digest)
}

/// Mutate the on-disk manifest JSON and keep the index's manifest
/// descriptor `size` and `digest` in sync.
fn rewrite_manifest<F: FnOnce(&mut Value)>(oci_dir: &std::path::Path, mutate: F) {
    let mp = manifest_path(oci_dir);
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&mp).unwrap()).unwrap();
    mutate(&mut manifest);
    let new_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let new_hex = sha256_hex(&new_bytes);
    let blobs_dir = oci_dir.join("blobs").join("sha256");
    let new_path = blobs_dir.join(&new_hex);
    std::fs::write(&new_path, &new_bytes).unwrap();
    if new_path != mp {
        std::fs::remove_file(&mp).ok();
    }

    let index_path = oci_dir.join("index.json");
    let mut index: Value = serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["manifests"][0]["digest"] = Value::from(format!("sha256:{}", new_hex));
    index["manifests"][0]["size"] = Value::from(new_bytes.len() as u64);
    std::fs::write(index_path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
}

/// Mutate the on-disk index JSON in place. The index is the root of
/// the OCI layout and is not referenced by any digest.
fn rewrite_index<F: FnOnce(&mut Value)>(oci_dir: &std::path::Path, mutate: F) {
    let path = oci_dir.join("index.json");
    let mut index: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    mutate(&mut index);
    std::fs::write(path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
}

#[test]
fn arch_mismatch_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    rewrite_config(&path, |cfg| {
        cfg["arch"] = Value::from(if cfg!(target_arch = "x86_64") {
            "aarch64"
        } else {
            "x86_64"
        });
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("architecture") || msg.contains("arch"),
        "expected architecture mismatch, got: {}",
        msg
    );
}

#[test]
fn abi_version_mismatch_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    rewrite_config(&path, |cfg| {
        cfg["abi_version"] = Value::from(9999u32);
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("ABI") || msg.contains("abi"),
        "expected ABI version mismatch, got: {}",
        msg
    );
}

#[test]
fn abi_mismatch_precedes_layer_validation() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["abi_version"] = Value::from(11);
    });
    rewrite_manifest(&path, |manifest| {
        let mut transport = manifest["layers"][0].clone();
        transport["mediaType"] = Value::from("application/vnd.hyperlight.snapshot.transport.v1");
        manifest["layers"].as_array_mut().unwrap().push(transport);
    });

    let error = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(error, "snapshot ABI version mismatch");
}

#[test]
fn hypervisor_mismatch_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    // Pick a hypervisor that is not the current one.
    let current = cfg_current_hypervisor();
    let other = if current == "kvm" { "mshv" } else { "kvm" };

    rewrite_config(&path, |cfg| {
        cfg["hypervisor"] = Value::from(other);
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("hypervisor"),
        "expected hypervisor mismatch, got: {}",
        msg
    );
}

fn cfg_current_hypervisor() -> &'static str {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probe");
    create_snapshot()
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    let cfg_path = find_config_blob(&path);
    let cfg: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    match cfg["hypervisor"].as_str().unwrap() {
        "kvm" => "kvm",
        "mshv" => "mshv",
        "whp" => "whp",
        "hvf" => "hvf",
        other => panic!("unknown hypervisor tag {other}"),
    }
}

#[test]
fn cpu_vendor_mismatch_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    rewrite_config(&path, |cfg| {
        cfg["cpu_vendor"] = Value::from("not-this-cpu-vendor");
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("vendor"),
        "expected CPU vendor mismatch, got: {}",
        msg
    );
}

// A call snapshot must carry sregs. serde rejects a config that
// omits the field.

#[test]
fn call_snapshot_without_sregs_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    // Remove sregs from the config. serde rejects the missing
    // field at parse time.
    rewrite_config(&path, |cfg| {
        cfg.as_object_mut().unwrap().remove("sregs");
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("sregs") || msg.contains("missing field") || msg.contains("config"),
        "expected serde error about missing sregs, got: {}",
        msg
    );
}

// Host-function validation. The loaded sandbox's `HostFunctions` must
// be a superset (by name and signature) of those recorded in the snapshot.

/// Build a `Sandbox` with the default host functions plus a
/// custom `Add(i32, i32) -> i32`.
fn create_sandbox_with_custom_host_funcs() -> Sandbox {
    let path = simple_guest_as_pathbuf();
    SandboxBuilder::from_file(path)
        .host_function("Add", |a: i32, b: i32| Ok(a + b))
        .build()
        .unwrap()
}

/// `HostFunctions::default()` plus a matching `Add(i32, i32) -> i32`.
fn host_funcs_with_matching_add() -> HostFunctions {
    let mut hf = HostFunctions::default();
    hf.register_host_function("Add", |a: i32, b: i32| Ok(a + b))
        .unwrap();
    hf
}

#[test]
fn from_snapshot_accepts_matching_host_functions() {
    let mut sbox = create_sandbox_with_custom_host_funcs();
    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let mut sbox2 =
        Sandbox::from_snapshot(Arc::new(loaded), host_funcs_with_matching_add(), None).unwrap();
    assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 0);
}

/// A snapshot taken with `Add` registered is rejected when loaded
/// against a `HostFunctions` set that lacks `Add`.
#[test]
fn from_snapshot_rejects_missing_host_function() {
    let mut sbox = create_sandbox_with_custom_host_funcs();
    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let err = Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None)
        .expect_err("from_snapshot must reject a HostFunctions set missing `Add`");
    let msg = format!("{}", err);
    assert!(
        msg.contains("missing") && msg.contains("Add"),
        "expected missing-host-function error mentioning Add, got: {}",
        msg
    );
}

/// Loading registers `Add` with a signature different from the one the
/// snapshot recorded, which must be refused.
#[test]
fn from_snapshot_rejects_signature_mismatch() {
    let mut sbox = create_sandbox_with_custom_host_funcs();
    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let mut hf = HostFunctions::default();
    hf.register_host_function("Add", |a: String, b: String| Ok(format!("{a}{b}")))
        .unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let err = Sandbox::from_snapshot(Arc::new(loaded), hf, None)
        .expect_err("from_snapshot must reject a signature mismatch on Add");
    let msg = format!("{}", err);
    assert!(
        msg.contains("signature mismatches") && msg.contains("Add"),
        "expected signature-mismatch error mentioning Add, got: {}",
        msg
    );
}

/// Registering host functions beyond those the snapshot recorded is
/// accepted.
#[test]
fn from_snapshot_accepts_extra_host_functions() {
    let mut sbox = create_sandbox_with_custom_host_funcs();
    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let mut hf = host_funcs_with_matching_add();
    hf.register_host_function("Mul", |a: i32, b: i32| Ok(a * b))
        .unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let mut sbox2 = Sandbox::from_snapshot(Arc::new(loaded), hf, None).unwrap();
    assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 0);
}

#[test]
fn from_snapshot_accepts_zero_arg_host_function() {
    let path = simple_guest_as_pathbuf();
    let mut sbox = SandboxBuilder::from_file(path)
        .host_function("Zero", || Ok(7i64))
        .build()
        .unwrap();

    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let mut hf = HostFunctions::default();
    hf.register_host_function("Zero", || Ok(7i64)).unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let _sbox2 = Sandbox::from_snapshot(Arc::new(loaded), hf, None)
        .expect("zero-arg host function must round-trip through OCI");
}

// OCI-shape invariants.

#[test]
fn missing_oci_layout_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    std::fs::remove_file(path.join("oci-layout")).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("oci-layout"),
        "expected missing oci-layout error, got: {}",
        msg
    );
}

#[test]
fn wrong_image_layout_version_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    std::fs::write(
        path.join("oci-layout"),
        r#"{"imageLayoutVersion":"99.0.0"}"#,
    )
    .unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("image layout version") || msg.contains("imageLayoutVersion"),
        "expected layout version error, got: {}",
        msg
    );
}

#[test]
fn missing_index_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    std::fs::remove_file(path.join("index.json")).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("index.json"),
        "expected missing index.json error, got: {}",
        msg
    );
}

#[test]
fn snapshot_blob_size_mismatch_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    // Truncate the snapshot blob by one byte.
    let blobs_dir = path.join("blobs").join("sha256");
    let manifest_bytes = std::fs::read(path.join("index.json")).unwrap();
    let index: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest_path = blobs_dir.join(manifest_digest);
    let manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let snap_digest = manifest["layers"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let snap_path = blobs_dir.join(snap_digest);
    let bytes = std::fs::read(&snap_path).unwrap();
    std::fs::write(&snap_path, &bytes[..bytes.len() - 1]).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("size") || msg.contains("mismatch"),
        "expected size mismatch error, got: {}",
        msg
    );
}

#[test]
fn snapshot_scratch_size_not_in_host_pages_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let size = cfg["layout"]["scratch_size"].as_u64().unwrap();
        cfg["layout"]["scratch_size"] = Value::from(size + 2048);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "is not a multiple of this host's");
}

#[test]
fn snapshot_layer_gpa_unaligned_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let gpa = cfg["layers"][0]["gpa_start"].as_u64().unwrap();
        cfg["layers"][0]["gpa_start"] = Value::from(gpa + 1);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "not aligned");
}

#[test]
fn snapshot_page_table_len_unaligned_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let layer = cfg["page_table_layer"].as_u64().unwrap() as usize;
        let len = cfg["layers"][layer]["page_table_len"].as_u64().unwrap();
        cfg["layers"][layer]["page_table_len"] = Value::from(len + 1);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "size");
}

#[test]
fn snapshot_missing_page_table_len_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["layers"][0]
            .as_object_mut()
            .unwrap()
            .remove("page_table_len");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "page_table_len");
}

#[test]
fn snapshot_page_table_len_zero_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let layer = cfg["page_table_layer"].as_u64().unwrap() as usize;
        cfg["layers"][layer]["page_table_len"] = Value::from(0u64);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "does not match its data and page-table lengths");
}

#[test]
fn missing_snapshot_blob_rejected() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let blobs_dir = path.join("blobs").join("sha256");
    let manifest_bytes = std::fs::read(path.join("index.json")).unwrap();
    let index: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest_path = blobs_dir.join(manifest_digest);
    let manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    let snap_digest = manifest["layers"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    std::fs::remove_file(blobs_dir.join(snap_digest)).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("snapshot blob") || msg.contains("No such") || msg.contains("not found"),
        "expected missing-blob error, got: {}",
        msg
    );
}

// Path semantics.

#[test]
fn checked_load_nonexistent_path_returns_error() {
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        "/nonexistent/path/to/oci",
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("stat") || msg.contains("No such") || msg.contains("not found"),
        "expected missing-path error, got: {}",
        msg
    );
}

#[test]
fn checked_load_file_not_directory_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("not-a-dir");
    std::fs::write(&file_path, b"hello").unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &file_path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("not a directory"),
        "expected not-a-directory error, got: {}",
        msg
    );
}

/// Two snapshots written to one directory under different tags coexist
/// and load independently.
#[test]
fn save_appends_into_existing_layout_with_new_tag() {
    let snap_a = create_snapshot();
    let snap_b = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");

    snap_a.save(&path, &OciTag::new("a").unwrap()).unwrap();
    snap_b.save(&path, &OciTag::new("b").unwrap()).unwrap();

    let _ = Snapshot::checked_load(&path, OciTag::new("a").unwrap()).unwrap();
    let _ = Snapshot::checked_load(&path, OciTag::new("b").unwrap()).unwrap();

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let manifests = index["manifests"].as_array().unwrap();
    let tags: Vec<&str> = manifests
        .iter()
        .map(|m| {
            m["annotations"]["org.opencontainers.image.ref.name"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(tags.len(), 2);
    assert!(tags.contains(&"a"));
    assert!(tags.contains(&"b"));

    // Every descriptor carries advisory arch and hypervisor
    // annotations so registry UIs and OCI tooling can show them.
    let expected_arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    for m in manifests {
        let anns = &m["annotations"];
        assert_eq!(
            anns["dev.hyperlight.snapshot.arch"].as_str().unwrap(),
            expected_arch
        );
        let hv = anns["dev.hyperlight.snapshot.hypervisor"].as_str().unwrap();
        assert!(
            ["kvm", "mshv", "whp", "hvf"].contains(&hv),
            "unexpected hypervisor annotation: {}",
            hv
        );
        let cpu = anns["dev.hyperlight.snapshot.cpu.vendor"].as_str().unwrap();
        assert!(!cpu.is_empty(), "missing cpu vendor annotation");
    }
}

#[test]
fn save_replaces_descriptor_for_same_tag() {
    let mut sbox = create_test_sandbox();
    sbox.call::<String>("Echo", "first".to_string()).unwrap();
    let snap_first = sbox.snapshot().unwrap();
    sbox.call::<String>("Echo", "second".to_string()).unwrap();
    let snap_second = sbox.snapshot().unwrap();
    let gen_second = snap_second.snapshot_generation();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");

    snap_first
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    snap_second
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.snapshot_generation(), gen_second);

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let entries: Vec<&Value> = index["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| {
            m["annotations"]["org.opencontainers.image.ref.name"].as_str() == Some("latest")
        })
        .collect();
    assert_eq!(entries.len(), 1, "expected one descriptor for tag 'latest'");
}

/// `save` creates the leaf directory but requires its parent chain to
/// exist.
#[test]
fn save_requires_parent_dir_to_exist() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let missing_parent = dir.path().join("a").join("b").join("c");
    let path = missing_parent.join("store");
    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("parent directory") || msg.contains("not accessible"),
        "expected missing-parent error, got: {msg}"
    );
    assert!(!missing_parent.exists(), "no parent dirs should be created");
}

#[test]
fn save_rejects_regular_file_at_path() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("not-a-dir");
    std::fs::write(&path, b"i am a file").unwrap();
    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("is not a directory") || msg.contains("layout dir"),
        "expected non-directory error, got: {msg}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"i am a file");
}

/// A pre-existing `oci-layout` with an unknown version is left in place
/// and the call errors.
#[test]
fn save_rejects_unsupported_existing_layout_version() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(
        path.join("oci-layout"),
        br#"{"imageLayoutVersion":"99.0.0"}"#,
    )
    .unwrap();
    // Capture every existing entry and its bytes before the failed save.
    let before: Vec<_> = std::fs::read_dir(&path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), std::fs::read(entry.path()).unwrap())
        })
        .collect();

    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("imageLayoutVersion") || msg.contains("unsupported"),
        "expected unsupported-version error, got: {msg}"
    );
    let after: Vec<_> = std::fs::read_dir(&path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), std::fs::read(entry.path()).unwrap())
        })
        .collect();

    assert_eq!(
        before, after,
        "unsupported layout must leave directory contents unchanged"
    );
}

#[test]
fn save_into_empty_existing_directory() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    std::fs::create_dir_all(&path).unwrap();

    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let _ = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert!(path.join("oci-layout").exists());
    assert!(path.join("index.json").exists());
}

/// Files in the layout dir that are not part of the OCI structure are
/// left alone, matching containers/image, crane, and regclient.
#[test]
fn save_preserves_unrelated_files_in_layout_dir() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("README.md"), b"keep me").unwrap();

    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(std::fs::read(path.join("README.md")).unwrap(), b"keep me");
}

/// Saving the same snapshot under the same tag twice keeps one
/// descriptor and reuses the content-addressed blobs.
#[test]
fn save_same_tag_same_content_is_idempotent() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");

    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let blobs_after_first: Vec<_> = std::fs::read_dir(path.join("blobs").join("sha256"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();

    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let blobs_after_second: Vec<_> = std::fs::read_dir(path.join("blobs").join("sha256"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    assert_eq!(blobs_after_first.len(), blobs_after_second.len());

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let manifests = index["manifests"].as_array().unwrap();
    assert_eq!(manifests.len(), 1);
    assert_eq!(
        manifests[0]["annotations"]["org.opencontainers.image.ref.name"],
        "latest"
    );
}

/// Two tags written from one in-memory snapshot share all blobs.
#[test]
fn save_shares_blobs_across_tags_with_identical_content() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");

    snap.save(&path, &OciTag::new("a").unwrap()).unwrap();
    snap.save(&path, &OciTag::new("b").unwrap()).unwrap();

    let blobs: Vec<_> = std::fs::read_dir(path.join("blobs").join("sha256"))
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name()))
        .collect();
    assert_eq!(
        blobs.len(),
        snap.snapshot_memory().blobs().count() + 2,
        "expected deduped blobs, got {:?}",
        blobs
    );
}

/// Replacing one tag in a three-tag layout keeps the other two
/// descriptors intact.
#[test]
fn save_replace_in_middle_preserves_other_tags() {
    let mut sbox = create_test_sandbox();
    let snap_a = sbox.snapshot().unwrap();
    sbox.call::<String>("Echo", "x".to_string()).unwrap();
    let snap_b = sbox.snapshot().unwrap();
    sbox.call::<String>("Echo", "y".to_string()).unwrap();
    let snap_c = sbox.snapshot().unwrap();
    sbox.call::<String>("Echo", "z".to_string()).unwrap();
    let snap_b2 = sbox.snapshot().unwrap();
    let gen_b2 = snap_b2.snapshot_generation();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    snap_a.save(&path, &OciTag::new("a").unwrap()).unwrap();
    snap_b.save(&path, &OciTag::new("b").unwrap()).unwrap();
    snap_c.save(&path, &OciTag::new("c").unwrap()).unwrap();
    snap_b2.save(&path, &OciTag::new("b").unwrap()).unwrap();

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let tags: Vec<&str> = index["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            m["annotations"]["org.opencontainers.image.ref.name"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(tags.len(), 3);
    assert!(tags.contains(&"a"));
    assert!(tags.contains(&"b"));
    assert!(tags.contains(&"c"));

    let loaded_b = Snapshot::checked_load(&path, OciTag::new("b").unwrap()).unwrap();
    assert_eq!(loaded_b.snapshot_generation(), gen_b2);
}

#[test]
fn save_rejects_malformed_existing_oci_layout_json() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("oci-layout"), b"not json").unwrap();

    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("oci-layout") && msg.contains("JSON"),
        "expected oci-layout JSON error, got: {msg}"
    );
    assert!(!path.join("index.json").exists());
}

#[test]
fn save_rejects_existing_oci_layout_missing_version() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("oci-layout"), br#"{"other":"field"}"#).unwrap();

    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("imageLayoutVersion"),
        "expected missing-version error, got: {msg}"
    );
    assert!(!path.join("index.json").exists());
}

#[test]
fn save_rejects_malformed_existing_index_json() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(
        path.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(path.join("index.json"), b"{not valid json").unwrap();

    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("index.json"),
        "expected index.json error, got: {msg}"
    );
    assert_eq!(
        std::fs::read(path.join("index.json")).unwrap(),
        b"{not valid json",
        "save must not overwrite a malformed existing index.json"
    );
}

/// A snapshot blob whose bytes have been replaced (with length
/// preserved so descriptor sizes still match) must be rejected via
/// digest mismatch.
#[test]
fn checked_load_rejects_snapshot_blob_byte_mutation() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    // Flip one byte in the middle of the snapshot blob. Length is
    // preserved so only a digest re-hash can detect this.
    let blobs_dir = path.join("blobs").join("sha256");
    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let manifest_digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(blobs_dir.join(&manifest_digest)).unwrap()).unwrap();
    let snap_digest = manifest["layers"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let snap_path = blobs_dir.join(&snap_digest);
    let mut bytes = std::fs::read(&snap_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(&snap_path, &bytes).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("digest") || msg.contains("hash") || msg.contains("sha256"),
        "expected digest-mismatch error, got: {}",
        msg
    );
}

/// Config-blob byte mutation must be caught by digest verification
/// before any structural validator runs.
#[test]
fn checked_load_rejects_config_blob_byte_mutation() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let cfg_path = find_config_blob(&path);
    let mut bytes = std::fs::read(&cfg_path).unwrap();
    // Length-preserving byte flip so the digest layer rejects before
    // the JSON parser.
    bytes[0] = b' ';
    std::fs::write(&cfg_path, &bytes).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("digest") || msg.contains("hash") || msg.contains("sha256"),
        "expected digest-mismatch error, got: {}",
        msg
    );
}

// Input validation for `checked_load`.

fn save_for_mutation() -> (tempfile::TempDir, std::path::PathBuf) {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    (dir, path)
}

fn blob_path(path: &std::path::Path, descriptor: &Value) -> std::path::PathBuf {
    path.join("blobs").join("sha256").join(
        descriptor["digest"]
            .as_str()
            .unwrap()
            .strip_prefix("sha256:")
            .unwrap(),
    )
}

fn write_layered_blob(path: &std::path::Path, bytes: &[u8], descriptor: &mut Value) {
    let digest = sha256_hex(bytes);
    std::fs::write(path.join("blobs").join("sha256").join(&digest), bytes).unwrap();
    descriptor["digest"] = Value::from(format!("sha256:{digest}"));
    descriptor["size"] = Value::from(bytes.len() as u64);
}

fn make_layered_layout(path: &std::path::Path, split_data: bool) {
    if !split_data {
        return;
    }
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(path)).unwrap()).unwrap();
    let image = std::fs::read(find_snapshot_blob(path)).unwrap();
    let first = &cfg["layers"][0];
    let data_len = first["data_len"].as_u64().unwrap() as usize;
    let page_size = page_size::get();
    let boundary = (data_len / 2 / page_size) * page_size;
    assert!(boundary > 0 && boundary < data_len);
    let base = first["gpa_start"].as_u64().unwrap();
    // The second part keeps the page tables that follow the data.
    let parts = [
        (&image[..boundary], 0, boundary, 0),
        (
            &image[boundary..],
            boundary,
            data_len - boundary,
            first["page_table_len"].as_u64().unwrap(),
        ),
    ];
    let mut layers = Vec::new();
    let mut data_descriptors = Vec::new();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(manifest_path(path)).unwrap()).unwrap();
    for (bytes, start, part_data_len, page_table_len) in parts {
        layers.push(serde_json::json!({
            "gpa_start": base + start as u64,
            "data_len": part_data_len,
            "page_table_len": page_table_len
        }));
        let mut descriptor = manifest["layers"][0].clone();
        descriptor["mediaType"] = Value::from(super::file::MT_SNAPSHOT_V2);
        write_layered_blob(path, bytes, &mut descriptor);
        data_descriptors.push(descriptor);
    }
    layers.extend_from_slice(&cfg["layers"].as_array().unwrap()[1..]);
    data_descriptors.extend_from_slice(&manifest["layers"].as_array().unwrap()[1..]);
    // The split puts one more blob before every later blob. The page tables of
    // the first blob move to its second part.
    let page_table_layer = match cfg["page_table_layer"].as_u64().unwrap() {
        0 => 1,
        index => index + 1,
    };

    rewrite_config(path, |cfg| {
        cfg["layers"] = Value::Array(layers);
        cfg["page_table_layer"] = Value::from(page_table_layer);
    });
    rewrite_manifest(path, |manifest| {
        manifest["layers"] = Value::Array(data_descriptors);
    });
}

#[test]
fn layered_oci_load_restores_data_page_tables_and_transport() {
    let (_dir, path) = save_for_mutation();
    let config: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    let data_layers = config["layers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|layer| layer["data_len"].as_u64().unwrap() > 0)
        .count();
    make_layered_layout(&path, true);
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.snapshot_memory().layers().len(), data_layers + 1);
    let mut sandbox =
        Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
    let result: String = sandbox.call("Echo", "layered".to_string()).unwrap();
    assert_eq!(result, "layered");
}

#[test]
fn layered_oci_rejects_missing_descriptor() {
    let (_dir, path) = save_for_mutation();
    make_layered_layout(&path, false);
    rewrite_manifest(&path, |manifest| {
        manifest["layers"].as_array_mut().unwrap().remove(0);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "snapshot layers, found");
}

#[test]
fn layered_oci_rejects_wrong_descriptor_media() {
    let (_dir, path) = save_for_mutation();
    make_layered_layout(&path, true);
    rewrite_manifest(&path, |manifest| {
        let descriptor = manifest["layers"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap();
        descriptor["mediaType"] = Value::from("application/vnd.example.other");
    });

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "unexpected snapshot layer media type");
}

#[test]
fn layered_oci_rejects_mismatched_storage_size_before_opening() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |manifest| {
        manifest["layers"][0]["size"] = Value::from(u64::MAX / 2);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "does not match its data and page-table lengths");
}

#[test]
fn layered_oci_rejects_overlapping_data_layers() {
    let (_dir, path) = save_for_mutation();
    make_layered_layout(&path, true);
    rewrite_config(&path, |cfg| {
        cfg["layers"][1]["gpa_start"] = cfg["layers"][0]["gpa_start"].clone();
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "overlap");
}

#[test]
fn layered_oci_rejects_too_many_data_layers() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let layer = cfg["layers"][0].clone();
        cfg["layers"] = Value::from(vec![layer; super::memory::MAX_SNAPSHOT_LAYERS + 2]);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "data layers, limit is");
}

#[test]
fn layered_oci_rejects_data_beyond_scratch_before_opening() {
    let (_dir, path) = save_for_mutation();
    let data_len = 1u64 << 40;
    let mut page_table_len = 0;
    rewrite_config(&path, |cfg| {
        cfg["layers"][0]["data_len"] = Value::from(data_len);
        page_table_len = cfg["layers"][0]["page_table_len"].as_u64().unwrap();
    });
    rewrite_manifest(&path, |manifest| {
        manifest["layers"][0]["size"] =
            Value::from((data_len + page_table_len).next_multiple_of(page_size::get() as u64));
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "snapshot data exceeds");
}

#[test]
fn layered_oci_rejects_mismatched_artifact_type() {
    let (_dir, path) = save_for_mutation();
    make_layered_layout(&path, false);
    rewrite_manifest(&path, |manifest| {
        manifest["artifactType"] = Value::from("application/vnd.example.other");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "does not match config media type");
}

fn assert_err_contains(err: crate::HyperlightError, needle: &str) {
    let msg = format!("{}", err);
    assert!(
        msg.contains(needle),
        "expected error to contain {:?}, got: {}",
        needle,
        msg
    );
}

#[test]
fn malformed_oci_layout_rejected() {
    let (_dir, path) = save_for_mutation();
    std::fs::write(path.join("oci-layout"), b"not-valid-json{").unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "oci-layout");
}

#[test]
fn oci_layout_missing_version_field_rejected() {
    let (_dir, path) = save_for_mutation();
    std::fs::write(path.join("oci-layout"), r#"{"unrelated":"field"}"#).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "imageLayoutVersion");
}

#[test]
fn malformed_index_json_rejected() {
    let (_dir, path) = save_for_mutation();
    std::fs::write(path.join("index.json"), b"{not json").unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "index.json");
}

#[test]
fn wrong_index_schema_version_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        idx["schemaVersion"] = Value::from(99u32);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "schemaVersion");
}

#[test]
fn wrong_index_media_type_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        idx["mediaType"] = Value::from("application/vnd.oci.image.manifest.v1+json");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "media type");
}

#[test]
fn missing_index_media_type_accepted() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        idx.as_object_mut().unwrap().remove("mediaType");
    });
    Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
}

#[test]
fn wrong_manifest_media_type_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |manifest| {
        manifest["mediaType"] = Value::from("application/vnd.oci.image.index.v1+json");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "media type");
}

#[test]
fn missing_manifest_media_type_accepted() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |manifest| {
        manifest.as_object_mut().unwrap().remove("mediaType");
    });
    Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
}

#[test]
fn empty_index_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        idx["manifests"] = Value::Array(Vec::new());
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "no manifest tagged");
}

/// Two manifests sharing one `org.opencontainers.image.ref.name`
/// annotation are ambiguous, so the load is refused.
#[test]
fn checked_load_rejects_duplicate_tag_in_index() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        let first = idx["manifests"][0].clone();
        idx["manifests"].as_array_mut().unwrap().push(first);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "multiple manifests tagged");
}

#[test]
fn missing_manifest_blob_rejected() {
    let (_dir, path) = save_for_mutation();
    std::fs::remove_file(manifest_path(&path)).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("open") || msg.contains("No such") || msg.contains("not found"),
        "expected missing-manifest error, got: {}",
        msg
    );
}

#[test]
fn bad_digest_format_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        // `oci-spec` validates descriptor digests on parse and rejects
        // values lacking the algorithm prefix.
        idx["manifests"][0]["digest"] = Value::from("deadbeef");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("digest") || msg.contains("index.json"),
        "expected digest or parse error, got: {}",
        msg
    );
}

/// `load` reaches the manifest JSON parser. The digest
/// path is covered by `checked_load_rejects_manifest_blob_byte_mutation`.
#[test]
fn malformed_manifest_json_rejected() {
    let (_dir, path) = save_for_mutation();
    let mp = manifest_path(&path);
    std::fs::write(&mp, b"{not json").unwrap();
    // Match the descriptor size so the JSON parser runs, not the size
    // check.
    let new_len = std::fs::metadata(&mp).unwrap().len();
    rewrite_index(&path, |idx| {
        idx["manifests"][0]["size"] = Value::from(new_len);
    });
    let err = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    assert_err_contains(err, "failed to parse OCI manifest JSON");
}

#[test]
fn wrong_manifest_schema_version_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        m["schemaVersion"] = Value::from(99u32);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "schemaVersion");
}

#[test]
fn unknown_config_media_type_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        m["config"]["mediaType"] = Value::from("application/vnd.example.unknown.v1+json");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "config media type");
}

#[test]
fn legacy_config_versions_rejected() {
    for media_type in [
        "application/vnd.hyperlight.snapshot.config.v1+json",
        "application/vnd.hyperlight.snapshot.config.v2+json",
        "application/vnd.hyperlight.snapshot.config.v3+json",
        "application/vnd.hyperlight.snapshot.config.v4+json",
        "application/vnd.hyperlight.snapshot.config.v5+json",
        "application/vnd.hyperlight.snapshot.config.v6+json",
        "application/vnd.hyperlight.snapshot.config.v7+json",
    ] {
        let (_dir, path) = save_for_mutation();
        rewrite_manifest(&path, |m| {
            m["config"]["mediaType"] = Value::from(media_type);
            m["artifactType"] = Value::from(media_type);
        });
        for checked in [false, true] {
            let tag = OciTag::new("latest").unwrap();
            let err = unwrap_err_snapshot(if checked {
                Snapshot::checked_load(&path, tag)
            } else {
                Snapshot::load(&path, tag)
            });
            assert_err_contains(err, "incompatible with current config schema");
        }
    }
}

#[test]
fn empty_layers_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        m["layers"] = Value::Array(Vec::new());
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "layer");
}

#[test]
fn extra_layers_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        let first = m["layers"][0].clone();
        m["layers"].as_array_mut().unwrap().push(first);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "layer");
}

#[test]
fn unknown_snapshot_layer_media_type_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        m["layers"][0]["mediaType"] = Value::from("application/vnd.example.unknown.v1");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "snapshot layer media type");
}

/// Annotations injected by third-party tools (cosign, ORAS, build
/// pipelines) must not break load. The OCI envelope around
/// `OciSnapshotConfig` is parsed via `oci-spec`'s lenient types.
#[test]
fn manifest_and_index_annotations_tolerated() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    rewrite_manifest(&path, |m| {
        let mut anns = serde_json::Map::new();
        anns.insert(
            "org.opencontainers.image.created".to_string(),
            Value::from("2024-01-01T00:00:00Z"),
        );
        anns.insert(
            "dev.sigstore.cosign/signature".to_string(),
            Value::from("MEUCIQDsignature"),
        );
        m["annotations"] = Value::Object(anns);
    });
    rewrite_index(&path, |idx| {
        let mut anns = serde_json::Map::new();
        anns.insert(
            "org.opencontainers.image.ref.name".to_string(),
            Value::from("v1.2.3"),
        );
        idx["annotations"] = Value::Object(anns);
    });

    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let mut sbox2 =
        Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
    assert_eq!(sbox2.call::<i32>("GetStatic", ()).unwrap(), 0);
}

#[test]
fn manifest_blob_size_descriptor_mismatch_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        let size = idx["manifests"][0]["size"].as_u64().unwrap();
        idx["manifests"][0]["size"] = Value::from(size + 1);
    });

    let error = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    assert_err_contains(error, "manifest blob size mismatch");
}

#[test]
fn config_blob_size_descriptor_mismatch_rejected() {
    let (_dir, path) = save_for_mutation();
    // Bump the config descriptor's claimed size, leaving the blob as written.
    rewrite_manifest(&path, |m| {
        let sz = m["config"]["size"].as_u64().unwrap();
        m["config"]["size"] = Value::from(sz + 1);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "config blob size mismatch");
}

/// `load` reaches the config JSON parser. The digest path
/// is covered by `checked_load_rejects_config_blob_byte_mutation`.
#[test]
fn malformed_config_json_rejected() {
    let (_dir, path) = save_for_mutation();
    let cfg_path = find_config_blob(&path);
    std::fs::write(&cfg_path, b"{not json").unwrap();
    // Match descriptor sizes so the JSON parser runs, not the size
    // check.
    let new_cfg_len = std::fs::metadata(&cfg_path).unwrap().len();
    rewrite_manifest(&path, |m| {
        m["config"]["size"] = Value::from(new_cfg_len);
    });
    let err = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    assert_err_contains(err, "config JSON");
}

#[test]
fn legacy_init_data_fields_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["layout"]["init_data_size"] = Value::from(4096);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "unknown field `init_data_size`");
}

#[test]
fn entrypoint_addr_outside_snapshot_region_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        // Far above any plausible snapshot region and outside guest
        // mapped memory.
        cfg["entrypoint_addr"] = Value::from(0xDEAD_BEEF_0000u64);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "entrypoint addr");
}

#[test]
fn entrypoint_addr_below_base_address_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        // Below BASE_ADDRESS (0x1000).
        cfg["entrypoint_addr"] = Value::from(0u64);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "entrypoint addr");
}

#[test]
fn original_entrypoint_addr_outside_snapshot_region_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["original_entrypoint_addr"] = Value::from(0xDEAD_BEEF_0000u64);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "original entrypoint addr");
}

#[test]
fn original_entrypoint_addr_zero_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["original_entrypoint_addr"] = Value::from(0u64);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "original entrypoint addr");
}

#[test]
fn entrypoint_addr_outside_code_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let code_virt_base = cfg["layout"]["code_virt_base"].as_u64().unwrap();
        let code_size = cfg["layout"]["code_size"].as_u64().unwrap();
        let page_size = hyperlight_common::vmem::PAGE_SIZE as u64;
        let beyond_code = code_virt_base + code_size.next_multiple_of(page_size);
        cfg["entrypoint_addr"] = Value::from(beyond_code);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "entrypoint addr");
}

#[cfg(target_arch = "aarch64")]
#[test]
fn unaligned_entrypoint_addr_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let entrypoint = cfg["entrypoint_addr"].as_u64().unwrap();
        cfg["entrypoint_addr"] = Value::from(entrypoint + 1);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "entrypoint addr");
}

// `load`: skips blob digest verification, runs every
// other validator.

#[test]
fn load_round_trips() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let loaded = Snapshot::load(&path, OciTag::new("latest").unwrap()).unwrap();
    let mut sbox2 =
        Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
    let result: String = sbox2.call("Echo", "hi\n".to_string()).unwrap();
    assert_eq!(result, "hi\n");
}

/// Field-level validators (arch, abi, hypervisor, layout and entrypoint
/// bounds) still fire under `load`.
#[test]
fn load_still_validates_config_fields() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["arch"] = Value::from(if cfg!(target_arch = "x86_64") {
            "aarch64"
        } else {
            "x86_64"
        });
    });
    let err = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    let msg = format!("{}", err);
    assert!(
        msg.contains("architecture") || msg.contains("arch"),
        "expected architecture mismatch under load, got: {}",
        msg
    );
}

/// A length-preserving byte flip breaks the snapshot blob's sha256 but
/// leaves the layout valid. `checked_load` rejects it on the digest,
/// `load` loads it.
#[test]
fn load_accepts_digest_mismatched_snapshot_blob() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let snap_path = find_snapshot_blob(&path);
    let mut bytes = std::fs::read(&snap_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(&snap_path, &bytes).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "digest");

    let _ = Snapshot::load(&path, OciTag::new("latest").unwrap())
        .expect("load loads a digest-mismatched blob");
}

/// Flipping a manifest body byte while the index's descriptor digest is
/// stale must be caught by digest verification before any field-level
/// manifest validator runs.
#[test]
fn checked_load_rejects_manifest_blob_byte_mutation() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let mp = manifest_path(&path);
    let mut bytes = std::fs::read(&mp).unwrap();
    // Length-preserving flip.
    bytes[0] ^= 0x20;
    std::fs::write(&mp, &bytes).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "digest mismatch");
}

#[test]
fn checked_load_unknown_tag_lists_available_tags() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("alpha").unwrap()).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("missing").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("no manifest tagged") && msg.contains("\"missing\""),
        "expected unknown-tag error mentioning the requested tag, got: {}",
        msg
    );
    assert!(
        msg.contains("alpha"),
        "expected available-tags listing to include the actual tag, got: {}",
        msg
    );
}

/// External tools (`oras`, `crane manifest`, `skopeo inspect`) read the
/// tag from the `ref.name` annotation on the manifest descriptor.
#[test]
fn manifest_descriptor_carries_ref_name_annotation() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("production-v3").unwrap())
        .unwrap();

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let manifest = &index["manifests"][0];
    assert_eq!(
        manifest["annotations"]["org.opencontainers.image.ref.name"]
            .as_str()
            .unwrap(),
        "production-v3"
    );
}

// Tag validation. Grammar is enforced when an [`OciTag`] is parsed.

#[test]
fn empty_tag_rejected() {
    assert!(OciTag::new("").is_err());
}

#[test]
fn tag_with_illegal_leading_char_rejected() {
    assert!(OciTag::new(".dotleader").is_err());
    assert!(OciTag::new("-dashleader").is_err());
}

#[test]
fn tag_with_illegal_chars_rejected() {
    assert!(OciTag::new("with/slash").is_err());
    assert!(OciTag::new("with space").is_err());
}

#[test]
fn long_tag_within_limit_accepted() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let long = OciTag::new("a".repeat(128)).unwrap();
    snap.save(dir.path().join("snap"), &long).unwrap();
    let _ = Snapshot::checked_load(dir.path().join("snap"), long).unwrap();
}

#[test]
fn over_long_tag_rejected() {
    assert!(OciTag::new("a".repeat(129)).is_err());
}

// Save-shape invariants. The on-disk JSON must match what the OCI spec
// prescribes.

#[test]
fn manifest_descriptor_uses_image_manifest_media_type() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        index["manifests"][0]["mediaType"].as_str().unwrap(),
        "application/vnd.oci.image.manifest.v1+json"
    );
}

/// A descriptor that does not advertise an OCI image manifest is
/// refused even when the blob would parse.
#[test]
fn manifest_descriptor_non_image_manifest_rejected() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    rewrite_index(&path, |idx| {
        idx["manifests"][0]["mediaType"] = Value::from("application/vnd.oci.image.index.v1+json");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{}", err);
    assert!(
        msg.contains("unexpected media type"),
        "expected manifest-descriptor media type error, got: {}",
        msg
    );
}

#[test]
fn manifest_missing_artifact_type_rejected() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    rewrite_manifest(&path, |m| {
        m.as_object_mut().unwrap().remove("artifactType");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "missing required artifactType");
}

#[test]
fn manifest_mismatched_artifact_type_rejected() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    rewrite_manifest(&path, |m| {
        m["artifactType"] = Value::from("application/vnd.example.bogus.v1+json");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "does not match config media type");
}

#[test]
fn save_writes_oci_layout_marker() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let marker: Value =
        serde_json::from_slice(&std::fs::read(path.join("oci-layout")).unwrap()).unwrap();
    assert_eq!(marker["imageLayoutVersion"].as_str().unwrap(), "1.0.0");
}

// Tag selection edge cases.

#[test]
fn tag_lookup_is_case_sensitive() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("MyTag").unwrap()).unwrap();

    let err = unwrap_err_snapshot(Snapshot::checked_load(&path, OciTag::new("mytag").unwrap()));
    assert_err_contains(err, "no manifest tagged");

    let _ = Snapshot::checked_load(&path, OciTag::new("MyTag").unwrap()).unwrap();
}

/// A miscased annotation key like `org.OpenContainers.image.ref.name`
/// leaves the manifest untagged from the loader's perspective.
#[test]
fn ref_name_annotation_key_is_case_sensitive() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        let anns = idx["manifests"][0]["annotations"].as_object_mut().unwrap();
        let value = anns.remove("org.opencontainers.image.ref.name").unwrap();
        anns.insert("org.OpenContainers.image.ref.name".to_string(), value);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "no manifest tagged");
}

#[test]
fn tag_with_all_valid_special_chars_accepted() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    let valid = OciTag::new("v1.2.3-rc.1_build").unwrap();
    snap.save(&path, &valid).unwrap();
    let _ = Snapshot::checked_load(&path, valid).unwrap();
}

/// A standard ref.name annotation resolves by tag even alongside
/// unrelated annotations (cosign signatures, build pipelines).
#[test]
fn other_descriptor_annotations_do_not_interfere() {
    let (_dir, path) = save_for_mutation();
    rewrite_index(&path, |idx| {
        let anns = idx["manifests"][0]["annotations"].as_object_mut().unwrap();
        anns.insert(
            "dev.sigstore.cosign/signature".to_string(),
            Value::from("MEUCIQDfake"),
        );
        anns.insert("io.example.build.id".to_string(), Value::from("12345"));
    });
    let _ = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
}

// Bad sha256 digest format on the inner descriptors (config and snapshot
// layer). The index-side equivalent is `bad_digest_format_rejected`.

#[test]
fn bad_config_descriptor_digest_format_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        m["config"]["digest"] = Value::from("md5:deadbeef");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{err}");
    assert!(
        msg.contains("digest"),
        "expected digest-format error, got: {msg}"
    );
}

#[test]
fn bad_snapshot_layer_descriptor_digest_format_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_manifest(&path, |m| {
        m["layers"][0]["digest"] = Value::from("sha256:tooshort");
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{err}");
    assert!(
        msg.contains("digest"),
        "expected digest-format error, got: {msg}"
    );
}

// Missing inner blobs.

#[test]
fn missing_config_blob_rejected() {
    let (_dir, path) = save_for_mutation();
    let cfg_path = find_config_blob(&path);
    std::fs::remove_file(&cfg_path).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    let msg = format!("{err}");
    assert!(
        msg.contains("open") || msg.contains("No such") || msg.contains("not found"),
        "expected missing-config-blob error, got: {msg}"
    );
}

// Size-bound enforcement.

/// The manifest reader bounds input to 1 MiB. The descriptor size is
/// matched so the bound trips before any size-mismatch check.
#[test]
fn manifest_blob_too_large_rejected() {
    let (_dir, path) = save_for_mutation();
    let mp = manifest_path(&path);
    let huge = vec![b'a'; (1024 * 1024 + 16) as usize];
    std::fs::write(&mp, &huge).unwrap();
    rewrite_index(&path, |idx| {
        idx["manifests"][0]["size"] = Value::from(huge.len() as u64);
    });
    let err = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    assert_err_contains(err, "exceeds maximum allowed");
}

#[test]
fn config_blob_too_large_rejected() {
    let (_dir, path) = save_for_mutation();
    let cfg_path = find_config_blob(&path);
    let huge = vec![b'a'; (1024 * 1024 + 16) as usize];
    std::fs::write(&cfg_path, &huge).unwrap();
    rewrite_manifest(&path, |m| {
        m["config"]["size"] = Value::from(huge.len() as u64);
    });
    let err = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    assert_err_contains(err, "exceeds maximum allowed");
}

#[test]
fn oci_layout_too_large_rejected() {
    let (_dir, path) = save_for_mutation();
    let huge = vec![b'a'; 1024 * 1024 + 16];
    std::fs::write(path.join("oci-layout"), &huge).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "exceeds maximum allowed");
}

#[test]
fn index_json_too_large_rejected() {
    let (_dir, path) = save_for_mutation();
    let huge = vec![b'a'; 1024 * 1024 + 16];
    std::fs::write(path.join("index.json"), &huge).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "exceeds maximum allowed");
}

#[test]
fn index_json_too_large_on_write_rejected() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    snap.save(&path, &OciTag::new("keep").unwrap()).unwrap();

    // Pad one annotation so the index sits just under the read cap.
    // Each filler byte adds one byte of output, so the target length is
    // exact. The file still reads, so save parses it, then the new
    // "latest" descriptor pushes the index over the cap.
    let index_path = path.join("index.json");
    let base = {
        let idx: Value = serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
        idx["manifests"][0].clone()
    };
    let build = |filler_len: usize| -> Vec<u8> {
        let mut d = base.clone();
        d["annotations"]["dev.hyperlight.test.filler"] = Value::from("a".repeat(filler_len));
        let index = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [d],
        });
        serde_json::to_vec_pretty(&index).unwrap()
    };
    let target = 1024 * 1024 - 50;
    let filler = target - build(0).len();
    let bytes = build(filler);
    assert!(
        bytes.len() <= 1024 * 1024,
        "crafted index must pass the read bound"
    );
    std::fs::write(&index_path, &bytes).unwrap();

    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    assert_err_contains(err, "index.json");

    // The check runs before the index is written, so the crafted index
    // stays on disk.
    assert_eq!(std::fs::read(&index_path).unwrap(), bytes);
}

#[test]
fn config_blob_too_large_on_write_rejected() {
    let guest = simple_guest_as_pathbuf();
    let mut builder = SandboxBuilder::from_file(guest);
    // Each host function adds its name and signature to the config
    // JSON. Long names reach the 1 MiB cap with a modest count.
    let long = "h".repeat(300);
    for i in 0..3000 {
        builder = builder.host_function(format!("{long}{i}"), |a: i32, b: i32| Ok(a + b));
    }
    let mut sbox = builder.build().unwrap();
    let snap = sbox.snapshot().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    let err = snap
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap_err();
    assert_err_contains(err, "config blob");
}

#[test]
fn layout_field_too_large_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        // 64 GiB exceeds MAX_MEMORY_SIZE for an individual region.
        cfg["layout"]["code_size"] = Value::from(64u64 * 1024 * 1024 * 1024);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "code_size");
}

#[test]
fn stack_top_gva_zero_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["stack_top_gva"] = Value::from(0u64);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "stack_top_gva");
}

#[test]
fn stack_top_gva_out_of_range_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        cfg["stack_top_gva"] = Value::from(u64::MAX);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "stack_top_gva");
}

#[test]
fn stack_top_gva_misaligned_rejected() {
    let (_dir, path) = save_for_mutation();
    rewrite_config(&path, |cfg| {
        let stack_top = cfg["stack_top_gva"].as_u64().unwrap();
        cfg["stack_top_gva"] = Value::from(stack_top - 1);
    });
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    assert_err_contains(err, "stack_top_gva");
}

#[test]
#[cfg(unix)]
fn symlink_snapshot_blob_rejected() {
    let (_dir, path) = save_for_mutation();
    // Replace the snapshot blob with a symlink to its real bytes. A
    // content-addressed blob must be a regular file, so the loader
    // refuses to follow the link.
    let blob = find_snapshot_blob(&path);
    let real = blob.with_extension("real");
    std::fs::rename(&blob, &real).unwrap();
    std::os::unix::fs::symlink(&real, &blob).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    // "link" is common to the `ELOOP` wording of every C library.
    assert_err_contains(err, "link");
}

#[test]
#[cfg(unix)]
fn symlink_config_blob_rejected() {
    let (_dir, path) = save_for_mutation();
    // The config blob is read through `read_bounded`, which opens
    // with `O_NOFOLLOW`. Replacing it with a symlink to its real
    // bytes makes the open fail.
    let blob = find_config_blob(&path);
    let real = blob.with_extension("real");
    std::fs::rename(&blob, &real).unwrap();
    std::os::unix::fs::symlink(&real, &blob).unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(
        &path,
        OciTag::new("latest").unwrap(),
    ));
    // "link" is common to the `ELOOP` wording of every C library.
    assert_err_contains(err, "link");
}

#[test]
#[cfg(unix)]
fn save_rejects_symlink_snapshot_blob_without_replacing_it() {
    let snapshot = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snap");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    // Replace the snapshot blob with a symlink to its real bytes. A
    // content-addressed blob must be a regular file, so the writer
    // must not trust the symlink as an already-present blob.
    let blob = find_snapshot_blob(&path);
    let real = blob.with_extension("real");
    std::fs::rename(&blob, &real).unwrap();
    std::os::unix::fs::symlink(&real, &blob).unwrap();

    let index = std::fs::read(path.join("index.json")).unwrap();
    let bytes = std::fs::read(&real).unwrap();
    let tag = OciTag::new("must-not-publish").unwrap();
    for result in [
        snapshot.save(&path, &tag),
        snapshot.checked_save(&path, &tag),
    ] {
        let error = result.unwrap_err();
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }
    assert_eq!(std::fs::read_link(&blob).unwrap(), real);
    assert_eq!(std::fs::read(&real).unwrap(), bytes);
    assert_eq!(std::fs::read(path.join("index.json")).unwrap(), index);
}

/// A blob file whose size differs from its descriptor is rejected before
/// mmap.
#[test]
fn snapshot_descriptor_size_disagrees_with_file_rejected() {
    let (_dir, path) = save_for_mutation();
    let mut blob = std::fs::OpenOptions::new()
        .append(true)
        .open(find_snapshot_blob(&path))
        .unwrap();
    std::io::Write::write_all(&mut blob, &[0]).unwrap();
    let err = unwrap_err_snapshot(Snapshot::load(&path, OciTag::new("latest").unwrap()));
    assert_err_contains(err, "disagrees with OCI descriptor size");
}

// `load` runs every non-digest validator. The unverified
// path is faster, not more permissive.

// Round-trip data fidelity for fields not exercised by the
// load-then-call-the-guest tests above.

#[test]
fn round_trip_preserves_stack_top_gva() {
    let snap = create_snapshot();
    let original = snap.stack_top_gva();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.stack_top_gva(), original);
}

#[test]
fn round_trip_preserves_non_default_scratch_size() {
    use crate::sandbox::SandboxConfiguration;

    let custom_scratch = SandboxConfiguration::DEFAULT_SCRATCH_SIZE + 64 * 1024;
    let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .scratch_size(custom_scratch)
        .build()
        .unwrap();
    let snap = sbox.snapshot().unwrap();
    let original = snap.layout().get_scratch_size();
    assert_eq!(original, custom_scratch);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.layout().get_scratch_size(), custom_scratch);
}

#[test]
fn persisted_non_default_layout_loads_and_runs() {
    use crate::sandbox::SandboxConfiguration;

    let mut config = SandboxConfiguration::default();
    config.set_g2h_pool_pages(16);
    config.set_h2g_pool_pages(16);
    config.set_scratch_size(0x90_000);
    let mut source = UninitializedSandbox::new(
        GuestBinary::FilePath(simple_guest_as_pathbuf()),
        Some(config),
    )
    .unwrap()
    .evolve()
    .unwrap();
    source.call::<i32>("AddToStatic", 42i32).unwrap();
    let snapshot = source.snapshot().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap());
    assert_eq!(loaded.layout().get_g2h_pool_pages(), 16);
    assert_eq!(loaded.layout().get_h2g_pool_pages(), 16);
    assert_eq!(loaded.layout().get_scratch_size(), 0x90_000);

    let mut restored = Sandbox::from_snapshot(loaded, HostFunctions::default(), None).unwrap();
    assert_eq!(restored.call::<i32>("GetStatic", ()).unwrap(), 42);
    let large = "x".repeat(0x5000);
    assert_eq!(
        restored.call::<String>("Echo", large.clone()).unwrap(),
        large
    );
    assert_eq!(
        restored.call::<i32>("CallMalloc", 0x10_000i32).unwrap(),
        0x10_000
    );
}

#[test]
fn round_trip_preserves_transport_layout() {
    let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .scratch_size(512 * 1024)
        .guest_to_host_queue_size(128)
        .host_to_guest_queue_size(16)
        .guest_to_host_buffer_size(8192)
        .host_to_guest_buffer_size(2048)
        .guest_to_host_pool_pages(16)
        .host_to_guest_pool_pages(6)
        .build()
        .unwrap();

    // Span several buffers in both directions.
    let payload = "x".repeat(20 * 1024);
    assert_eq!(
        sbox.call::<String>("Echo", payload.clone()).unwrap(),
        payload
    );

    let snapshot = sbox.snapshot().unwrap();
    let expected = snapshot.layout().get_transport_arena();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();

    assert_eq!(loaded.layout().get_g2h_queue_size(), 128);
    assert_eq!(loaded.layout().get_h2g_queue_size(), 16);
    assert_eq!(loaded.layout().get_g2h_buffer_size(), 8192);
    assert_eq!(loaded.layout().get_h2g_buffer_size(), 2048);
    assert_eq!(loaded.layout().get_g2h_pool_pages(), 16);
    assert_eq!(loaded.layout().get_h2g_pool_pages(), 6);
    assert_eq!(loaded.layout().get_transport_arena(), expected);

    let mut restored = SandboxBuilder::from_snapshot(Arc::new(loaded))
        .build()
        .unwrap();
    assert_eq!(
        restored.call::<String>("Echo", payload.clone()).unwrap(),
        payload
    );
}

#[test]
fn snapshot_config_records_entrypoint_and_sregs() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    assert!(
        cfg["entrypoint_addr"].is_u64(),
        "config must carry entrypoint_addr"
    );
    assert!(cfg["sregs"].is_object(), "config must carry sregs");
}

#[test]
fn round_trip_preserves_host_function_signatures() {
    let mut sbox = create_sandbox_with_custom_host_funcs();
    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let cfg: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    let funcs = cfg["host_functions"].as_array().unwrap();
    let add = funcs
        .iter()
        .find(|f| f["function_name"].as_str().unwrap() == "Add")
        .expect("Add must be recorded");
    assert_eq!(
        add["parameter_types"].as_array().unwrap().len(),
        2,
        "Add signature must record two parameters"
    );
    // Loading and using the snapshot must accept the same signature.
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let _ = Sandbox::from_snapshot(Arc::new(loaded), host_funcs_with_matching_add(), None).unwrap();
}

#[test]
fn round_trip_preserves_tuple_return_types() {
    let mut sbox = SandboxBuilder::from_file(simple_guest_as_pathbuf())
        .host_function("Pair", || (1u32, true))
        .build()
        .unwrap();

    let snap = sbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");

    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let cfg: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();

    let funcs = cfg["host_functions"].as_array().unwrap();
    let pair = funcs
        .iter()
        .find(|f| f["function_name"].as_str().unwrap() == "Pair")
        .expect("Pair must be recorded");
    assert_eq!(pair["return_types"], serde_json::json!(["u_int", "bool"]));

    // Loading must accept the same element types in the same order.
    let mut hf = HostFunctions::default();
    hf.register_host_function("Pair", || Ok((2u32, false)))
        .unwrap();
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    let _ = Sandbox::from_snapshot(Arc::new(loaded), hf, None).unwrap();
}

#[test]
fn snapshot_with_no_host_functions_round_trips() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    // A config that records no host functions must load. Clearing the
    // array breaks the config digest, so the load skips verification.
    rewrite_config(&path, |cfg| {
        cfg["host_functions"] = Value::Array(Vec::new());
    });
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(find_config_blob(&path)).unwrap()).unwrap();
    assert!(cfg["host_functions"].as_array().unwrap().is_empty());

    let loaded = Snapshot::load(&path, OciTag::new("latest").unwrap()).unwrap();
    let _ = Sandbox::from_snapshot(Arc::new(loaded), HostFunctions::default(), None).unwrap();
}

// Snapshot lineage and restore semantics. `restore` accepts snapshots
// whose required host functions match the sandbox.

#[test]
fn linear_chain_restore_in_order() {
    let mut sbox = create_test_sandbox();
    let s0 = sbox.snapshot().unwrap();
    sbox.call::<i32>("AddToStatic", 10i32).unwrap();
    let s10 = sbox.snapshot().unwrap();
    sbox.call::<i32>("AddToStatic", 20i32).unwrap();
    let s30 = sbox.snapshot().unwrap();

    sbox.restore(s0.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 0);
    sbox.restore(s10.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 10);
    sbox.restore(s30.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 30);
}

#[test]
fn restore_idempotent() {
    let mut sbox = create_test_sandbox();
    sbox.call::<i32>("AddToStatic", 11i32).unwrap();
    let s = sbox.snapshot().unwrap();

    sbox.call::<i32>("AddToStatic", 22i32).unwrap();
    sbox.restore(s.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 11);

    // No mutation between restores.
    sbox.restore(s.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 11);

    // Mutation after the second restore must take effect.
    sbox.call::<i32>("AddToStatic", 1i32).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 12);
}

#[test]
fn separate_oci_loads_are_mutually_restore_compatible() {
    let mut seed = create_test_sandbox();
    let snap = seed.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("v1").unwrap()).unwrap();

    let s_x = Arc::new(Snapshot::checked_load(&path, OciTag::new("v1").unwrap()).unwrap());
    let s_y = Arc::new(Snapshot::checked_load(&path, OciTag::new("v1").unwrap()).unwrap());

    let mut sbox_x = Sandbox::from_snapshot(s_x.clone(), HostFunctions::default(), None).unwrap();
    sbox_x.restore(s_y.clone()).unwrap();
    assert_eq!(sbox_x.call::<i32>("GetStatic", ()).unwrap(), 0);

    sbox_x.restore(s_x.clone()).unwrap();
    assert_eq!(sbox_x.call::<i32>("GetStatic", ()).unwrap(), 0);
}

/// Snapshots taken before and after a save+load round-trip remain
/// mutually restore-compatible.
#[test]
fn oci_loaded_snapshot_supports_full_lifecycle() {
    let mut seed = create_test_sandbox();
    let snap = seed.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("v1").unwrap()).unwrap();

    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("v1").unwrap()).unwrap());
    let mut sbox = Sandbox::from_snapshot(loaded.clone(), HostFunctions::default(), None).unwrap();

    sbox.call::<i32>("AddToStatic", 1i32).unwrap();
    let s1 = sbox.snapshot().unwrap();
    sbox.call::<i32>("AddToStatic", 2i32).unwrap();
    let s3 = sbox.snapshot().unwrap();
    sbox.call::<i32>("AddToStatic", 4i32).unwrap();

    sbox.restore(s1.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 1);
    sbox.restore(s3.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 3);
    sbox.restore(loaded.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 0);

    let s_post = sbox.snapshot().unwrap();
    sbox.call::<i32>("AddToStatic", 50i32).unwrap();
    sbox.restore(s_post.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 0);
    sbox.restore(s3.clone()).unwrap();
    assert_eq!(sbox.call::<i32>("GetStatic", ()).unwrap(), 3);
}

// Typed references: `OciTag`, `OciDigest`, `OciReference`.

/// The digest returned by `save` addresses the tag's manifest and
/// loads the same snapshot.
#[test]
fn save_returns_manifest_digest_that_loads() {
    let mut sbox = create_test_sandbox();
    sbox.call::<String>("Echo", "x".to_string()).unwrap();
    let snap = sbox.snapshot().unwrap();
    let expected_gen = snap.snapshot_generation();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    let digest = snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let loaded = Snapshot::checked_load(&path, digest).unwrap();
    assert_eq!(loaded.snapshot_generation(), expected_gen);
}

/// The code GVA must survive a save/load round-trip so GDB and
/// tracing can resolve symbols for non-PIE (or ASLR) guests after
/// restoring from a file snapshot.
#[test]
fn round_trip_preserves_code_gva() {
    let snap = create_snapshot();
    let original = snap.layout().get_guest_code_gva();
    assert_ne!(original, 0, "fixture must have a non-zero code GVA");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();
    let loaded = Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap();
    assert_eq!(loaded.layout().get_guest_code_gva(), original);
}

/// The returned digest is the sha256 of the manifest blob, matching the
/// digest recorded for that tag's manifest descriptor in `index.json`.
#[test]
fn save_returns_digest_matching_index_manifest_descriptor() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    let digest = snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let descriptor_digest = index["manifests"][0]["digest"].as_str().unwrap();
    assert_eq!(digest.as_str(), descriptor_digest);

    // The digest also matches the sha256 of the manifest blob bytes.
    let manifest_hex = descriptor_digest.strip_prefix("sha256:").unwrap();
    let manifest_bytes =
        std::fs::read(path.join("blobs").join("sha256").join(manifest_hex)).unwrap();
    assert_eq!(
        digest.as_str(),
        format!("sha256:{}", sha256_hex(&manifest_bytes))
    );
}

/// Loading by digest selects the matching manifest regardless of how
/// many tags share the layout.
#[test]
fn checked_load_by_digest_selects_correct_manifest_among_tags() {
    let mut sbox = create_test_sandbox();
    sbox.call::<String>("Echo", "a".to_string()).unwrap();
    let snap_a = sbox.snapshot().unwrap();
    let gen_a = snap_a.snapshot_generation();
    sbox.call::<String>("Echo", "b".to_string()).unwrap();
    let snap_b = sbox.snapshot().unwrap();
    let gen_b = snap_b.snapshot_generation();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    let digest_a = snap_a.save(&path, &OciTag::new("a").unwrap()).unwrap();
    let digest_b = snap_b.save(&path, &OciTag::new("b").unwrap()).unwrap();
    assert_ne!(digest_a.as_str(), digest_b.as_str());

    let loaded_a = Snapshot::checked_load(&path, digest_a).unwrap();
    let loaded_b = Snapshot::checked_load(&path, digest_b).unwrap();
    assert_eq!(loaded_a.snapshot_generation(), gen_a);
    assert_eq!(loaded_b.snapshot_generation(), gen_b);
}

#[test]
fn checked_load_accepts_reference_value() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("v1").unwrap()).unwrap();

    let reference: OciReference = "v1".parse().unwrap();
    let _ = Snapshot::checked_load(&path, reference).unwrap();
}

#[test]
fn unknown_digest_reports_missing_manifest() {
    let snap = create_snapshot();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("layout");
    snap.save(&path, &OciTag::new("latest").unwrap()).unwrap();

    let absent: OciDigest = format!("sha256:{}", "0".repeat(64)).parse().unwrap();
    let err = unwrap_err_snapshot(Snapshot::checked_load(&path, absent));
    assert_err_contains(err, "no manifest with digest");
}

#[test]
fn oci_digest_parsing_accepts_canonical_sha256() {
    let canonical = format!("sha256:{}", "a".repeat(64));
    let digest: OciDigest = canonical.parse().unwrap();
    assert_eq!(digest.as_str(), canonical);
}

#[test]
fn oci_digest_parsing_rejects_malformed_values() {
    // Bare hex without the algorithm prefix.
    assert!("a".repeat(64).parse::<OciDigest>().is_err());
    // Uppercase hex is outside the canonical sha256 grammar.
    assert!(
        format!("sha256:{}", "A".repeat(64))
            .parse::<OciDigest>()
            .is_err()
    );
    // Wrong digest length.
    assert!("sha256:deadbeef".parse::<OciDigest>().is_err());
    // Unsupported algorithm.
    assert!(
        format!("sha512:{}", "a".repeat(128))
            .parse::<OciDigest>()
            .is_err()
    );
}

#[test]
fn oci_reference_parsing_disambiguates_on_colon() {
    let tag_ref: OciReference = "latest".parse().unwrap();
    assert!(matches!(tag_ref, OciReference::Tag(_)));

    let digest_ref: OciReference = format!("sha256:{}", "a".repeat(64)).parse().unwrap();
    assert!(matches!(digest_ref, OciReference::Digest(_)));
}

/// Adding a new tag to a layout that a live `Snapshot` is already
/// mapped from must not disturb that mapping. `save` writes only new
/// content-addressed blobs and swaps `index.json` atomically, so the
/// blob the mapping holds open stays byte-for-byte identical.
#[test]
fn save_new_tag_into_loaded_layout_preserves_live_mapping() {
    let snap_a = create_snapshot();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    snap_a.save(&path, &OciTag::new("a").unwrap()).unwrap();

    // Load tag "a" and keep the mapping live.
    let loaded_a = Arc::new(Snapshot::checked_load(&path, OciTag::new("a").unwrap()).unwrap());

    // Record the full mapped image and every on-disk blob before the
    // second save, so any byte change is caught.
    let mapping_before = loaded_a.state.memory.layers()[0]
        .memory()
        .as_slice()
        .to_vec();
    let blobs_dir = path.join("blobs").join("sha256");
    let blobs_before = read_blob_dir(&blobs_dir);

    // While the mapping is live, write a different snapshot under a
    // new tag into the same layout.
    let mut other = create_test_sandbox();
    other.call::<i32>("AddToStatic", 42i32).unwrap();
    let snap_b = other.snapshot().unwrap();
    snap_b.save(&path, &OciTag::new("b").unwrap()).unwrap();

    // The live mapping is unchanged, byte for byte.
    assert_eq!(
        loaded_a.state.memory.layers()[0].memory().as_slice(),
        mapping_before.as_slice(),
        "live snapshot mapping changed after a new tag was written"
    );

    // The blob the mapping holds open is still present and unchanged,
    // and the second save only adds blobs.
    let blobs_after = read_blob_dir(&blobs_dir);
    for (name, bytes) in &blobs_before {
        assert_eq!(
            blobs_after.get(name),
            Some(bytes),
            "existing blob {name:?} was modified by the second save"
        );
    }

    // A sandbox built on the live mapping still restores cleanly.
    let mut live =
        Sandbox::from_snapshot(loaded_a.clone(), HostFunctions::default(), None).unwrap();
    live.call::<i32>("AddToStatic", 7i32).unwrap();
    assert_eq!(live.call::<i32>("GetStatic", ()).unwrap(), 7);
    live.restore(loaded_a).unwrap();
    assert_eq!(live.call::<i32>("GetStatic", ()).unwrap(), 0);

    // Both tags resolve and load independently.
    let _ = Snapshot::checked_load(&path, OciTag::new("a").unwrap()).unwrap();
    let _ = Snapshot::checked_load(&path, OciTag::new("b").unwrap()).unwrap();
}

/// Read every file in a `blobs/sha256` directory into a name-keyed map
/// for byte-for-byte comparison.
fn read_blob_dir(
    blobs_dir: &std::path::Path,
) -> std::collections::BTreeMap<std::ffi::OsString, Vec<u8>> {
    std::fs::read_dir(blobs_dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (e.file_name(), std::fs::read(e.path()).unwrap())
        })
        .collect()
}

// =============================================================================
// `from_snapshot` config plumbing.
// =============================================================================
//
// A builder building from a snapshot accepts caller-supplied settings.
// Layout fields must be silently overridden by the snapshot (the
// on-disk memory blob already encodes those sizes). Runtime fields
// must take effect.

/// Layout fields supplied to the builder must be silently overridden.
/// The snapshot's own layout is authoritative.
#[test]
fn from_snapshot_silently_ignores_layout_overrides() {
    let mut sbox = create_test_sandbox();
    let snapshot = sbox.snapshot().unwrap();
    let original = snapshot.layout();

    let mut sbox2 = SandboxBuilder::from_snapshot(snapshot.clone())
        .scratch_size(original.get_scratch_size() * 2)
        .guest_to_host_queue_size(128)
        .host_to_guest_queue_size(16)
        .guest_to_host_buffer_size(8192)
        .host_to_guest_buffer_size(2048)
        .guest_to_host_pool_pages(16)
        .host_to_guest_pool_pages(6)
        .build()
        .unwrap();

    sbox2.call::<i32>("GetStatic", ()).unwrap();

    let new_snap = sbox2.snapshot().unwrap();
    let restored = new_snap.layout();
    assert_eq!(restored.get_scratch_size(), original.get_scratch_size());
    assert_eq!(restored.get_g2h_queue_size(), original.get_g2h_queue_size());
    assert_eq!(restored.get_h2g_queue_size(), original.get_h2g_queue_size());
    assert_eq!(
        restored.get_g2h_buffer_size(),
        original.get_g2h_buffer_size()
    );
    assert_eq!(
        restored.get_h2g_buffer_size(),
        original.get_h2g_buffer_size()
    );
    assert_eq!(restored.get_g2h_pool_pages(), original.get_g2h_pool_pages());
    assert_eq!(restored.get_h2g_pool_pages(), original.get_h2g_pool_pages());
}

#[test]
fn random_guest_libc_rng_reseeds_from_snapshot() {
    let mut sandbox = create_c_test_sandbox();
    let snapshot = sandbox.snapshot().unwrap();

    let mut first =
        Sandbox::from_snapshot(snapshot.clone(), HostFunctions::default(), None).unwrap();
    let mut second = Sandbox::from_snapshot(snapshot, HostFunctions::default(), None).unwrap();

    assert_ne!(random_sequence(&mut first), random_sequence(&mut second));
}

#[test]
fn guest_libc_rng_random_reseeds_from_snapshot() {
    let mut sandbox = create_c_test_sandbox();
    let snapshot = sandbox.snapshot().unwrap();

    let mut first =
        Sandbox::from_snapshot(snapshot.clone(), HostFunctions::default(), None).unwrap();
    let mut second = Sandbox::from_snapshot(snapshot, HostFunctions::default(), None).unwrap();

    assert_ne!(
        random_long_sequence(&mut first),
        random_long_sequence(&mut second)
    );
}

#[test]
fn fresh_random_guest_libc_rng_sequences_differ() {
    let mut first = create_c_test_sandbox();
    let mut second = create_c_test_sandbox();

    assert_ne!(random_sequence(&mut first), random_sequence(&mut second));
}

#[test]
fn libc_rng_reseed_request_encodes_all_u32_seeds() {
    let mut sandbox = create_c_test_sandbox();
    for seed in [0, u32::MAX] {
        sandbox.mem_mgr.request_libc_rng_reseed(seed).unwrap();
        assert_eq!(
            libc_rng_reseed_request(&sandbox),
            (1_u64 << 32) | u64::from(seed)
        );
    }
}

#[test]
fn guest_consumes_libc_rng_reseed_request_once() {
    let mut sandbox = create_c_test_sandbox();
    let snapshot = sandbox.snapshot().unwrap();
    sandbox.restore(snapshot).unwrap();
    assert_ne!(libc_rng_reseed_request(&sandbox), 0);

    sandbox.call::<i32>("NextRandom", ()).unwrap();
    assert_eq!(libc_rng_reseed_request(&sandbox), 0);
    sandbox.call::<i32>("NextRandom", ()).unwrap();
    assert_eq!(libc_rng_reseed_request(&sandbox), 0);
}

#[test]
fn guest_libc_rng_reseeds_on_every_restore() {
    let mut sandbox = create_c_test_sandbox();
    let snapshot = sandbox.snapshot().unwrap();
    sandbox.restore(snapshot.clone()).unwrap();
    let first = random_sequence(&mut sandbox);
    sandbox.restore(snapshot).unwrap();
    let second = random_sequence(&mut sandbox);

    assert_ne!(first, second);
}

#[test]
fn persisted_guest_libc_rng_snapshot_reseeds_each_instance() {
    let mut sandbox = create_c_test_sandbox();
    let snapshot = sandbox.snapshot().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot");
    snapshot
        .save(&path, &OciTag::new("latest").unwrap())
        .unwrap();

    let loaded = Arc::new(Snapshot::checked_load(&path, OciTag::new("latest").unwrap()).unwrap());
    let mut first = Sandbox::from_snapshot(loaded.clone(), HostFunctions::default(), None).unwrap();
    let mut second = Sandbox::from_snapshot(loaded, HostFunctions::default(), None).unwrap();

    assert_ne!(random_sequence(&mut first), random_sequence(&mut second));
}

/// Building from a snapshot honors `guest_core_dump=true` so that
/// `generate_crashdump_to_dir` writes a file.
#[test]
#[cfg(crashdump)]
fn from_snapshot_honors_guest_core_dump_enabled() {
    let mut sbox = create_test_sandbox();
    let snapshot = sbox.snapshot().unwrap();

    let mut sbox2 = SandboxBuilder::from_snapshot(snapshot)
        .guest_core_dump(true)
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    sbox2.generate_crashdump_to_dir(dir.path()).unwrap();

    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        !entries.is_empty(),
        "expected core dump file when guest_core_dump=true"
    );
}

/// Building from a snapshot honors `guest_core_dump=false` so that
/// `generate_crashdump_to_dir` produces no file.
#[test]
#[cfg(crashdump)]
fn from_snapshot_honors_guest_core_dump_disabled() {
    let mut sbox = create_test_sandbox();
    let snapshot = sbox.snapshot().unwrap();

    let mut sbox2 = SandboxBuilder::from_snapshot(snapshot)
        .guest_core_dump(false)
        .build()
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    sbox2.generate_crashdump_to_dir(dir.path()).unwrap();

    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        entries.is_empty(),
        "expected no core dump file when guest_core_dump=false, found {:?}",
        entries.iter().map(|e| e.path()).collect::<Vec<_>>()
    );
}
