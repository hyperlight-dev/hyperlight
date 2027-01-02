# Hyperlight snapshot on-disk format

Hyperlight serialises a `Snapshot` to disk as an [OCI Image Layout]
directory. `Snapshot::save` writes one. `Snapshot::load` and
`Snapshot::checked_load` read one back.

Only a snapshot taken after the guest has run can be persisted. Such a
snapshot carries the captured vCPU registers needed to resume a call.
`Snapshot::save` rejects a pre-init snapshot.

`Snapshot::compact(None)` packs live memory pages into a single layer.
`Snapshot::compact(Some(&base))` retains referenced immutable layers identical
to the base and packs other live pages into at most one new layer. Base matching
uses the layer's address, geometry, and complete blob contents, so a separately
loaded base works too. The base must be a declared ancestor with the same
memory layout. The result keeps only that base and its ancestors in `bases`.
Compacting without a base clears `bases`.

Compaction leaves its inputs unchanged and preserves execution state, metadata,
transport state, page-table topology, and cached hashes of retained layers.
Repacked memory gets a fresh hash on its first ordinary save.
Packed layers are placed to preserve the loader's guest-code GPA-span bound
without keeping unused code bytes. If retained base layers alone fall short
and all live pages are already retained, one zero-filled host page supplies
the required span.
It does not change the file format:
save and restore the result normally. Saving includes every required blob,
including preserved base blobs; omitting or sharing those blobs during transport
is the caller's responsibility. Compaction copies live non-base pages and is
explicit rather than automatically performed on every snapshot.

[OCI Image Layout]: https://github.com/opencontainers/image-spec/blob/main/image-layout.md

## Directory layout

```text
path/
  oci-layout                          {"imageLayoutVersion":"1.0.0"}
  index.json                          one manifest descriptor per tag,
                                      tagged via the OCI standard
                                      `org.opencontainers.image.ref.name`
                                      annotation
  blobs/sha256/
    <manifest-digest>                 OCI image manifest JSON
    <config-digest>                   Hyperlight config JSON
    <data-digest>                     one raw blob per snapshot blob:
                                      guest data, then page tables
```

Three blob kinds per tag:

* **manifest** (`application/vnd.oci.image.manifest.v1+json`). Tiny JSON
  pointer record selected via `index.json`. References one config and the
  snapshot blobs by digest.
* **config** (`application/vnd.hyperlight.snapshot.config.v8+json`). The
  snapshot descriptor: arch, hypervisor, CPU vendor, ABI version,
  resume address and captured registers, memory and transport layout,
  registered host functions, the start address, data length, and page-table
  length of each blob, the blob with the page tables for a restore, snapshot
  generation counter, and namespaced application metadata. `snapshot_id` is
  the snapshot's UUID. `bases` lists its ancestors. Snapshots written with
  an earlier config version must be regenerated. The loader parses the
  config eagerly.
* **layers / data** (`application/vnd.hyperlight.snapshot.memory.v2`).
  One raw, host-page-aligned blob per snapshot blob, in config order. Each
  blob holds guest data followed by the page-table tree of the snapshot that
  created it. Each blob is mmap'd on restore, and the guest maps only its
  data.

The runtime queue protocol and snapshot bootstrap state are described in
[Virtqueue host and guest communication](./virtio-host-guest-communication.md).

Manifest layers follow the config's snapshot blob order.

Blob filenames are the sha256 of the blob bytes, so identical blobs
across tags are stored once.

### Immutable blob reuse

`Snapshot::save` caches each memory layer's SHA-256. For layers from an
ordinary load, it keeps the declared digest without hashing the bytes.
It reuses existing regular files by digest name and length. Keep loaded
and published blobs immutable and outside writable guest mounts.

`Snapshot::checked_save` hashes every memory layer and each existing memory
blob before reuse. A mismatch fails the save without replacing the blob or
updating the index. A layer whose bytes disagree with its cached digest
cannot be reused. Both save modes publish missing blobs atomically and
reject symlinks, other nonregular files, and files of the wrong length.

## Application metadata

`Snapshot::with_metadata` creates a snapshot that shares the source snapshot's
sandbox state and stores a serializable value under an application-owned
namespace. `Snapshot::metadata` deserializes the value for that namespace.
The source snapshot remains unchanged.

Metadata is stored in the config blob as a JSON object with namespaces as
keys. Snapshots without metadata omit the field. The loader treats a missing
field as an empty map, so snapshots written before metadata support remain
loadable. Metadata counts toward the config blob size limit.

## Transport initialization

The config stores queue sizes, buffer sizes, pool sizes, and scratch geometry.
Loading validates this layout and generates empty G2H and fully prefilled H2G
bootstrap images. The snapshot ABI defines their initialization rules.

Ring images stay cached in memory for bulk-copy restore. Retained payloads
are stored in ordinary memory layers through their guest aliases.

## What is one snapshot

A single saved `Snapshot` consists of exactly:

* one entry in `index.json`, carrying the `tag` as
  `org.opencontainers.image.ref.name`, plus advisory
  `dev.hyperlight.snapshot.arch`,
  `dev.hyperlight.snapshot.hypervisor`, and
  `dev.hyperlight.snapshot.cpu.vendor` annotations that mirror the
  config blob for tooling visibility,
* one **manifest** blob (referenced by that index entry),
* one **config** blob (referenced by the manifest's `config` field),
* one or more data **layer** blobs.

Saving two snapshots under different tags into the same `path`
produces two index entries and two manifests. Configs and layers are
deduplicated by content, so identical bytes are stored once and
referenced by both manifests.

Saving the same tag a second time replaces that tag's index entry
and writes a fresh manifest. The previous manifest, and any of its
config or layer blobs that no other tag references, become orphans
in `blobs/sha256/`.

## Write semantics

`Snapshot::save(path, tag)` opens or creates the OCI layout at
`path` and writes one snapshot under `tag`, an [`OciTag`] whose
grammar is validated when it is parsed. It returns the manifest
descriptor digest as an [`OciDigest`], a content address that selects
the written manifest on a later load. The parent directory of `path`
must exist. `path` itself is created if absent. An existing
layout at `path` is preserved: other tags are kept, and a tag equal
to `tag` is replaced.

[`OciTag`]: https://docs.rs/hyperlight-host/latest/hyperlight_host/sandbox/snapshot/struct.OciTag.html
[`OciDigest`]: https://docs.rs/hyperlight-host/latest/hyperlight_host/sandbox/snapshot/struct.OciDigest.html

`index.json` is rewritten via a tmp file plus `rename`, the commit
point for the whole operation. Concurrent readers observe either the
prior layout or the new one, never a partial write. Saving does not
call `fsync` on files or directories. Power-loss durability is the
caller's responsibility: sync all referenced blob files and layout
metadata, then sync the directory hierarchy bottom-up: `blobs/sha256`,
`blobs`, the layout root, and the layout's existing parent directory.
This also persists the directory entries that make a newly created layout
reachable. If the caller created additional ancestor directories, continue
upward through their first previously durable ancestor.

Replaced tags leave orphan blobs behind. To compact, remove the
directory and re-save. Concurrent writers to the same `path` are
unsupported.

This mirrors the merge behaviour of `containers/image` (skopeo,
podman), `go-containerregistry` (crane), and `regclient`.

## Read semantics

`Snapshot::load(path, reference)` reads a snapshot. It does not check
the manifest, config, or data blobs against their sha256 digests.
`reference` is an
[`OciReference`], either a tag that matches the
`org.opencontainers.image.ref.name` annotation or the manifest
digest returned by `save`. `Snapshot::checked_load` adds the digest
check on every blob, catching accidental corruption on disk.
Both run every other check (OCI structure, descriptor sizes, schema
versions, arch / hypervisor / CPU vendor / ABI tags, layout bounds,
entrypoint bounds). The caller is responsible for trusting the source.

A reference that matches no manifest, or a tag that matches more than
one manifest in `index.json`, is rejected.

A sandbox can use a snapshot only if it registers every host function the
snapshot records, with matching parameter and return types.
`snapshot.required_host_functions()` lists them, so a host can check a loaded
snapshot before building a sandbox from it.

`snapshot.load_in_lineage(path, reference)` loads an ancestor or descendant.
One snapshot must list the other's ID in `bases`. A capture after restore
inherits the restored snapshot's ID and ancestors. Metadata-only copies keep
the same ID. These declarations do not authenticate ancestry. Supply only
snapshots authorized to share memory.

Layers with matching digest, size, guest physical address, and data and
page-table lengths can be shared from `snapshot`. Their files need not be
present in `path`. `checked_load_in_lineage` reuses only verified digests
and verifies the remaining blobs. It does not check on-disk copies of
shared layers.

[`OciReference`]: https://docs.rs/hyperlight-host/latest/hyperlight_host/sandbox/snapshot/enum.OciReference.html

## Portability

Snapshot images are bound to a specific CPU architecture, hypervisor,
and CPU vendor. All three are recorded in the config blob and checked
at load time, with mismatches rejected with a clear error. The
hypervisor tag (`kvm`, `mshv`, `whp`) constrains the host OS. The CPU
vendor is the x86_64 CPUID leaf-0 vendor string (e.g. `GenuineIntel`)
or the aarch64 `MIDR_EL1` implementer byte. A load on a different
vendor is rejected because the resumed CPU state can be incompatible.
A future version may relax this binding once a wider compatibility set
is proven safe.
