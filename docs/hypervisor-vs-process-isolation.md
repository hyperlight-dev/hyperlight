# Hypervisor vs. process isolation

Hyperlight isolates untrusted code with a hardware-enforced hypervisor
boundary. Windows [AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation)
and [Low Integrity Level (Low IL)](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)
isolate code at the operating system process level. This document compares
Hyperlight with those two Windows mechanisms and explains when each approach
fits.

## How the isolation boundaries work

### Hyperlight (hardware hypervisor)

Hyperlight runs each guest inside a separate micro virtual machine (VM) with
its own virtual CPU and hypervisor-isolated memory. On Windows, it uses the
[Windows Hypervisor Platform (WHP)](https://learn.microsoft.com/en-us/virtualization/api/#windows-hypervisor-platform).
On Linux it uses KVM or MSHV, and on macOS it uses HVF.

The VM contains no guest operating system or kernel. A guest cannot make host
OS system calls and has no direct access to files, the registry, devices, or
the network. Every host interaction passes through registered
[host functions](./security-guidance-for-developers.md) (`HostPrint` is
registered by default). The host copies and validates all guest data before
use.

Hyperlight trusts the host application, its host functions, the host OS,
the hypervisor, and the hardware. See the [threat model](./threat-model.md) for
security guarantees and host responsibilities.

### Windows AppContainer (default-deny process isolation)

AppContainer is a Windows user-mode sandbox enforced by the host OS kernel.
Each AppContainer process runs with an AppContainer access token, a package
SID, and isolated named object namespaces.

Access to user files, registry keys, devices, credentials, and the network is
denied by default. Resources are reachable only through declared capabilities,
a broker process, or ACL entries for the package SID, a capability SID, or
`ALL APPLICATION PACKAGES`. Standard AppContainers include
`ALL APPLICATION PACKAGES` to allow reading shared system locations, and Less
Privileged AppContainer (LPAC) removes that default grant.

An AppContainer process runs on the host Windows kernel and invokes OS system
calls. A Windows kernel privilege-escalation vulnerability can cross this
boundary.

### Windows Low Integrity Level (write-restricted process isolation)

Low Integrity Level (Low IL) uses Windows Mandatory Integrity Control (MIC) to
place a process below standard Medium integrity user processes.

By default, MIC enforces a no-write-up policy
(`SYSTEM_MANDATORY_LABEL_NO_WRITE_UP`). A Low IL process cannot modify Medium
or higher integrity files, registry keys, or processes, even when discretionary
ACLs allow it. Process and thread objects also enforce no-read-up
(`SYSTEM_MANDATORY_LABEL_NO_READ_UP`) to block reading higher-integrity process
memory.

For files and registry keys, MIC does not block reads by default. A Low IL
process can read Medium integrity files and registry keys allowed by the user's
ACLs, and it retains network access unless paired with extra controls such as
restricted tokens, job objects, or AppContainer. AppContainer processes also
run at Low integrity, adding default-deny resource, object namespace, and
network isolation on top.

Like AppContainer, a Low IL process shares the host Windows kernel and its
system call surface.

## Comparison

| Dimension | Hyperlight | Windows AppContainer | Windows Low Integrity Level |
| --- | --- | --- | --- |
| Isolation boundary | Hardware-enforced micro VM (vCPU and memory via hypervisor) | OS process (AppContainer token, package SID, isolated object namespace) | OS process (Mandatory Integrity Control label) |
| Host OS kernel exposure | Guest cannot invoke host OS syscalls | Shares host Windows kernel and syscall surface | Shares host Windows kernel and syscall surface |
| Default resource access | No filesystem, registry, network, or devices. Only registered host functions | Default deny for user files, registry, network, devices, and credentials | Blocks writes to higher-integrity objects and reads of higher-integrity processes. File and registry reads and network access follow user ACLs |
| Workload compatibility | Purpose-built ELF binaries (`no_std` Rust, C, or embedded runtimes such as Wasm or JS) | Standard Windows binaries (UWP, MSIX, or Win32) | Standard Windows binaries (Win32) |
| Lifecycle and reuse | Millisecond VM creation, microsecond calls, host interruption, snapshot and restore | Standard OS process lifecycle | Standard OS process lifecycle |
| Platform and prerequisites | Windows (WHP), Linux (KVM, MSHV), macOS (HVF). Needs hardware or nested virtualization | Windows only. No virtualization required | Windows only. No virtualization required |

## When to choose Hyperlight

* **Stronger isolation for untrusted or multi-tenant code.** Use Hyperlight
  when an OS kernel syscall surface is too broad for your threat model and you
  need hardware-enforced separation between guests and the host.
* **High-density, reusable sandboxes.** Use Hyperlight for short-lived
  workloads that need host-side cancellation (`InterruptHandle::kill()`) and
  fast memory reset between runs via `Sandbox::snapshot()` and
  `Sandbox::restore()` (see
  [reusing a sandbox for another tenant](./security-guidance-for-developers.md#reusing-a-sandbox-for-another-tenant)).
* **Narrow, explicit host interface.** Hyperlight fits pure compute workloads
  and embedded runtimes (such as WebAssembly or JavaScript) where the host
  exposes a small set of typed functions and no OS APIs.
* **Cross-platform consistency.** Use Hyperlight when you want the same
  hypervisor isolation model across Windows, Linux, and macOS.

## When to choose AppContainer or Low Integrity Level

* **Existing Windows binaries and Win32 APIs.** Use process-level sandboxing
  when you must run unmodified Windows executables, GUI apps, COM or WinRT
  components, or code that relies on Win32 libraries, the filesystem, or the
  registry. Hyperlight requires
  [purpose-built guest binaries](./how-to-build-a-hyperlight-guest-binary.md).
* **Hosts without hardware virtualization.** Process-level sandboxing works on
  any supported Windows machine, including VMs without nested virtualization or
  hosts where the Windows Hypervisor Platform feature cannot be enabled (see
  [Getting Started](./getting-started.md#windows) for Hyperlight's Windows
  prerequisites).
* **Standard OS integration and tooling.** Process sandboxes work with brokered
  Windows capabilities, standard Windows networking, and standard process
  monitoring and debugging tools.
* **Choosing between AppContainer and Low IL.** Prefer AppContainer when you
  want a default-deny process sandbox that blocks unauthorized file,
  credential, and network access. Use Low IL on its own mainly to stop an
  untrusted process from modifying higher-integrity user or system state, or as
  one layer inside a broader process sandbox.
