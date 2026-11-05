# Guest CPU features

Hyperlight limits the CPU features exposed to guests. Features with writable
state must be reset on restore.

## MSHV and WHP

On x86-64, MSHV and WHP use the shared allowlist in `partition_features.rs`.
The backend and hypervisor can expose a subset.

MSHV requires a driver that supports the `MSHV_PT_BIT_CPU_AND_XSAVE_FEATURES`
partition-creation flag and its CPU/XSAVE feature masks.

WHP requests a separate speculation domain for x86-64 guests.

The list holds only features of the 21H2 compatibility version. The MSHV
driver creates every partition at that version. Hyper-V hides newer features
from such partitions.

The list keeps instruction-set features such as SSE4.2, BMI2, and AES. They
hold no state. It also keeps AVX through AVX-512. Restore resets their state
with the rest of the XSAVE area. It leaves out:

| Features | Reason |
| --- | --- |
| Speculation control: IBRS, STIBP, IBPB, SSBD, PSFD, BHI_DIS, VIRT_SPEC_CTRL | Guest `SPEC_CTRL` state. A guest is one trust domain. |
| TSX | `TSX_CTRL` state. |
| CET | Shadow-stack state and CET MSRs. |
| `TSC_ADJUST` | A write to `TSC` or `TSC_ADJUST` shifts both registers equally. Restoring both would undo the TSC rewind. |
| `TSC_DEADLINE`, WAITPKG, MPERF/APERF, RDPRU | Timer, wait, and counter state. RDPRU reads MPERF/APERF. |
| MPX, XFD, AMX | `BNDCFGS` and `XFD` MSR state. AMX needs XFD. |
| Supervisor XSAVE state | Used only by CET and PASID. |
| SHA, CLWB, CLZERO, MOVDIRI, MOVDIR64B, CLDEMOTE, SERIALIZE | Outside the MSHV instruction baseline chosen for both backends. |
| X87 pointers saved, fast REP string hints | Outside the shared baseline for status and hint features. |
| GDS_NO, BHI_NO | Outside WHP's supported feature mask. |
| Hyper-V enlightenments | Guests do not use them. |

## KVM

KVM guests get the CPUID that KVM supports, minus VMX, SVM, x2APIC, and CET.
KVM's MSR filter denies every MSR the sandbox does not declare. See
[MSR state across restore](./msr.md).
