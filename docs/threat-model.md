# Hyperlight threat model

Hyperlight runs each guest in a separate virtual machine to isolate it from
the host and other sandboxes.

## Trust assumptions

Hyperlight assumes an attacker controls the entire guest. It treats the guest
binary and everything the guest controls as untrusted.

Hyperlight trusts the host application, its configuration and host functions,
the operating system, the hypervisor and the hardware.

Hyperlight assumes snapshots come from trusted sources. Guest-controlled
data in a snapshot remains untrusted.

## Security requirements

A guest must not be able to:

* Read or modify host or other sandbox data without permission.
* Execute guest code outside its sandbox or use capabilities the host has not granted.
* Bypass validation of data exchanged between the guest and host.
* Cause memory unsafety or an uncaught panic in Hyperlight's host code.
* Modify a snapshot or affect another sandbox through a shared snapshot.

### Restore isolation

After a successful `Sandbox::restore`, a guest must not be able to recover
guest or application data from prior runs through sandbox state managed by
Hyperlight, except for data captured in the restored snapshot.

### Denial of service

The host must always be able to interrupt guest execution.

A guest must not be able to cause excessive or unbounded resource consumption
in Hyperlight's host code. This applies to individual operations and cumulative
resource use across operations, including loading, execution and snapshots.

## Host responsibilities

### Host functions

A guest can invoke any [host function](security-guidance-for-developers.md)
registered in its sandbox. The host application is responsible for enforcing
application-specific permissions and constraints on argument values.

### Snapshots and tenant reuse

The host application must protect snapshots from unauthorized access and
modification. It must isolate state that Hyperlight does not manage, such as
files and host function state, between tenants.

Before [reusing a sandbox for another tenant](security-guidance-for-developers.md#reusing-a-sandbox-for-another-tenant),
the host application must successfully restore a snapshot suitable for that
tenant and ensure the tenant may use all registered host functions.
