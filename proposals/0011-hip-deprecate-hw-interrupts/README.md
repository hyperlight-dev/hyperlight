# HIP 0011 - Deprecate `hw-interrupts`

## Summary

The `hw-interrupts` Cargo feature in `hyperlight-host` delivers virtual hardware
interrupts to x86-64 guests. The supported interrupt source is a periodic timer.

Guests can:

* Configure the timer period or disable it.
* Handle interrupts during execution, then resume the interrupted code.
* Wait for timer interrupts with `HLT`.

Guest runtimes can use timer interrupts for preemptive scheduling, timeouts,
and periodic work.

We propose deprecating the feature and asking users to share their use cases
before deciding whether to remove it. The proposed removal covers:

* The `hw-interrupts` feature in `hyperlight-host`, including interrupt-controller
  setup, timer delivery, and related I/O handling in KVM, MSHV, and WHP.
* The guest timer configuration protocol, `VmAction::PvTimerConfig`, in
  `hyperlight-common`.
* The `TestTimerInterrupts` function and its interrupt handler in the Rust
  `simpleguest` test binary, and the host integration test `hw_timer_interrupts`.

## Motivation

We want to make breaking changes before Hyperlight 1.0.

We know of no current users of `hw-interrupts` and do not use it ourselves.
We would prefer to remove it rather than maintain it.

The feature supports only x86-64. Keeping it would also mean deciding whether
to extend support to ARM64.

## Proposal

After this HIP is accepted:

1. Open an issue announcing that we plan to remove `hw-interrupts`.
   Ask users who need it to describe their use cases.
2. In `hyperlight-host`, require the `acknowledge-hw-interrupts-removal` Cargo
   feature alongside `hw-interrupts`. If the acknowledgement is missing,
   `hyperlight-host` fails to compile with this message:

   ```text
   The `hw-interrupts` feature is deprecated and we plan to remove it. If you need it, please let us know at https://github.com/hyperlight-dev/hyperlight/issues/TODO. To keep using it for now, also enable `acknowledge-hw-interrupts-removal`.
   ```

   Replace the placeholder URL with the issue opened in step 1.
3. Document the deprecation in the `hyperlight-host` crate documentation and
   changelog.
4. Before 0.21.0, review reported use cases and record the decision in the issue.

The acknowledgement allows existing users to continue using the feature during
the discussion. It does not change runtime behavior.

### Release plan

| Hyperlight version | Target date | Plan |
| --- | --- | --- |
| 0.20.0 | December 9, 2026 | Deprecate `hw-interrupts` and require `acknowledge-hw-interrupts-removal` to build with it. |
| 0.21.0 | January 13, 2027 | Either remove the feature and related support described above, or continue supporting it and remove the acknowledgement requirement. |

These are proposed release dates. The decision for 0.21.0 will be based on
feedback gathered during 0.20.0.

## Alternatives

* Keep the feature and continue maintaining it.
* Announce deprecation through documentation alone. Users may miss the notice.
* Remove the feature immediately.
  Users would have no opportunity to explain their needs.
