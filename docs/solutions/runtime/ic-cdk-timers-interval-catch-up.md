---
title: After a long gap, a serial interval timer replays every missed interval
date: 2026-11-25
category: runtime
module: teevm canister timers
problem_type: performance_issue
component: runtime
symptoms:
  - "PocketIC logs `too many concurrent timer calls (250), deferring timer to next round` after a test advances time by days"
  - Other timers (decryption key fetch, signing-key backfill) are deferred while the backlog drains
root_cause: wrong_api
resolution_type: code_fix
severity: low
framework_version: ic-cdk-timers 1.0.0
retire_when: "ic-cdk-timers reschedules a busy serial interval timer from `now` rather than from its missed slot (see the `RepeatedSerialBusy` branch of `global_timer.rs`)"
tags: [ic-cdk-timers, timers, interval, pocketic, sweep]
---

# After a long gap, a serial interval timer replays every missed interval

## Problem

The module-deletion sweep runs on an hourly interval timer. When the canister sees no round for
a long time, as when a PocketIC test moves the clock by 10 or 30 days, the timer is hundreds of
intervals overdue. How `ic-cdk-timers` 1.0 catches up depends on which interval function set it.

## Symptoms

With `set_timer_interval_serial`, every jump logged a burst of
`[ic-cdk-timers] canister_global_timer: too many concurrent timer calls (250), deferring timer to
next round`. The 250 limit is global, so the canister's other timers waited behind the backlog.

With `set_timer_interval`, the same jumps logged one line each:
`too many concurrent calls for single timer (5), rescheduling for next possible execution time`.

## What didn't work

`set_timer_interval_serial` looked safer, since it never runs two sweeps at once. But
`global_timer.rs` reschedules a serial timer from its missed slot (`timer_scheduled_time`), not
from `now`, so after a long gap every overdue slot is still due. In the test the timer loop then
started self-calls until it reached the global cap of 250.

## Solution

Use the plain interval timer for periodic maintenance that only needs to run eventually:

```rust
fn schedule_sweep() {
    ic_cdk_timers::set_timer_interval(SWEEP_INTERVAL, || async { sweep() });
}
```

After five overlapping calls for one timer, `ic-cdk-timers` reschedules it from `now`, skipping
the missed intervals. The sweep is idempotent and works in batches, so skipped runs lose nothing.

## Why this works

`Task::Repeated` has a per-timer limit of five concurrent calls. At the limit it calls
`reschedule_timer(timers, task_id, now, interval)`, which jumps ahead. `Task::RepeatedSerialBusy`
calls `reschedule_timer(timers, task_id, timer_scheduled_time, interval)`, which does not.

## Prevention

- Before choosing an interval API, ask what should happen after a long gap: run once, or replay
  every missed tick. Only the plain interval timer runs a bounded number of times.
- Tests that call `PocketIc::advance_time` by days exercise this path. Run them with
  `--nocapture` and look for `ic-cdk-timers` lines when adding or changing a timer.

## Related

- `schedule_sweep` in `src/teevm/src/lib.rs`
- `IMPLEMENTATION.md`, "Payment and leases"
