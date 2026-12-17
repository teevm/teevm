# Guest program canisters

This design replaces Wasmi execution in `exec_guest` with one dedicated canister per deployed program on teeVM's confidential subnet. Each program canister has one job. It runs its guest program when teeVM calls it. The Candid interface in `src/teevm/teevm.did` stays identical.

## What stays in teeVM

Clients call only teeVM. Everything outside guest execution stays in teeVM:

- **Public API.** Every method, type, and error variant in `src/teevm/teevm.did` stays unchanged. Only `deploy` and `run` talk to program canisters.
- **Keys and cryptography.** `S`, `DK'`, the attestation key, and per-VK `SS'` stay in teeVM. HPKE decryption, guest random seed derivation, `raw_rand`, stdout signing, and `public_keys` attestation stay in teeVM too. A program canister holds no keys and never calls vetKD.
- **Billing.** teeVM alone calls `charge` and `settle` on the ledger. Program canisters are not authorized chargers.
- **Registry and developer-signed updates.** `MODULES` still keys by `vk` and keeps `sealed_signing_seed` and updatable developer-signature metadata. Instead of raw guest Wasm, each record stores the program canister principal. An updatable record also stores the 32-byte `BLAKE3` `code_hash` of the current guest Wasm so `deploy` can verify `previous_hash` on replacement.

## Mechanism

### Deploy and update

`deploy` runs its current checks, billing, decompression, and WASI validation, then transforms the guest into a canister module. Wasmi is removed from guest execution. A repeat immutable `deploy` returns `vk` without creating another canister.

For a new `vk`, immutable or first updatable, teeVM transforms the guest and derives `SS'` before calling `create_canister` on `aaaaa-aa`. Because `create_canister` takes no subnet parameter, the IC places the program canister on teeVM's confidential subnet with teeVM as sole controller. teeVM installs the gzipped transformed module with `install_code`, or `upload_chunk` and `install_chunked_code` when larger than one message, then writes `MODULES`.

If install fails, teeVM calls `stop_canister` and `delete_canister` on the new canister. If two first deploys race for the same `vk`, `insert_module_if_absent` keeps one winner and the loser deletes its extra canister. A trap between `create_canister` committing and `MODULES` committing can leave an unreferenced canister controlled by teeVM.

For a developer-signed update on an existing updatable `vk`, teeVM holds an in-memory per-VK guard so concurrent updates cannot interleave installs. teeVM checks `version` and `previous_hash` against `code_hash`, transforms the new guest, installs it onto the stored program canister with mode `reinstall`, and updates `MODULES`. Because a program canister holds no keys or durable state, mode `reinstall` replaces the code and keeps `vk`, the canister principal, and `sealed_signing_seed`.

### Wasm transform and WASI shim

An IC canister declares at most one Wasm memory and imports only `ic0` functions. The transform merges the guest with a small WASI shim compiled once and embedded in teeVM.

The transform makes seven edits to the guest module:

- Replaces the guest export section so the canister exports only `canister_update exec` and `canister_inspect_message`.
- Replaces all 46 `wasi_snapshot_preview1` imports with direct calls to shim functions matching `src/teevm/src/guest/wasi.rs`.
- Strips `icp:` custom sections and removes any Wasm `start` section. If a guest had a `start` function, `exec` calls it before `_start`.
- Keeps shim functions out of the guest function table so `call_indirect` cannot jump into shim or `ic0` code.
- Rewrites guest `memory.size` and `memory.grow` to shim functions that track logical `guest_pages` and cap growth at `GUEST_MEMORY_LIMIT`, which is 64 MiB.
- Sets minimum linear memory to at least one 64 KiB page. `exec` uses page 0 as scratch before guest init and after guest wipe.
- Converts active data and element segments to passive segments for per-run restore. Tracks per-run dropped flags in Wasm globals for `data.drop`, `elem.drop`, `memory.init`, and `table.init` so dropped segments still trap on reuse.

The IC has no WebAssembly exception handling, and any trap discards `ic0.msg_reply`. Neither `proc_exit` nor `STDOUT_LIMIT` overflow can trap without losing the reply and instruction counter. The transform inserts an exit-flag check after calls that can reach `proc_exit` or `fd_write`. When set, each frame returns dummy zero values until control reaches the shim. Real traps such as out-of-bounds access, division by zero, and `unreachable` still trap and reject the call.

Wasm globals hold all shim state: `exit_code`, `exited`, `stdout_len`, `stdout_overflow`, `guest_pages`, `stdin_offset`, stdio close flags, segment drop flags, and the ChaCha20 state. Stable memory stages `stdin` and `stdout`. The shim reserves no linear memory above 64 MiB.

### Run and state reset

`run` replaces today's `exec_guest` self-call with `Call::unbounded_wait` to `canister_update exec` on the program canister. The request carries raw `random_seed` and `stdin`.

`exec` is a `canister_update`, not a `canister_query`. An update call gets the 40 billion instruction limit of `MAX_RUN_INSTRUCTIONS` and always runs in consensus. Even a replicated `canister_query` stops at 5 billion instructions.

Same-subnet calls travel through the subnet's internal canister queues and do not cross to another subnet. There is no inter-subnet network traffic between teeVM and its program canisters. Each run is still an ordinary inter-canister call across the IC message boundary, with no shared memory and no zero-call execution path.

Each `exec` call runs seven steps in order:

1. Check `ic0.msg_caller` against teeVM's principal and trap on any mismatch.
2. Reset shim control globals, seed the ChaCha20 globals and stage `stdin` in stable memory from `ic0.msg_arg_data`, then zero scratch page 0.
3. Initialize guest memory and tables from passive segments, mark converted active segments dropped, and reset mutable guest globals.
4. Call the guest entry point. `fd_read` and `fd_write` transfer directly between validated guest pointers and stable memory up to `STDOUT_LIMIT`, which is 1 MiB.
5. Zero all allocated linear memory with `memory.fill`, reset mutable guest globals and tables, and wipe `stdin` in stable memory and ChaCha20 globals.
6. Append the output tag and stream `stdout` from stable memory with `ic0.msg_reply_data_append`, wipe `stdout` in stable memory, and reset remaining shim globals.
7. Accept replenishment cycles, read `ic0.performance_counter(0)`, append `instructions`, zero scratch page 0, and call `ic0.msg_reply`.

A `canister_update` commits Wasm state on reply. Steps 5 through 7 leave committed state free of private input and dirty guest state. On a guest trap or instruction-limit abort, the IC rolls back the entire message to that same clean committed state.

`exec` replies with raw bytes carrying `instructions` and the `GuestOutput` outcome: `Stdout`, `Exit`, or `OutputTooLarge`. teeVM sums `instructions` with its own counters, checks `committed`, signs stdout, and settles the ledger reservation as today. Any rejected call settles the full reservation and returns `GuestFailed`.

### Cycles

At `create_canister`, teeVM funds each program canister from its own cycle balance. That endowment covers creation, storage above the freezing threshold, and an execution reserve for one 40 billion instruction run.

On each `exec`, teeVM attaches cycles. Before `ic0.msg_reply`, the shim compares `ic0.canister_cycle_balance128` against its target reserve and accepts the deficit via `ic0.msg_cycles_accept128`. The IC refunds unaccepted cycles to teeVM. If `exec` traps or rejects, `ic0.msg_cycles_accept128` rolls back while the program canister still pays for the trapped call. teeVM then tops up the program canister with `deposit_cycles`.

## Trust boundary

Four rules govern access, confidentiality, and isolation:

- **Caller check blocks callers.** Controller status lets only teeVM install, reinstall, stop, and delete a program canister. On the IC, controller status does not block other principals from calling exported update methods. Because the transform replaces all guest exports, no other canister entry point exists. `canister_update exec` checks `ic0.msg_caller` against teeVM's embedded principal first and traps on any other caller. An empty `canister_inspect_message` that never calls `ic0.accept_message` rejects external ingress calls before consensus so strangers cannot drain cycles. Inter-canister calls bypass `canister_inspect_message`, so `exec` always enforces the caller check.
- **Same-subnet confidentiality.** Plaintext `stdin` and `random_seed` leave teeVM only in same-subnet inter-canister calls. Both canisters run inside the same confidential subnet's TEEs, so plaintext never crosses to another subnet, and committed memory between runs holds no private input.
- **Key and memory isolation.** Program canisters hold no keys. A guest escape cannot read `S`, `DK'`, `SS'`, the attestation key, or another program's memory. Inside a program canister, guest loads and stores cannot address Wasm globals, and the guest has no `ic0` imports to reach stable memory.
- **Controllers.** teeVM's controllers stay in the trust boundary because they control teeVM, and teeVM controls every program canister.

## Tradeoffs

Four operational constraints come with per-program canisters:

- **Shim updates.** teeVM does not keep raw guest Wasm in `MODULES`. Updating the WASI shim later requires redeploying programs. Storing the original guest Wasm in each program canister's stable memory would let teeVM re-transform and reinstall it instead.
- **Per-program cycle cost.** Each deployed `vk` allocates a canister and cycle reserve. `PRICES` does not buy cycles, so deploy fees may need adjustment once mainnet creation and storage costs are measured.
- **Physical memory high-water mark.** WebAssembly has no `memory.shrink`. After a run grows guest memory, later runs zero every allocated page so no prior data survives. Those pages stay allocated up to 64 MiB. Out-of-bounds accesses in those retained zeroed pages read zero instead of trapping, while WASI host calls still enforce `guest_pages`.
- **Code section limit.** The IC caps a canister Wasm code section at 12 MiB. A small shim leaves roughly 2 MiB of headroom above teeVM's 10 MiB `MAX_DECOMPRESSED_WASM_BYTES` guest limit.
