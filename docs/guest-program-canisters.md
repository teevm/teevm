# Guest program canisters

Deployed programs run in dedicated canisters on teeVM's confidential subnet. Each program canister has one job: it runs its guest program when teeVM calls it. The Candid interface in `src/teevm/teevm.did` stays identical.

## What stays in teeVM

Clients call only teeVM. Everything outside guest execution stays in teeVM:

- **Public API.** Every method, type, and error variant in `src/teevm/teevm.did` stays unchanged. Only `deploy` and `run` talk to program canisters.
- **Keys and cryptography.** `S`, `DK'`, the attestation key, and per-VK `SS'` stay in teeVM. HPKE decryption, guest random seed derivation, `raw_rand`, stdout signing, and `public_keys` attestation stay in teeVM too. A program canister holds no keys and never calls vetKD.
- **Billing.** teeVM alone calls `charge` and `settle` on the ledger. Program canisters are not authorized chargers.
- **Registry and developer-signed updates.** `MODULES` keeps `STABLE_FORMAT_VERSION` at 1, so live teeVM stays upgrade-only with no migration or reinstall. Existing records without a canister stay readable for `public_keys`, `module_metadata`, and `deploy`, and `run` rejects them without auto-migrating until they are redeployed. A canister-backed record stores the program canister principal instead of raw guest Wasm. Updatable canister records also store the 32-byte `BLAKE3` `code_hash` for `previous_hash` checks.

## Mechanism

### Deploy and update

`deploy` is idempotent. Redeploying the exact same bits, including `vk`, binary, and every stored `signed` field, produces the same external result. The caller notices nothing. The `vk`, API results, and errors stay identical, and any canister creation is internal.

This exact-bits check sits before replacement checks on an existing `vk`. Pre-charge checks accept matching `signed` fields. After charging and validation, teeVM takes the in-memory per-VK guard, re-reads `MODULES`, and re-checks exact-bits equality before creating or installing anything. That prevents a racing idempotent deploy from rolling back a newer version or creating a duplicate canister. If the bits match and `canister_status` shows the stored canister still exists, `deploy` returns `vk`. If no canister is stored yet, or the IC has deleted the stored canister, teeVM transforms the guest, creates and installs a fresh one, and updates `MODULES` with `vk`, `sealed_signing_seed`, and metadata unchanged. A deleted canister is replaced by a new principal. The caller notices nothing. Any request with different bits falls through to the existing replacement checks and errors.

For a new `vk`, immutable or first updatable, teeVM transforms the guest and derives `SS'` first. teeVM then takes the per-VK guard, confirms `vk` is still absent in `MODULES`, and calls `create_canister` on `aaaaa-aa`. If another deploy populated `vk` first, teeVM applies the existing-`vk` check instead of creating a canister. Because `create_canister` takes no subnet parameter, the IC places the program canister on teeVM's confidential subnet with teeVM as sole controller. teeVM installs the gzipped transformed module with `install_code`, or `upload_chunk` and `install_chunked_code` when larger than one message, then writes `MODULES`.

If install fails, teeVM calls `stop_canister` and `delete_canister` on the new canister and leaves `MODULES` unchanged. The same cleanup runs when the post-install top-up fails. Both `deploy_base` and the per-byte fee stay in the reservation until `install` succeeds, so platform-side create, install, reinstall, or vetKD failures settle the full reservation with `used` at 0. On a failed reinstall, the previous deployment stays in place. Caller-caused rejections (corrupt or oversized gzip, invalid Wasm, a mismatched `vk`, or a signature that does not verify) stay charged. A trap in the gap before `settle` can leave the reservation open. A trap between `create_canister` committing and `MODULES` committing can leave an unreferenced canister controlled by teeVM.

For a developer-signed replacement on an existing updatable `vk`, teeVM takes the per-VK guard, re-reads `MODULES`, verifies `version` and `previous_hash`, and transforms the new guest. If the record has a canister that still exists, teeVM installs with mode `reinstall` and keeps that principal. If the record has no canister, or the IC deleted the stored one, teeVM creates and installs a fresh canister and stores the new principal. If a `reinstall` call rejects with `SysUnknown`, teeVM checks `canister_status` under the guard against the SHA-256 of the transformed module bytes. If `module_hash` matches, teeVM updates `MODULES`. Otherwise teeVM retries `reinstall` idempotently under the guard. Because a program canister holds no keys or durable state, `MODULES` updates while keeping `vk` and `sealed_signing_seed`.

### Wasm transform and WASI shim

An IC canister declares at most one Wasm memory and imports only `ic0` functions. The transform links the guest with a generated WASI shim and a small ChaCha20 Wasm module compiled once and embedded in teeVM. See [`docs/guest-wasm.md`](guest-wasm.md) for the supported Wasm feature matrix, numeric limits, full `wasi_snapshot_preview1` import table, and offline `teevm check` usage.

The transform makes eight edits to the guest module:

- Replaces the guest export section so the canister exports only `canister_update exec` and `canister_inspect_message`.
- Prepends `ic0` imports and replaces all 46 `wasi_snapshot_preview1` imports with shim calls. Remaps guest function indices across `call`, `return_call`, `ref.func`, `elem` segments, and the original `start` reference.
- Strips `icp:` custom sections and removes any Wasm `start` section. If a guest had a `start` function, `exec` calls it before `_start`.
- Keeps shim functions out of the guest function table so `call_indirect` cannot jump into shim or `ic0` code.
- Rejects `table.grow` and caps declared table count and sizes so indirect tables stay fixed-size like Rust and C WASI outputs.
- Rewrites guest `memory.size` to read logical `guest_pages` inline and rewrites `memory.grow` to a shim function that tracks `guest_pages`, `guest_bytes`, and scalar bounds limits up to `GUEST_MEMORY_LIMIT`, which is 64 MiB.
- Sets minimum linear memory to at least one 64 KiB page. `exec` uses page 0 as scratch before guest init and after guest wipe.
- Converts active data segments to passive segments for per-run restore. Element segments stay active, because the replica rejects `table.init`, `table.set`, and `table.fill`. Tables are initialized when the module is installed and are not rewritten per run. Packs per-run dropped flags as bitfields in `i64` globals to stay within the IC limit of 1,000 globals. Checks those flags on guest `data.drop`, `elem.drop`, and `memory.init`. A dropped data segment is empty, so `memory.init` with source offset 0 and length 0 does not trap when the destination is inside the guest memory.

The IC has no WebAssembly exception handling, and any trap discards `ic0.msg_reply`. Neither `proc_exit` nor `STDOUT_LIMIT` overflow can trap without losing the reply and instruction counter. Reachability for `proc_exit` and `fd_write` covers direct calls, `call_indirect` sites with matching signatures, and tail calls. The transform inserts an exit-flag check after every reachable non-tail call site so each frame returns dummy zero values until control reaches the shim. Between a guest `start` function and `_start`, `exec` checks `exited` and skips `_start` if already set. Once `exited` is set, shim `fd_write` and `proc_exit` return as no-ops. Real traps such as out-of-bounds access, division by zero, and `unreachable` still trap and reject the call.

Wasm globals hold fixed shim state: `exit_code`, `exited`, `stdout_len`, `stdout_overflow`, `guest_pages`, `stdin_offset`, stdio close flags, and the ChaCha20 key and byte counter. `random_get` calls a Wasm build of the `chacha20` crate, the same generator as `teevm_hedge::ZeroizingChaCha20`. Stable memory stages `stdin` and `stdout` (all drop bitfields live in `i64` globals within the 1,000-global cap). The ChaCha20 scratch page sits one Wasm page above the 64 MiB guest cap.

### Run and state reset

`run` calls `canister_update exec` on the module's program canister with `Call::unbounded_wait`. The request carries raw `random_seed` and `stdin`. Pre-existing records without a program canister are rejected with `InvalidModule` before charging and are not auto-migrated; redeploying them attaches a program canister.

`exec` is a `canister_update`, not a `canister_query`. An update gets the 40 billion instruction limit of `MAX_RUN_INSTRUCTIONS` and always runs in consensus. Even a replicated `canister_query` stops at 5 billion instructions.

Same-subnet calls stay in the subnet's internal queues and do not cross to another subnet. There is no inter-subnet network traffic. Each run is still an ordinary inter-canister call across the IC message boundary, with no shared memory or zero-call execution path.

Each `exec` call runs seven steps in order:

1. Check `ic0.msg_caller` against teeVM's principal and trap on any mismatch.
2. Reset shim control globals and drop bitfields, seed ChaCha20 globals and stage `stdin` in stable memory from `ic0.msg_arg_data`, then zero scratch page 0.
3. Initialize guest memory from passive data segments, mark those segments dropped, and reset mutable guest globals. Tables keep the active element segments from installation.
4. Run the guest `start` function if present, check `exited`, then call `_start`. `fd_read` and `fd_write` transfer directly between validated guest pointers and stable memory up to `STDOUT_LIMIT`, which is 1 MiB.
5. Zero all allocated linear memory with `memory.fill`, reset mutable guest globals, and wipe `stdin` and ChaCha20 globals. Tables stay as the active element segments installed with the module. The transform rejects `table.get`, `table.set`, `table.fill`, `table.copy`, `table.init`, and `table.grow`, so a guest cannot read or write table slots.
6. Append the output tag and stream `stdout` from stable memory with `ic0.msg_reply_data_append`, wipe all `stdout` bytes, and reset remaining shim globals and drop flags.
7. Accept the cycles this call consumed plus a one-eighth margin, read `ic0.performance_counter(0)`, append `instructions`, zero scratch page 0, and call `ic0.msg_reply`.

A `canister_update` commits Wasm state on reply. Steps 5 through 7 leave committed state free of private input and dirty guest state. On a guest trap or instruction-limit abort, the IC rolls back the message to that clean committed state.

`exec` replies with raw bytes carrying `instructions` and the `GuestOutput` outcome: `Stdout`, `Exit`, or `OutputTooLarge`. teeVM checks `committed`, signs stdout, and settles the ledger reservation against `instructions` (guest instructions only, excluding teeVM's own host work). On a guest trap, instruction-limit abort, or `SysUnknown` reject, teeVM infers burned guest instructions from the program canister's cycle drop under the per-canister guard, replenishes the spent cycles, settles `prices.run(inferred).min(reserved)` (falling back to `prices.run(MAX_RUN_INSTRUCTIONS).min(reserved)` if `canister_status` fails), and returns `GuestFailed`. On a frozen or out-of-cycles (`SysTransient`) rejection where the guest never ran, teeVM settles `used` to 0 instead of charging the cap and returns `GuestFailed`.

### Cycles

At `create_canister`, teeVM sets `freezing_threshold` to 60 seconds because teeVM is sole controller and manages every program canister's balance. The subnet rejects `install_code` and `install_chunked_code` unless the balance covers the install prepayment and still leaves that many seconds of idle burn. The creation deposit is the freezing reserve plus the greater of two amounts. One amount is a 3-month idle horizon, 92 days, which is the longest span of three consecutive calendar months. The other is the `install_code` prepayment plus a margin of one eighth of the reserve. `install_code` and `install_chunked_code` reserve cycles for up to 300 billion instructions on the program canister and refund what the install does not use. When the gzipped module exceeds one message and uses `upload_chunk`, the pre-install deposit also adds the per-chunk `upload_chunk` fee (`200_000_000` cycles per chunk, scaled by `node_count / 7`) and 1 MiB per chunk of temporary chunk-store memory to the freezing reserve. Right after `upload_chunk` completes and before `install_chunked_code`, teeVM reads `canister_status` and tops up any liquid shortfall so `install_chunked_code` still sees the full prepayment and reserve; after `install_chunked_code` succeeds, teeVM calls `clear_chunk_store` on a best-effort basis to release the chunk-store memory. A later reinstall tops the balance back up to that same pre-install deposit when idle burn has spent it down. After install, teeVM reads `idle_cycles_burned_per_day` from `canister_status` and deposits enough that the liquid balance covers the freezing reserve plus the greater of that daily burn times 92 and a formula for the same horizon. The formula uses the published per-second base fee and per-byte memory fee, scaled by `node_count / 7` for a confidential subnet, over the installed module, the initial linear memory, and the stable staging region the first `exec` allocates. The measured burn is the subnet's idle base fee plus the memory cost of this program canister. Taking the greater of the two covers that staging region before it exists.

On each `exec`, teeVM attaches enough cycles for one `MAX_RUN_INSTRUCTIONS` run plus the margin below. Before `ic0.msg_reply`, the shim reads `ic0.canister_cycle_balance128` at the start and end of the call and accepts the decrease plus one eighth of that decrease via `ic0.msg_cycles_accept128`. The IC charges the rest of the message when the call ends, so that in-call decrease can be zero. After a successful call, teeVM reads the cycle balance again and deposits the decrease, capped at the cost of that call's instruction count, plus one eighth. A successful run therefore leaves the program canister with more cycles than it started with, instead of clamping the balance to a fixed reserve.

On a guest trap, instruction-limit abort, or `SysUnknown` rejection, teeVM also reads `canister_status` under the per-canister guard, infers burned guest instructions from the cycle delta, and deposits the spent cycles (capped at one run) plus one eighth so repeated traps cannot drain the program canister. teeVM does not deposit cycles to replace cycles an unauthorized caller burned. A `SysTransient` rejection means the guest never ran. teeVM then drops the guard, reads `canister_status` under a per-canister guard, and deposits at most the gap up to the cycle cost of one run. A deleted canister receives nothing on that path.

A program left unused until the IC freezes it and deletes the canister is expected. The next idempotent deploy of the same bits, or the next developer-signed replacement, creates a fresh canister as described above.

## Trust boundary

Four rules govern access, confidentiality, and isolation:

- **Caller check blocks callers.** Controller status lets only teeVM install, reinstall, stop, and delete a program canister. Controller status does not block other principals from calling exported update methods. Because the transform replaces all guest exports, no other canister entry point exists. `canister_update exec` checks `ic0.msg_caller` against teeVM's embedded principal first and traps on any other caller. An empty `canister_inspect_message` that never calls `ic0.accept_message` rejects external ingress calls before consensus. Inter-canister calls bypass `canister_inspect_message`, so `exec` always enforces the caller check. Each unauthorized inter-canister call that traps still bills the program canister the IC update base fee. That base-fee spam is a residual cycle-drain risk. teeVM does not refill it. The low `freezing_threshold`, the 3-month idle deposit, and the one-run cap on `SysTransient` top-ups bound how far the balance can be driven and how much one recovery can add.
- **Same-subnet confidentiality.** Plaintext `stdin` and `random_seed` leave teeVM only in same-subnet inter-canister calls inside the confidential subnet's TEEs. Plaintext never crosses to another subnet, and committed memory between runs holds no private input.
- **Key and memory isolation.** Program canisters hold no keys. A guest escape cannot read `S`, `DK'`, `SS'`, the attestation key, or another program's memory. Guest loads and stores cannot address Wasm globals, and the guest has no `ic0` imports to reach stable memory.
- **Controllers.** teeVM's controllers stay in the trust boundary because they control teeVM, and teeVM controls every program canister.

## Tradeoffs

Four operational constraints come with per-program canisters:

- **Shim updates.** teeVM does not keep raw guest Wasm in `MODULES`. Updating the WASI shim later requires redeploying programs unless each program canister stores the original guest Wasm in stable memory.
- **Per-program cycle cost.** Each deployed `vk` allocates a canister and the opening cycle deposit above, and each successful run adds a one-eighth margin. `PRICES` does not buy cycles, so deploy fees may need adjustment once mainnet costs are measured.
- **Physical memory high-water mark and peak-memory side channel.** WebAssembly has no `memory.shrink`. After a run grows guest memory, later runs zero every allocated page, and those pages stay allocated up to 64 MiB. Loads, stores, `memory.init`, `memory.fill`, and `memory.copy` whose range passes the logical `guest_pages` trap, so a later caller cannot read or write a retained page and cannot use those instructions to measure the prior peak. WASI calls enforce the same limit. One physical page above `guest_pages` is scratch for the ChaCha20 generator compiled from the `chacha20` crate. The shim wipes that page before `random_get` returns. The Wasm memory maximum and the canister `wasm_memory_limit` are both one page past the 64 MiB guest cap, so that scratch page can be allocated and is never part of the guest. Because `exec` zeroes every allocated page and bills `ic0.performance_counter(0)`, a later caller on the same `vk` can still infer prior peak allocation from the wipe's instruction count. One large run also leaves a permanent per-run wipe cost. Reinstalling the program canister above a memory threshold is a future option that is not part of this design.
- **Code section limit.** The IC caps a canister Wasm code section at 12 MiB. A small shim leaves roughly 2 MiB of headroom above teeVM's 10 MiB `MAX_DECOMPRESSED_WASM_BYTES` guest limit.
