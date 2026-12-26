# Guest Wasm requirements and offline checking

teeVM runs WASI preview 1 (`wasm32-wasip1`) command modules inside per-program Internet Computer canisters. At `deploy` time, teeVM decompresses the module, validates its WebAssembly features, imports, and exports, and transforms it into a program canister module linked against the embedded WASI shim.

Use `teevm check --wasm <FILE>` (or the client-library `check_guest` / `checkGuest` helpers) to run that exact validation and canister-transform pipeline locally before paying a deploy fee.

## Supported WebAssembly features and proposals

The table below matches `wasm_features()` in [`clients/rust/teevm-core/src/guest/mod.rs`](../clients/rust/teevm-core/src/guest/mod.rs) (shared by `src/teevm`, the Rust clients, `teevm-wasi-p3`, and `teevm-cli`) alongside ICP's replica validator (`dfinity/ic` `rs/embedders/src/wasm_utils/validation.rs:1765-1784`).

| Proposal / `WasmFeatures` flag | teeVM `validate()` | ICP replica validator | Notes |
| --- | --- | --- | --- |
| WebAssembly 1.0 MVP (`FLOATS`, `MUTABLE_GLOBAL`) | Supported | Enabled | Standard core instructions and `f32`/`f64`. Mutable globals are reset on every `exec`. |
| `SATURATING_FLOAT_TO_INT` | Supported | Enabled | Non-trapping float-to-int conversions. |
| `SIGN_EXTENSION` | Supported | Enabled | Sign-extension integer ops. |
| `MULTI_VALUE` | Supported | Enabled | Multi-value blocks and function signatures. |
| `BULK_MEMORY` (`BULK_MEMORY_OPT`) | Supported (memory ops) | Enabled | `memory.copy`, `memory.fill`, `memory.init`, `data.drop`, and `elem.drop` are supported (with bounds guards and bitfield drop flags). `table.copy`, `table.init`, and `table.fill` are rejected by `transform_guest`. |
| `REFERENCE_TYPES` (`CALL_INDIRECT_OVERLONG`) | Supported (restricted) | Enabled | Fixed `funcref` tables and `call_indirect` are supported. `table.get`, `table.set`, `table.grow`, `table.size`, `table.fill`, `table.copy`, and `table.init` are rejected by `transform_guest`; `ref.func` cannot target shim/imported functions. |
| `TAIL_CALL` | Supported | Enabled | `return_call` and `return_call_indirect` are remapped and exit-checked. |
| `COMPACT_IMPORTS` (`0x7F` / `0x7E`) | Supported (rewritten) | Re-encoded before ICP | Accepted by `validate()` because `into_imports()` expands compact groups before every namespace, name, and signature check, and `transform_guest` re-encodes the canister module with standard single `ic0` imports before ICP sees it. |
| `EXTENDED_CONST` | Rejected | Disabled | Not in the `wasm_features()` allowlist; ICP's replica validator also disables `extended_const`. |
| `FUNCTION_REFERENCES` | Rejected | Disabled | Not in the `wasm_features()` allowlist; `br_on_null`, `br_on_non_null`, `call_ref`, and `return_call_ref` are also rejected explicitly by `transform_guest`, and ICP disables `function_references`. |
| `SIMD` (`v128`) | Rejected | Enabled | Not in the `wasm_features()` allowlist and SIMD memory ops are rejected by `transform_guest`, because teeVM inserts bounds checks around scalar memory instructions. |
| `MEMORY64` | Rejected | Enabled | Not in the `wasm_features()` allowlist; teeVM's WASI shim and memory guard require a single 32-bit linear memory. |
| `WIDE_ARITHMETIC` (`i64.add128`, etc.) | Rejected | Disabled | Not in the `wasm_features()` allowlist because ICP disables wide arithmetic (`wasm_wide_arithmetic(false)` in `dfinity/ic`). |
| `RELAXED_SIMD` | Rejected | Disabled | Not in the `wasm_features()` allowlist. |
| `MULTI_MEMORY` | Rejected | Disabled (validation) | Not in the `wasm_features()` allowlist; a guest may declare only one linear memory (memory 0). |
| `EXCEPTIONS` / `LEGACY_EXCEPTIONS` | Rejected | Disabled | Not in the `wasm_features()` allowlist; exception tags are rejected. |
| `GC` / `GC_TYPES` | Rejected | Disabled | Not in the `wasm_features()` allowlist (`externref`/`anyref` and GC types are rejected, and `into_iter_err_on_gc_types()` rejects GC type sections). |
| `THREADS` / `SHARED_EVERYTHING_THREADS` | Rejected | Disabled | Not in the `wasm_features()` allowlist; shared memories and shared globals are rejected. |
| `COMPONENT_MODEL` | Rejected | Disabled | Not in the `wasm_features()` allowlist; only core Wasm modules (`Encoding::Module`) are accepted, not components. |
| `CUSTOM_PAGE_SIZES` | Rejected | Disabled | Not in the `wasm_features()` allowlist; only standard 64 KiB Wasm pages are accepted. |
| All other `wasmparser` proposals (`MEMORY_CONTROL`, `STACK_SWITCHING`, `CUSTOM_DESCRIPTORS`, `ACQUIRE_RELEASE_ATOMICS`, `MULTIBYTE_ARRAY_ACCESS`, future additions) | Rejected | Disabled | `wasm_features()` is an explicit allowlist, so non-allowlisted proposals stay disabled by default. |

### Why `wasm_features()` uses an explicit allowlist

- **Allowlist matching ICP's supported subset:** `wasm_features()` enables only `FLOATS | MUTABLE_GLOBAL | SATURATING_FLOAT_TO_INT | SIGN_EXTENSION | MULTI_VALUE | BULK_MEMORY | REFERENCE_TYPES | TAIL_CALL | COMPACT_IMPORTS`. Proposals enabled by newer `wasmparser` defaults — including `FUNCTION_REFERENCES`, `EXTENDED_CONST`, and `WIDE_ARITHMETIC` — are rejected up front during `teevm check` and `deploy` instead of admitting unhandled instructions into the transformer or failing later during ICP canister installation.
- **`COMPACT_IMPORTS` (`0x7F` / `0x7E`):** Toolchains targeting newer Wasm binary encodings can emit compact import groups. teeVM accepts them safely because `wasmparser::ImportSectionReader::into_imports()` expands every group member before checking the `wasi_snapshot_preview1` namespace, function name, and signature, and `transform_guest` replaces the entire import section with standard single `ic0` imports before ICP ever receives the canister module.

## Required module shape

Every guest module must satisfy all of the following structural rules:

- **Core binary module:** Raw, RFC 1952 gzip-compressed (`1f 8b`), or XZ-compressed (`fd 37 7a 58 5a 00`, per-block decoder memory capped at 16 MiB, supporting `xz -6` 8 MiB dictionaries) Wasm whose decompressed bytes begin with `\0asm` and decode as `Encoding::Module` (WebAssembly components are rejected).
- **Entry point:** Exports a function named `_start` with signature `[] -> []`. An optional Wasm `start` section is supported (removed from the canister module and invoked by `exec` before `_start`).
- **Linear memory:** Declares and exports a single 32-bit, non-shared linear memory named `memory` with the default 64 KiB page size and `minimum <= maximum`. If the guest declares `minimum = 0`, the transform raises it to 1 page (64 KiB) so `exec` has scratch space on page 0 before guest init and after guest wipe.
- **Imports:** Function imports only, and only from module `"wasi_snapshot_preview1"`. Each imported function must appear in the preview 1 table below with the exact matching Wasm signature. Non-function imports (memories, tables, globals, tags) and imports from any other namespace (such as `"env"`) are rejected.
- **Tables and globals:** Tables must be fixed 32-bit non-shared `funcref` tables initialized with `ref.null` (no `table.get`, `table.set`, `table.grow`, `table.size`, `table.fill`, `table.copy`, or `table.init` instructions). Shared globals are rejected. `ref.func` may reference only guest-defined functions, never WASI imports or shim functions.
- **Exports:** All guest exports other than `_start` and `memory` are stripped during transformation. The resulting program canister exports only `canister_update exec` and `canister_inspect_message`.

## Numeric limits

All limits below are enforced directly in teeVM's validator, transformer, shim, and canister runtime:

| Resource | Limit | Source constant / check |
| --- | --- | --- |
| Decompressed guest Wasm | **10 MiB** (10,485,760 bytes) | `MAX_DECOMPRESSED_WASM_BYTES` (`src/teevm/src/lib.rs`) / `MAX_WASM_BYTES` (`clients/rust/teevm-core/src/wasm.rs`); XZ decoder memory capped at **16 MiB** (`MAX_XZ_MEMORY_KIB`) |
| ICP ingress message (deploy wire payload) | **2 MiB** (2,097,152 bytes); **2,093,056 bytes** Candid argument budget (4 KiB envelope reserve) | `MAX_INGRESS_BYTES` / `MAX_INGRESS_ARG_BYTES` (`clients/rust/teevm-core/src/deploy.rs`); use gzip (`--gzip`), xz (`--xz`), or `sign` for larger modules |
| Guest linear memory | **64 MiB** (67,108,864 bytes = **1,024** 64 KiB pages) | `GUEST_MEMORY_LIMIT` (`clients/rust/teevm-core/src/guest/mod.rs`); canister `wasm_memory_limit` adds 1 extra 64 KiB guard page for ChaCha20 |
| Guest `stdin` (private input) | **2 MiB** (2,097,152 bytes) | `STDIN_MAX` (`clients/rust/teevm-core/src/guest/shim.rs`) |
| Guest `stdout` (`committed` output) | **1 MiB** (1,048,576 bytes) | `GUEST_STDOUT_LIMIT` / `STDOUT_LIMIT` (`clients/rust/teevm-core/src/guest/mod.rs`, `shim.rs`, `client.rs`; leaves room under the 2 MiB IC `RESPONSE_LIMIT` for signatures) |
| Declared tables | **4** tables | `MAX_TABLES` (`clients/rust/teevm-core/src/guest/transform.rs`) |
| Entries per table | **65,536** entries (`initial` and `maximum`) | `MAX_TABLE_ENTRIES` (`clients/rust/teevm-core/src/guest/transform.rs`) |
| Total Wasm globals | **1,000** total (`guest_globals + 42 + ceil((data_segments + elem_segments) / 64) <= 1000`) | `Globals::FIXED = 42` (`shim.rs`) and global cap check (`transform.rs`) |
| Transformed canister code section | **12 MiB** (12,582,912 bytes) | `MAX_CODE_SECTION` (`clients/rust/teevm-core/src/guest/transform.rs`) |
| Per-run IC instruction budget | **40,000,000,000** (40 billion) instructions | `MAX_RUN_INSTRUCTIONS` / `MESSAGE_INSTRUCTION_LIMIT` (`src/teevm/src/api.rs`) |

## Supported `wasi_snapshot_preview1` imports

All 46 standard `wasi_snapshot_preview1` functions from `wasi_table()` in [`clients/rust/teevm-core/src/guest/shim.rs`](../clients/rust/teevm-core/src/guest/shim.rs) are accepted and linked by the shim:

| Function | Wasm signature | Runtime behavior |
| --- | --- | --- |
| `args_get` | `(i32, i32) -> (i32)` | Writes single argument `["guest"]` (`"guest\0"`). |
| `args_sizes_get` | `(i32, i32) -> (i32)` | Writes `argc = 1`, `argv_buf_size = 6`. |
| `environ_get` | `(i32, i32) -> (i32)` | No-op; returns `ESUCCESS` (`0`). |
| `environ_sizes_get` | `(i32, i32) -> (i32)` | Writes `count = 0`, `buf_size = 0`. |
| `clock_res_get` | `(i32, i32) -> (i32)` | Writes resolution `1` ns for clock IDs `0..=3`; otherwise `EINVAL` (`28`). |
| `clock_time_get` | `(i32, i64, i32) -> (i32)` | Writes deterministic timestamp `0` for clock IDs `0..=3`; otherwise `EINVAL` (`28`). |
| `fd_advise` | `(i32, i64, i64, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_allocate` | `(i32, i64, i64) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_close` | `(i32) -> (i32)` | Marks open fd `0`, `1`, or `2` closed; otherwise `EBADF` (`8`). |
| `fd_datasync` | `(i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_fdstat_get` | `(i32, i32) -> (i32)` | Reports character device (`filetype = 2`) for open fds `0..=2` (`fd_read` right on `0`, `fd_write` right on `1..=2`); otherwise `EBADF` (`8`). |
| `fd_fdstat_set_flags` | `(i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_fdstat_set_rights` | `(i32, i64, i64) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_filestat_get` | `(i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_filestat_set_size` | `(i32, i64) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_filestat_set_times` | `(i32, i64, i64, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_pread` | `(i32, i32, i32, i64, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_prestat_get` | `(i32, i32) -> (i32)` | Returns `EBADF` (`8`) (no preopened directories). |
| `fd_prestat_dir_name` | `(i32, i32, i32) -> (i32)` | Returns `EBADF` (`8`). |
| `fd_pwrite` | `(i32, i32, i32, i64, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_read` | `(i32, i32, i32, i32) -> (i32)` | Reads staged private `stdin` on open fd `0`; `EBADF` (`8`) on other fds. |
| `fd_readdir` | `(i32, i32, i32, i64, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_renumber` | `(i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_seek` | `(i32, i64, i32, i32) -> (i32)` | Returns `ESPIPE` (`70`) on open fds `0..=2`; `EBADF` (`8`) otherwise. |
| `fd_sync` | `(i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `fd_tell` | `(i32, i32) -> (i32)` | Returns `ESPIPE` (`70`) on open fds `0..=2`; `EBADF` (`8`) otherwise. |
| `fd_write` | `(i32, i32, i32, i32) -> (i32)` | Appends to committed `stdout` (up to 1 MiB, returning `EFBIG` (`22`) and unwinding on overflow) on open fd `1`; discards bytes on open fd `2` (`stderr`); `EBADF` (`8`) on other fds. |
| `path_create_directory` | `(i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_filestat_get` | `(i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_filestat_set_times` | `(i32, i32, i32, i32, i64, i64, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_link` | `(i32, i32, i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_open` | `(i32, i32, i32, i32, i32, i64, i64, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_readlink` | `(i32, i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_remove_directory` | `(i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_rename` | `(i32, i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_symlink` | `(i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `path_unlink_file` | `(i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `poll_oneoff` | `(i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `proc_exit` | `(i32) -> ()` | Records exit code, marks run exited, and unwinds back to `exec`. |
| `proc_raise` | `(i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `sched_yield` | `() -> (i32)` | No-op; returns `ESUCCESS` (`0`). |
| `random_get` | `(i32, i32) -> (i32)` | Fills guest memory from the per-run ChaCha20 RNG seeded by teeVM. |
| `sock_accept` | `(i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `sock_recv` | `(i32, i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `sock_send` | `(i32, i32, i32, i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |
| `sock_shutdown` | `(i32, i32) -> (i32)` | Stub: returns `ENOSYS` (`52`). |

## Checking a guest offline

### CLI (`teevm check`)

`teevm check --wasm <FILE>` runs completely offline with no network call and no `--identity`. It accepts raw, gzipped, or xz-compressed Wasm, enforces the 10 MiB decompressed limit (and 16 MiB XZ decoder memory cap), validates the module, and runs `transform_guest` with dummy canister id `aaaaa-aa`:

```bash
# Check a raw, gzipped, or xz-compressed guest Wasm module
teevm check --wasm guest.wasm
teevm check --wasm guest.wasm.gz
teevm check --wasm guest.wasm.xz
```

On success, it exits `0` and prints a script-friendly summary:

```text
ok
vk <64-hex-immutable-vk>
decompressed-bytes 42180
transformed-bytes 58912
initial-pages 17
```

On failure, it prints the validation or transformation error to `stderr` and exits non-zero. Pair it with `deploy` (or `sign`) in build scripts and CI so invalid modules fail before spending deploy credits:

```bash
teevm check --wasm target/wasm32-wasip1/release/my_guest.wasm
teevm --identity alice deploy --wasm target/wasm32-wasip1/release/my_guest.wasm --gzip
```

### Rust (`teevm-core` / `teevm-client`)

Enable the opt-in `check-guest` feature (off by default so verify-only and standard client builds do not pull in `wasmparser` or `wasm-encoder`):

```toml
# With teevm-core (also works with default-features = false):
teevm-core = { version = "0.4.0", features = ["check-guest"] }

# Or re-exported through teevm-client:
teevm-client = { version = "0.4.0", features = ["check-guest"] }
```

```rust
use teevm_core::check_guest; // or teevm_client::check_guest

let wasm = std::fs::read("guest.wasm")?;
let info = check_guest(&wasm)?;
println!(
    "vk={} decompressed={} transformed={} initial_pages={}",
    info.vk, info.decompressed_bytes, info.transformed_bytes, info.initial_pages
);
```

### JavaScript / TypeScript (`clients/wasi-p3`)

The full (`prove`) WASI 0.3 component exports `checkGuest` synchronously with no open session required (the verify-only component omits it to stay minimal):

```ts
import { api } from "./dist/teevm.js";

const info = api.checkGuest(wasmBytes);
console.log(info.vk, info.decompressedBytes, info.transformedBytes, info.initialPages);
```

## Scope and trust note

`teevm check` and `check_guest` run the exact same guest validation and program-canister transformation pipeline compiled into this version of teeVM against the built-in validator (using dummy canister id `aaaaa-aa`). They do **not** execute the guest program, check mainnet credit balances or cycle reserves, verify ICP ingress size limits (use `teevm sign` for ingress budget checks), or predict future ICP replica validator changes.
