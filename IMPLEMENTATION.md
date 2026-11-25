# teeVM implementation notes

These notes record the decisions you cannot read off the code. For the overall shape, see
[DESIGN.md](DESIGN.md).

## Keys from vetKD

vetKD gives a canister a deterministic secret (a "vetKey") per `(canister, context, input)`. It
does not produce ECDSA, BIP-340, Ed25519, or Falcon keys. teeVM uses the smallest construction
that works for all four algorithms: take vetKey material, then derive the algorithm's key pair from
it.

| Key | vetKD context | vetKD input | vetKey → 32 bytes |
| --- | --- | --- | --- |
| Canister decryption key | `teevm:decryption-key` | `v0` | `derive_symmetric_key("teevm/v0/decryption-key")` |
| Signing seed per module and algorithm | `teevm:signing-key` | `v0/<VK hex>/<algorithm>` | `derive_symmetric_key("teevm/v0/signing-seed")` |

`<algorithm>` is the `SignatureAlgorithm` variant name in lowercase, with `-` for `_`:

| `SignatureAlgorithm` | `<algorithm>` |
| --- | --- |
| `Ecdsa_Secp256k1` | `ecdsa-secp256k1` |
| `Schnorr_Secp256k1` | `schnorr-secp256k1` |
| `Ed25519` | `ed25519` |
| `Falcon_1024` | `falcon-1024` |

The path is bound into the key and into its sealed secret, so renaming a variant changes that
algorithm's keys for every module.

Each 32-byte signing seed becomes a key pair:

- **ECDSA and Schnorr (BIP-340):** the seed, read big-endian, is the secp256k1 secret scalar. If it is zero
  or at least the group order (probability about 2⁻¹²⁸), it is rehashed as
  BLAKE3-KDF(`"teevm/v0/secp256k1-scalar"`, scalar) until valid. BLAKE3-KDF(context, key material)
  is BLAKE3's `derive_key` mode. The two algorithms use different paths, so they get different
  scalars.
- **Ed25519:** the seed is the RFC 8032 secret key.
- **Falcon-1024:** fn-dsa key generation, with a ChaCha20 RNG seeded by the seed.

The canister decrypts vetKeys itself. The transport key is seeded from `raw_rand`, and the result
is checked against `vetkd_public_key` (`decrypt_and_verify`). The subnet's replicas know
`raw_rand`'s output, so transport encryption protects nothing beyond the subnet. **Every secret in
teeVM is confidential only if the subnet's TEEs are.**

ICP's threshold signing APIs could sign ECDSA, BIP-340, and Ed25519 without the canister ever
holding a secret. They cannot sign Falcon, though, and the spec asks for one construction across
all four algorithms. Switching an algorithm to threshold signing later would change its public
keys.

### When keys are fetched

`init` cannot make inter-canister calls, so `init` and `post_upgrade` schedule a zero-delay timer
that fetches the decryption key. A call that arrives before the timer runs starts the fetch
itself. A call that arrives while a fetch is in flight gets `NotReady` and should retry. A failed
fetch resets the state, so the next call retries it. The key lives in a `thread_local` and is
zeroized on drop.

`deploy` derives a signing key for every algorithm before it returns. Two concurrent deploys of a
new module may both derive those keys. Derivation is deterministic, so they get the same keys, and
the first write wins. `run` signs with the stored key and does not derive one.

An older canister stored a slot only when `run` first asked for that algorithm, so a module can
upgrade with empty slots. `post_upgrade` schedules a timer that reads one module at a time,
derives any missing keys, records that module's VK in stable memory, and then schedules the next
module. A stored key is left unchanged. If a fetch fails, the next attempt waits, doubling from
one second up to 64 seconds. Until the pass finishes, `run` and `public_key` return `NotReady`
for an empty slot.

The vetKD key name (`test_key_1` locally and in tests, `key_1` on mainnet) is fixed at install.
`post_upgrade` accepts no argument or the same one, because `icp` re-sends `init_args` on upgrade.
It rejects a different name, which would make every stored signing key impossible to decrypt.

## Encryption

**Private input.** HPKE (RFC 9180) base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and
ChaCha20-Poly1305. The input key pair is `DeriveKeyPair(BLAKE3-KDF("teevm/v0/prepare", decryption
key ‖ VK ‖ nonce))`, and the HPKE `info` is `"teevm/v0/private-input" ‖ VK ‖ nonce`.
A ciphertext therefore opens only in a run for the same VK and nonce. The wire format is the
32-byte encapsulated key followed by the ciphertext. Rust clients can call
`teevm::envelope::seal`.

**Signing keys at rest.** AES-256-GCM-SIV under `BLAKE3-KDF("teevm/v0/at-rest", decryption key)`.
The nonce is the first 12 bytes of SHA-256(path), and the path is the associated data. A
deterministic nonce is safe here: each path only ever seals one fixed secret, and GCM-SIV resists
nonce reuse. Binding to the path stops a stored key from being moved to another module or
algorithm. Earlier canisters derived the at-rest key with HKDF-SHA256. After an upgrade from one,
the upgrade timer re-derives every stored key that no longer unseals from vetKD and reseals it,
which costs one vetKD call per stored key. The key pair stays the same, and a slot never takes a
different public key. Until then, `run` returns `NotReady` for that key.

## Deterministic signing

Every replica must return identical bytes. Signing therefore never draws fresh randomness, and the
`getrandom` backend is wired to always fail, so accidental use of OS randomness is an error and
cannot silently diverge.

| Algorithm | What is signed | Encoding |
| --- | --- | --- |
| `Ecdsa_Secp256k1` | SHA-256(stdout), RFC 6979 nonce, low-S | public key SEC1 compressed; signature `r ‖ s` |
| `Schnorr_Secp256k1` (BIP-340) | stdout (any length), auxiliary randomness = 32 zero bytes | x-only key; 64-byte signature |
| `Ed25519` | stdout (RFC 8032, pure) | 32-byte key; 64-byte signature |
| `Falcon_1024` | stdout, raw, empty FN-DSA context | 1793-byte key; 1280-byte signature |

BIP-340 permits fixed auxiliary randomness, and the nonce still depends on the key and the message.
stdout is the BIP-340 message, unhashed. Verifiers that only accept 32-byte messages work when
stdout is 32 bytes, as with the SHA-256 example.
Falcon signing consumes randomness. teeVM seeds it with
BLAKE3-KDF(`"teevm/v0/falcon-1024/signing-rng"`, secret key ‖ message), so it differs per message
and matches on every replica.

Falcon signing also uses floating point. fn-dsa uses hardware `f64` on x86_64 and aarch64 and
integer emulation on wasm32. Keys and signatures for the same seed were checked to be
byte-identical on x86_64 and on wasm32 (run under wasmtime). The tests `key_derivation_is_stable`
and `signing_is_deterministic` pin those values.

## Guest runtime

**Validation.** Wasmi validates the module, with multi-memory and custom page sizes turned off and
memory64 and SIMD not compiled in. teeVM then checks that:

- every import comes from `wasi_snapshot_preview1`,
- every import is a function in the 46-function preview 1 table, with the exact signature, and
- the module exports `_start: [] -> []` and `memory`.

The linker defines all 46 functions, so any accepted module also links.

**Host behavior.** WASI calls behave as follows:

- **Arguments:** `argv[0]` is `guest`. `argv[1]` is the public input hex, when given.
- **Environment:** always empty.
- **stdin:** the private input.
- **stdout:** collected as the committed output, up to 1 MiB, which leaves room under the 2 MiB
  response limit. Larger output fails with `OutputTooLarge`.
- **stderr:** accepted and discarded.
- **Clocks:** all four preview 1 clocks (realtime, monotonic, process CPU time, and thread CPU
  time) read 0 and never advance, and `clock_res_get` reports 1 ns. The guest never sees
  wall-clock or IC time, so a run depends only on the module and its inputs. `poll_oneoff` returns
  `ENOSYS`, so a guest cannot sleep or wait on a clock.
- **`random_get`:** ChaCha20 seeded from `BLAKE3-KDF("teevm/v0/guest-random", decryption key ‖ VK
  ‖ inputs)`. Here `inputs` is the length-prefixed private input, then a presence byte and the
  public input string. The prepare nonce is not an input. Callers cannot predict the stream.
  Every replica draws the same bytes, and so does any rerun of the same module on the same
  private and public inputs, including one that uses a different nonce. A caller who copies
  someone else's VK but sends different input draws different bytes, so they cannot replay the
  victim's pad.
- **Preopens:** `fd_prestat_get` returns `EBADF`, which is how wasi-libc learns that there are none.
- **Closing:** `fd_close` on stdio succeeds once. After that, every operation on that descriptor,
  including a second close, returns `EBADF`.
- **Seeking:** `fd_seek` and `fd_tell` on open stdio return `ESPIPE`.
- **`proc_exit`:** exit code 0 succeeds, and any other code fails the run.
- **Everything else** returns `ENOSYS`.

**Wasmi configuration.** These settings matter here:

- `portable-dispatch` and `indirect-dispatch` together select Wasmi's switch-loop, the dispatcher
  Wasmi 1.0 used. Execution is a loop that matches on opcodes.
- `prefer-btree-collections` keeps Wasmi on btree maps.
- `deterministic` canonicalizes NaNs, so guest floats behave the same everywhere.
- Lazy translation compiles only the functions that actually run. Wasmi charges fuel for it.

Guests are limited to 64 MiB of memory, one instance, and one memory.

**Fuel.** A run gets the fuel it declares and pays for, in whole millions, up to 300 million
units. Wasmi charges a flat amount per instruction,
plus a per-byte amount for copies, and Wasmi 2 has no API for pricing individual opcodes. What a
unit of fuel costs in IC instructions therefore depends on what the guest does. Measured on PocketIC
16.1.0 with `ic0.performance_counter`:

| Workload | IC instructions per unit of fuel |
| --- | --- |
| tight branch loop | 26.5 |
| SHA-256 guest | 18.5 |
| k256 signature verification | 17.5 |
| Ed25519 signature verification | 14.7 |
| loop of `call_indirect` with no arguments | 110.6 |
| loop of 1-byte `memory.copy` | 88.5 |
| loop of `call_indirect` with one argument | 88 |
| loop calling a function with 32 locals | 87 |
| loop of `call` with no arguments | 72.5 |
| loop of 1-byte `memory.fill` | 65 |

The budget comes from the worst case: 110.6 × 300 million is 33.2 billion instructions. Decrypting
the input and signing add about 40 million instructions with no input and about 220 million with a
1.5 MB input, which leaves about 15% of the 40 billion instructions a message may use. Ordinary
guests, at 15–27 instructions per unit, get 4.5–8 billion instructions of work.

A plain host call costs 0.5k–1.6k IC instructions, `random_get` about 80 per byte, and copying the
arguments about 1.4 per byte. Host functions therefore pay fuel too:

- 64 per call,
- 8 per iovec,
- 4 per random byte, and
- 1 per byte that `args_get` copies.

That keeps host work at or under 24 instructions per unit of fuel. Copies from stdin and into
stdout pay nothing extra, because those streams' total size bounds them. A guest that runs out fails
cleanly with `GuestFailed("ran out of fuel")`. If the platform limit is ever hit first, the call is
rejected and no state changes, but the canister still pays for the 40 billion instructions.

A larger budget needs resumable execution: about 300 million units per message, resumed across
messages up to 1–2 billion in total. Runs are now paid by the fuel they declare, which that needs,
but resumable execution is not built.

## Storage

The `ic-stable-structures` memory manager holds these structures:

- **Memory 0** is a `StableBTreeMap<[u8; 32], DeployedModule>`.
- **Memory 1** is a `Cell<Config>`.
- **Memory 2** is a `Cell<BackfillCursor>`, how far the upgrade backfill has read.
- **Memory 3** is a `StableBTreeMap<[u8; 32], Lease>`, the expiry of each module.
- **Memory 4** is a `StableBTreeMap<[u8; 40], ()>`: the expiry, big-endian, then the VK. The
  sweep reads it in order.
- **Memory 5** is a `StableBTreeMap<[u8; 32], PaymentRecord>`, consumed payments by ID.
- **Memory 6** is a `StableBTreeMap<[u8; 40], ()>`: when each payment was consumed, then its ID.

Values are CBOR (ciborium with serde) in externally tagged form:
`{"V0": {"wasm": <bytes>, "signing_keys": {"ed25519": {"public_key": <bytes>, "sealed_secret":
<bytes>}, …}}}`. Binary fields are CBOR byte strings. Missing key slots decode as empty, so adding
slots stays compatible. Deploying an existing VK keeps the stored entry and its keys.

## Payment and leases

[docs/design/x402-billing.md](docs/design/x402-billing.md) has the design. These details follow
from it:

- **One message charges and applies.** A paid method consumes its payment ID after its last
  `await`, in the same synchronous code that applies its effects. Two calls with one payment
  cannot both pass, and a trap rolls back the charge with everything else. `run` checks the ID
  before starting the guest and records it after, so the guest never runs for a payment another
  request already used.
- **Deletion is a function of time.** A module counts as deleted from 30 days after expiry,
  whether or not the sweep has removed it. The sweep runs on an hourly `set_timer_interval` and
  removes 8 modules per batch, since removing one decodes its Wasm. After a long gap between
  rounds, as when a test moves the clock by days, that timer runs at most five overdue sweeps,
  logs "too many concurrent calls for single timer", and skips to the next hour.
  `set_timer_interval_serial` replays every missed hour instead, up to 250 calls at once, which
  also holds back the canister's other timers.
- **Leases for older modules.** A module stored before leases existed gets 100 days when the
  upgrade backfill reaches it, and reads as `NotReady` until then.

## Candid

`prepare` returns the encryption key even when no module is stored under the VK, with
`expires_at = null`, so a client can encrypt before deploying. Each paid method takes a `Payment`
as its second argument. A unit test fails if `teevm.did` drifts from the code.

## Platform limits

- **Confidential subnet required.** vetKeys are decrypted in canister memory, and the transport key
  comes from `raw_rand`. On an ordinary subnet, node operators can read private inputs and signing
  keys.
- **vetKD key types.** vetKD emits only BLS12-381 vetKeys. The ECDSA, BIP-340, Ed25519, and
  Falcon keys are derived from them in the canister, as described above. ICP's threshold
  ECDSA/Schnorr APIs never expose secrets, but they cover only three of the four algorithms.
- **vetKD cost.** Each `vetkd_derive_key` costs cycles: about 26 billion on `key_1` and 10 billion
on `test_key_1` at the time of writing. That is one call per install or upgrade, plus one per
algorithm when a module is first deployed or when an upgrade fills a slot that was empty.
- **FN-DSA is not final.** fn-dsa 0.4.0 implements its author's best guess at the upcoming FN-DSA
  standard. Its keys and signatures may differ from final FN-DSA and from the round-3 Falcon
  reference encoding, and the crate promises compatibility only from 1.0 on. The dependency is
  pinned exactly. Verifiers need fn-dsa 0.4.0's verification, which Rust clients get through
  `teevm::signing::verify`. Upgrading fn-dsa needs a migration plan for stored Falcon keys, and
  the golden tests flag any change. fn-dsa's constant-time behavior is best-effort, especially
  under Wasm.
- **Message limits.** The 2 MiB ingress limit bounds module size and private-input size. The
  40 billion instruction limit bounds guest work, which is why fuel exists.
- **Payment trusts the gateway.** The canister cannot see Base. It takes a gateway principal's
  word that a payment was verified, and checks only the amount and that the payment is unused.
  Payment runs on Base Sepolia only.
- **Keys over HTTP are not authenticated.** Clients get encryption and public keys through the
  gateway with no IC certificate, so a compromised gateway could substitute its own.
- **Fixed vetKD key name.** It cannot change after install.

## Tests

`./scripts/test.sh` builds the canister and the example guest, then runs all tests, the gateway's
included.

- **Unit tests** cover CBOR layout and round-trips, BLAKE3 VKs, WASI validation and execution in
  Wasmi, clocks frozen at 0, fuel and output limits, HPKE and at-rest encryption, golden values
  for key derivation and signatures, prices, lease arithmetic, and the sweep.
- **End-to-end tests** run the real canister on PocketIC with the `test_key_1` vetKD key. Nothing
  is mocked. They cover deploy returning a public key per algorithm, `public_key` for a stored
  module and for a missing one, `prepare` before deploy, runs with all four algorithms where
  public input matches stdout and the signature verifies with the key from deploy, mismatch and
  decryption failures, per-module keys, guest clocks that read 0 while IC time moves, the fuel
  limit, and upgrades that keep modules, keys, and encryption keys. `call_indirect` and 1-byte
  `memory.copy` loops, the costliest per unit of fuel, must run out of fuel before the instruction
  limit. Those tests print about how many instructions the run used. An upgrade from the previous
  canister fills a module that stored no signing keys, and one that stored only some, without
  replacing the keys it already had. Billing tests cover gateway-only calls, prices, payment reuse
  and retries, expiry, renewal, deletion, the storage horizon, and fuel charging.
- **Gateway tests** drive the payment flow against a scripted canister, and the whole HTTP route
  against the real canister on PocketIC, with a mock facilitator in place of Base Sepolia.
