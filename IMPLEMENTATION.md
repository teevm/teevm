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

**Fuel.** One run gets 300 million units of fuel. Wasmi charges a flat amount per instruction,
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

Every run gets the whole budget and pays for the fuel its guest burns (see [Billing](#billing)). A
larger budget needs resumable execution: about 300 million units per message, resumed across
messages up to 1–2 billion in total.

## Billing

Every call to `deploy`, `prepare`, `public_key`, and `run` is charged to the caller's principal in
USD credits, which a separate ledger canister (`src/ledger`) holds. There are no payment proofs. A
call is authorized by who makes it and by that principal's ledger balance. Anonymous callers are
refused with `Unauthorized`, because everyone shares the anonymous principal.

**Credits.** The ledger keeps one balance per principal, in microcents ($10⁻⁸), as an `i64`, which
holds about $92 billion. A grant, purchase, or charge whose amount, or the balance after it, does
not fit is refused with `InvalidArgument`.
Every price is a whole number of microcents. $1.00 per MB is 100 microcents per byte and $0.50 per
MB is 50; per-byte prices move in steps of $0.01 per MB. Only a run's fuel can cost a part of a
microcent, and that part is rounded up. An account exists once it receives credits, from a grant or
a [purchase](#buying-credits), or once a pointless claim debits it. Only a controller of the ledger
can grant, any positive amount to any principal except the anonymous one.

**Prices.** They are compile-time constants (`api::PRICES`), not stored state, so no call can
change them and only a new build does. Anyone can read them with the `prices` query:

| Method | Price |
| --- | --- |
| `deploy` | $0.70 plus $1.00 per MB (10⁶ bytes) of Wasm, prorated per byte |
| `prepare` | $0.01 |
| `public_key` | $0.01 |
| `run` | $0.10 plus $0.01 per million units of fuel the guest burns |

A pointless `claim_deposits` costs `POINTLESS_CLAIM_FEE`, $0.25, which is 25,000,000 microcents.
That constant lives in the ledger API crate. It is a compile-time constant for the same reason
`api::PRICES` is: no call can change it, and only a new build does. It is not a field of the
`prices` query. That query is what teeVM charges, and teeVM still requires a balance above zero
before it does work. A flat fee does not need `set_prices`, so that method stays absent.

**Run fuel.** Every run gets `GUEST_FUEL`, 300 million units of fuel; callers declare no limit. A
run costs `run_base + ceil(fuel_used × run_per_mega_fuel / 1,000,000)` microcents, where `fuel_used`
is the fuel the guest burned. At $0.01 per million, one unit of fuel is exactly one microcent, so
nothing is rounded. Under a price that does not divide evenly, the fuel term is rounded up, so a
part of a microcent is not free. A guest that runs out of fuel burned all of it: Wasmi stops before
an instruction it cannot pay for, which can leave a few units unspent, so running out counts as the
full 300 million. That run costs $3.10, the most any run costs. The same module on the same inputs
always burns the same fuel. A compile-time assertion checks that a run that burns all its fuel costs
at most `i64::MAX` microcents, so the ledger can take every run's charge.

**When a call is charged.** `deploy`, `prepare`, and `public_key` make one ledger call, `charge`,
which checks the balance and debits it in the same message. The ledger refuses `charge` if the
caller has no account or a balance below zero. Otherwise it subtracts the whole price, even if that
leaves the balance below zero. A pointless claim is the exception: it may debit a balance that is
zero or already negative, and it may open the account to do so. teeVM's paid calls do not use that
path. They still require a balance above zero.

A run's price is known only after the guest ran, so after the opening balance read it reads the
balance once more, while the caller's other paid calls are refused, and stops if it is no longer
above zero. After the guest, it calls `charge` once
for the fuel burned. A debit that left the work done but unpaid would be free work, so nothing may
change the balance in between: while a run waits between its check and its debit, teeVM refuses
every other paid call from the same caller with `PaidCallInProgress`, and a run does not start
while one of the caller's one-step charges is waiting on the ledger. One-step charges may overlap
each other, and other callers are not held up. teeVM keeps this in heap memory; a call that traps
in a callback releases it during cleanup.

A paid call reads `balance_of` once before it starts. The read does not charge. The call continues
only when that balance is above zero. Zero and a balance below zero both return `BalanceBelowZero`
and do no work. A call that does start can still be charged for more than its balance, so the
balance drops below zero by at most one call's price. Every later call is refused until new credits
cover the debt. The rule is the same for granted and bought credits. A purchase is at least $10,
so an account opened by buying gets at most one call, up to $3.10, beyond what it paid.

**Who can read a balance.** A run's charge follows the fuel its guest burned, and a guest that
branches or loops on its private input burns fuel that depends on it. A public balance would let
anyone who watched an account learn that. So `balance_of` answers only the account itself, a
controller of the ledger, and teeVM; anyone else gets `Unauthorized`, even for an account that does
not exist. The caller who pays for a run still sees its charge, so a guest that must hide
input-dependent work from that caller has to burn the same fuel whatever the input.

teeVM checks what costs it little first:

| Method | Refused for free, before the charge | Paid for |
| --- | --- | --- |
| `deploy` | anonymous caller, no account, balance not above zero, decryption key not ready | validating the module, then storing it and deriving its keys, or returning the stored keys. An invalid module stays charged and is not stored |
| `prepare` | anonymous caller, bad lengths, decryption key not ready | the encryption key, also before the module is deployed |
| `public_key` | anonymous caller, bad VK, module not deployed, key slot still filling | the public key |
| `run` | anonymous caller, balance not above zero, bad arguments, module not deployed, key not ready, input that does not decrypt, no account, a module that no longer compiles | the guest run, debited after it, and the signature |

Any paid call is also refused for free with `PaidCallInProgress` while its caller has a run waiting
on the ledger.

`deploy` charges before it validates, because validation is the work the fee pays for. A module that
validates is charged that once, not again.

A charge is never refunded. A guest that traps, exits non-zero, runs out of fuel, prints too much,
or does not match the public input is charged for the fuel it burned. A vetKD failure while
`deploy` derives keys also stays charged. It is the one failure after the charge that the caller
does not cause.

The free checks cost about as much as reading the message, and teeVM already pays the ingress fee for
every message it receives. A caller without credits can make teeVM pay for those, and for a run's
balance check, but for no key derivation and no guest.

**How the canisters find each other.** `icp deploy` sets a `PUBLIC_CANISTER_ID:<name>` environment
variable in every canister for every canister in `icp.yaml`. teeVM charges through the canister in
`PUBLIC_CANISTER_ID:ledger`. The ledger accepts `charge`, and `balance_of` for any account, only
from the canister in `PUBLIC_CANISTER_ID:teevm`. Environment variables are canister settings, so
only controllers can change them. If either one is missing or wrong, paid calls fail with
`BillingFailed` and are not charged.

**When the ledger call fails.** teeVM calls the ledger with an unbounded wait, so the outcome is
always known. A rejected call committed no debit, and teeVM returns `BillingFailed` without doing the
work. A debit is committed as soon as the ledger replies, so it stands even if teeVM traps later in
the same call. A run's guest has already run when teeVM debits it. If that debit fails, teeVM returns
`BillingFailed` instead of the output and signature, so a run that was not charged returns nothing.

## Buying credits

Any authenticated principal can buy credits for itself with USDC or USDT on Ethereum. A controller
of the ledger configures the chain with `set_payment_config`. Until then every purchase is refused
with `NotAccepted`, before any fee debit and before any outcall, and the balance is not changed.
There is no price oracle and no rate table: one base unit of either token is
one microdollar, so it is credited as exactly 100 microcents, with nothing rounded.

The buyer sends USDC or USDT to its address from `deposit_address`, as often as it likes, then calls
`claim_deposits` with the hashes of those transactions, at most 20 per claim. The claim credits
every USDC or USDT `Transfer` to that address in those transactions that was not credited before, if
together they are worth at least the minimum purchase of $10 (`MINIMUM_PURCHASE`, 1,000,000,000
microcents). A smaller sum is refused with `PurchaseTooSmall` and nothing is recorded, so those
transactions can be named again in a later claim. A transaction that is not mined, failed, is not
finalized yet, or sent nothing new to the address adds nothing; a claim to which no transaction adds
anything, including one with an empty list, returns `NothingToClaim`. A malformed hash, or more than
20 distinct ones, is refused with `InvalidArgument` before the chain is read. The tokens stay at the
deposit address.

**Deposit addresses.** Each principal gets one Ethereum address from the ledger canister's
threshold ECDSA key, with derivation path `[eth-deposit, principal]`. Only the ledger canister can
sign for it. A deposit therefore shows who paid without a memo, and nobody else can claim it,
because a claim only credits transfers to the caller's own address.

**Each deposit is credited once.** The ledger records every credited transfer log, by transaction
hash and log index, in stable memory. A claim reads the chain first. Then, in one message with no
await, it skips recorded logs, credits the rest, and records them, so concurrent claims cannot
credit a deposit twice, and a hash named twice counts once. If the credit fails, for example because
the sum is below the minimum or the balance would not fit in an `i64`, no deposit is recorded. A claim
that started under a payment config that has since changed is refused before it credits anything.

**Reading Ethereum.** The ledger reads the chain itself, with JSON-RPC over HTTPS outcalls to the
configured `rpc_url`: `eth_chainId` (it must equal `chain_id`), `eth_getBlockByNumber("finalized")`,
then `eth_getTransactionReceipt` for each named transaction. Only a successful transaction in a
block at or below that finalized height counts, and only its USDC and USDT `Transfer` logs whose
recipient is the caller's deposit address. The finalized height is read before the receipts, so a
receipt that passes the check comes from a block that can no longer be reorganized away. A
transaction mined moments before the claim can make replicas see different receipts, which fails the
outcall; claiming once its block is finalized avoids that. A transform drops the headers and the
JSON-RPC envelope, keeps only the result fields the ledger reads, and sorts the keys, so every
replica hands consensus the same bytes. The finalized block changes about every 6.4 minutes, far
less often than the latest block, so replicas rarely see different ones. The ledger trusts that one
endpoint: a dishonest RPC provider could report payments that never happened. ETH and other tokens
sent to a deposit address are not credited.

**The RPC URL.** `rpc_url` is the endpoint the ledger calls, and it may contain an API key, as Alchemy
URLs do in the path. A controller stores that full URL with `set_payment_config`, in stable memory,
as before. `payment_config` returns it only to a controller. Anonymous callers and every other
caller get `Unauthorized`, and that error does not include the URL. Outcall errors name the host
and drop the rest of the URL, including when a replica reject message quotes it. The ledger does
not print the URL, so logs and trap messages do not contain the key. An empty config is unchanged:
the mainnet ledger was created with no payment config, and this upgrade does not read or write one
and does not change the stable layout. It must not be a reinstall.

`.icp/cache/` is gitignored. `.icp/data/` is not: it holds the mainnet canister IDs.

The deployed canisters, both on `re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`, are
recorded in [`.icp/data/mappings/production.ids.json`](.icp/data/mappings/production.ids.json):

| Canister | Id |
| --- | --- |
| teevm | `tacke-5iaaa-aaaay-aae4q-cai` |
| ledger | `thdmq-qqaaa-aaaay-aae4a-cai` |

`./scripts/deploy.sh` runs `icp deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`.
With those IDs recorded, that upgrades the existing canisters and keeps stable memory. `--subnet`
applies only when a canister is created. The script refuses `--mode reinstall`.

Upgrade the already-deployed ledger, then have a controller store the provider URL, key included:

```bash
./scripts/deploy.sh ledger
```

That upgrades `thdmq-qqaaa-aaaay-aae4a-cai`. It does not reinstall. Do not pass `--mode reinstall`.
`set_payment_config` then stores `rpc_url` as the provider gives it, for example
`https://eth-mainnet.g.alchemy.com/v2/<key>`.

An anonymous query is refused. A controller's query returns the stored URL:

```bash
icp canister call -e production --query ledger payment_config '()'
```

**A pointless claim costs $0.25.** The ledger still pays for `ecdsa_public_key`, two HTTPS outcalls,
and one `eth_getTransactionReceipt` outcall per named transaction, so a claim names at most 20. A
worst-case claim makes about 23 HTTPS outcalls, about 129 billion cycles, about $0.18. The fee is
$0.25. A receipt larger than an outcall reply may be, 1,000,000 bytes, fails the claim; the caller
can leave that transaction out.

A claim is pointless when it credits nothing. The fee stays for every authenticated result except
one overflow, and it is not charged to the anonymous principal:

| Result | The claim credited nothing because |
| --- | --- |
| `InvalidArgument` | a hash is malformed, the claim names more than 20 distinct transactions, or a quantity, credit, or the balance after a credit does not fit in 64 bits |
| `NothingToClaim` | the list is empty, or no named transaction adds a finalized successful USDC or USDT transfer to the caller's own deposit address that was not credited before. That includes an already-claimed log, the wrong recipient, the wrong token, ETH, a failed or not-yet-finalized transaction, a removed log, and a hash the endpoint does not know |
| `PurchaseTooSmall` | the new deposits are worth less than $10. No deposit is credited or recorded, so a later claim can name them again, and this attempt still costs the fee |
| `PaymentFailed` | an outcall or the deposit-key derivation failed, the RPC chain id does not match, or the payment config changed during the claim |

`Unauthorized` is only the anonymous principal. Nothing is debited and no account is created.
`NotAccepted` is Ethereum payments left unset (`ethereum` null). It is returned before any debit,
for a new principal and for an existing account. The balance is unchanged, no account is created,
and there is no `ecdsa_public_key` call and no HTTPS outcall.
A principal with no account can still claim a first deposit. An empty list, a malformed hash, or
more than 20 hashes returns before any outcall and does not create an account. Once the hashes
will be read from the chain, the fee is charged before `ecdsa_public_key` and the receipt
outcalls, opening a missing account at `-POINTLESS_CLAIM_FEE`. That charge does not depend on the
caller already having an account, so unknown hashes are not a free way to spend the ledger's
cycles. A later credit adds the fee back, and the account ends at the credited amount. A claim
that reads the chain and credits nothing keeps the account at the negative fee.
`RunAdmitted` is an account whose run teeVM has reserved and not yet charged. The claim returns it
the same way, with no debit and no outcall, so the fee cannot land between that reservation and
the run's charge.
`InvalidArgument` is also returned, with the balance unchanged and with no outcall, when subtracting
the fee itself would overflow `i64`. That balance is already within one fee of `i64::MIN`.

The fee is a flat `POINTLESS_CLAIM_FEE` per call. There is no one-charge limit. A balance of zero
or below still pays, and goes further negative, once the account exists. teeVM's `charge` still
refuses a balance that is already below zero. `paying_caller` still requires a balance above zero
for teeVM's paid calls.

teeVM admits a run with `reserve_run` after its local guard is set. That call refuses a balance
that is not above zero and records the account in the same message. `charge` clears the record in
the same message as the debit, so a claim cannot debit between the check and the debit. If the
guest fails before the debit, teeVM calls `release_run`. The record is a `StableBTreeMap` in memory 4, which 8719e40 did not use, so an upgrade with no
reservations starts it empty and the older memories still decode. A reservation survives a ledger
upgrade. After the run has been charged, a claim fee may drive the balance negative.

If any named transaction is credited, the call is not pointless, including when other hashes in the
same call add nothing. The fee is not kept, and it is not subtracted from `Purchase.credited` or
from the balance increase. A later claim of a hash that was already credited is a new call. If that
call credits nothing, it pays the fee.

The debit is stored before `ecdsa_public_key` and before every HTTPS outcall. The order is:

1. Anonymous callers return `Unauthorized`. There is no stable write.
2. If Ethereum payments are not configured, return `NotAccepted`. There is no debit, no account
   insert, and no outcall. The balance is unchanged for every caller.
3. An admitted run returns `RunAdmitted`. There is no debit and no outcall.
4. If the caller already has an account, debit `POINTLESS_CLAIM_FEE`. A missing account is not
   inserted. If the debit does not fit in an `i64`, return `InvalidArgument` and stop. No outcall
   has been made.
5. An empty list, a malformed hash, or more than 20 distinct hashes returns that error before any
   outcall. A missing account is still missing. An existing account keeps the fee already debited.
6. If the fee was not debited in step 4, debit it now and open the account at
   `-POINTLESS_CLAIM_FEE`. Then derive the deposit address and make the HTTPS outcalls. Any error
   returns here and the fee stays. A trap after this debit has committed it, so an outcall cannot
   run and then skip the fee.
7. With no further await, credit the new deposits or return `NothingToClaim`, `PurchaseTooSmall`,
   or `InvalidArgument`. A refusal records no deposit. The fee from step 4 or step 6 stays.
8. When something is credited, add the credit and add the fee back in the same balance write, then
   record the deposits. A first purchase therefore ends at the credited amount. A trap in this
   step rolls the credit and the refund back together and leaves the debit from step 6.

The refund adds the fee to the balance as it stands after the outcalls. It does not restore a
snapshot, so a grant or another claim that landed during the outcalls is kept. Relative to the
balance before this call, and with no concurrent change, a successful claim changes the balance by
exactly `Purchase.credited`.

The fee is not its own stable record. It is a debit of the existing `i64` balance. Memory 0 stays
the balance map, memory 1 the payment config, and memory 2 the credited deposits, the same layout
as `8719e40`. An empty payment config and existing accounts decode unchanged. Upgrading
`thdmq-qqaaa-aaaay-aae4a-cai` with `./scripts/deploy.sh ledger` is that upgrade. It is not a
reinstall, and the subnet pin is unchanged.

**Withdrawing.** Only a controller of the ledger can call `withdraw`. It names a principal whose
deposit address to empty, the token, an amount in base units, the receiving Ethereum address,
EIP-1559 fees in wei, and the nonce. The ledger builds an ERC-20 `transfer` in an EIP-1559
transaction with a gas limit of 100,000, signs the hash with `sign_with_ecdsa` under the deposit
address's derivation path, and broadcasts it with `eth_sendRawTransaction`. Threshold ECDSA
returns only `r ‖ s`, so the ledger normalizes `s` to its low form and finds the parity bit by
recovering the public key. It returns the deposit address and
the transaction hash once a node takes the transaction; the receipt, mined later, says whether the
transfer succeeded.

- **Gas.** The deposit address pays for gas in ETH, so it must hold at least 100,000 times
  `max_fee_per_gas` first. The controller sends that ETH there.
- **Duplicates.** Every replica broadcasts the same signed transaction, and nodes answer the copies
  with errors such as "already known". A second transform, `transform_send`, reports those as
  accepted, so replicas agree; other errors, such as insufficient funds, come back as
  `PaymentFailed`.
- **Nonces make retries safe.** A broadcast whose reply fails may still have reached a node, so the
  error names the transaction hash and nonce. Ethereum mines at most one transaction per nonce from
  an address, so retrying with the same nonce cannot send twice; the node refuses it as "nonce too
  low" if the first was mined. The controller passes the address's transaction count as the nonce,
  and the next nonce for a new withdrawal.
- **Credits are separate.** Withdrawing moves tokens; it does not change any credit balance.

## Storage

The `ic-stable-structures` memory manager holds two structures:

- **Memory 0** is a `StableBTreeMap<[u8; 32], DeployedModule>`.
- **Memory 1** is a `Cell<Config>`: the vetKD key name. A config an earlier canister wrote may also
  hold prices; decoding ignores them.

Values are CBOR (ciborium with serde) in externally tagged form:
`{"V0": {"wasm": <bytes>, "signing_keys": {"ed25519": {"public_key": <bytes>, "sealed_secret":
<bytes>}, …}}}`. Binary fields are CBOR byte strings. Missing key slots decode as empty, so adding
slots stays compatible. Deploying an existing VK keeps the stored entry and its keys.

## Candid

`prepare` returns `variant { Ok : PrepareResponse; Err : PrepareError }`, where `PrepareError` is
`record { error : Error; encryption_key : opt blob }`. This is how it reports "not deployed" and
still returns the key. Other errors (bad lengths, `NotReady`, vetKD failures, billing errors) carry
`null`. A unit test fails if `teevm.did` drifts from the code, and another fails if `ledger.did`
does.

## Platform limits

- **Confidential subnet required.** vetKeys are decrypted in canister memory, and the transport key
  comes from `raw_rand`. On an ordinary subnet, node operators can read private inputs and signing
  keys. Mainnet creation of teeVM and the ledger is [`scripts/deploy.sh`](scripts/deploy.sh), which
  runs `icp deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`.
  `--subnet` applies when a canister is created. A canister that already exists stays on its subnet.
  The script refuses another subnet, engine, or environment. `icp.yaml` has no subnet field, and
  `icp deploy` without `--subnet` selects an application subnet on its own.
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
  40 billion instruction limit bounds guest work, which is why fuel exists. `run` runs the guest in
  the response callback of its balance check, which has its own 40 billion limit, and signs in the
  callback of its debit.
- **Withdrawals are manual.** USDC and USDT stay in deposit addresses until a controller withdraws
  them, one token and one address at a time, after funding the address's gas. Both tokens are taken
  at $1.00, and the Ethereum RPC endpoint is trusted. `payment_config` returns its URL, which may
  contain an API key, only to a controller; other callers are refused. Modules, once deployed, are
  stored for good.
- **Fixed vetKD key name.** It cannot change after install.

## Tests

`./scripts/test.sh` builds both canisters and the example guest, then runs all tests.

- **Unit tests** cover CBOR layout and round-trips, BLAKE3 VKs, WASI validation and execution in
  Wasmi, clocks frozen at 0, the fuel a run burns, output limits, run prices rounded up to a whole
  microcent, which paid calls a waiting run refuses, HPKE and at-rest encryption, and golden values
  for key derivation and signatures.
- **End-to-end tests** run the real canister and its ledger on PocketIC with the `test_key_1` vetKD
  key, wired through environment variables as `icp deploy` wires them. Nothing is mocked. Billing
  tests cover refusing anonymous callers and callers without an account, grants only by a ledger
  controller, the exact price of each method, with runs charged for the fuel they burned and for all
  300 million when the guest runs out, one charge taking the balance below zero and the next call
  being refused, concurrent calls that overdraw by only one charge, a run refusing its caller's
  overlapping paid calls, a zero balance that does not start a call, free failures before the charge,
  an invalid module charged the deploy fee
  once and not stored, charged guest failures after the run, prices that stay the compiled constants
  across an upgrade, with no method that changes them, calls that do nothing when the ledger cannot
  charge, and a run whose debit fails returning no result. The other tests cover deploy returning a
  public key per algorithm, `public_key` for a stored module and for a missing one, `prepare` before
  deploy, runs with all four algorithms where public input matches stdout and the signature verifies
  with the key from deploy, mismatch and decryption failures, per-module keys, guest clocks that
  read 0 while IC time moves, and upgrades that keep modules, keys, and encryption keys.
  `call_indirect` and 1-byte `memory.copy` loops, the costliest per unit of fuel, must run out of
  fuel before the instruction limit. Those tests print about how many instructions the run used. An
  upgrade from the previous canister fills a module that stored no signing keys, and one that stored
  only some, without replacing the keys it already had.
- **Ledger tests** cover overdrawing by one charge, overflow, amount limits, the minimum
  purchase, and the pointless-claim fee as unit tests: a missing account is not created, zero and
  negative balances pay again, an anonymous caller is not recorded, and a fee that would overflow
  `i64` changes nothing. On PocketIC they check that only a controller may grant, who may charge,
  who may read a balance, and that balances survive an upgrade. An upgrade test installs the
  `8719e40` ledger, grants an account, leaves the payment config empty, upgrades to this build, and
  reads both back. With payments still unset, a claim returns `NotAccepted` and does not debit.
  With payments configured, an empty list, a malformed hash, or more than 20 hashes from a
  principal with no account returns before any outcall and creates no account. An empty claim from
  a zero balance and from a negative balance each cost the fee, while teeVM's `charge` still
  refuses the negative balance. A one-microcent account with a reserved run keeps that balance
  through an empty claim, including after a ledger upgrade, the following run charge succeeds, and
  only then does a claim fee drive the balance further negative. A purchase test with no prior
  grant shows a first USDC transfer opening the account at the credit. Unit tests also pin deposit addresses to
  EIP-55 vectors, the 100-microcent stablecoin unit, the outcall transforms, RLP to the
  specification's examples, and a signed EIP-1559 withdrawal transaction to the bytes anvil produces
  for the same key. A purchase test checks that anonymous and other non-controller
  `payment_config` calls return `Unauthorized` and that the error does not contain the API key,
  that a controller still receives the stored URL, and that a rejected outcall whose replica
  message quotes the request URL, and the canister logs, come back without the key. The outcall
  uses the stored URL. That rejected outcall still leaves the pointless-claim fee, and the balance
  is already debited when the first HTTPS outcall is waiting.
- **Purchase tests** run the ledger on PocketIC against a local `anvil` Ethereum devnet. Nothing
  touches mainnet or a public testnet, and no real funds exist anywhere in them. The test answers
  the ledger's HTTPS outcalls by forwarding them to anvil. USDC and USDT transfers are real devnet
  transactions, so the ledger reads real receipts and logs, but the token contracts are mocks that
  only emit `Transfer` logs and hold no balances. The purchase test claims an empty list and a
  malformed hash, each of which costs the fee, refuses a $6 claim and keeps another fee, then
  credits that sum together with a later USDT deposit in one claim. That claim also names ETH, an
  unknown token, a transfer to another caller's address, an unfinalized transaction, a hash that
  was never sent, and a repeated hash, none of which adds credit. Because something was credited,
  that call's fee is returned and the credit is not reduced by it. It checks that a repeated claim
  of those transfers costs the fee, that the unfinalized one is
  credited once finalized, that the other caller can claim its own deposit, that a claim names at
  most 20 transactions, and that bought credits may be charged below zero once. A test with a
  contract that sends USDC twice in one transaction checks that both transfers are credited, and
  neither twice. The balance is already minus the fee while the first HTTPS outcall waits, and the
  final balance is the full credit. A later claim of the same transaction keeps the fee. A claim
  that mixes a new deposit with a hash that adds nothing returns the fee and does not take it out
  of the credit. Another test configures the wrong USDC contract, claims nothing and keeps the fee,
  and then claims the same transaction after the controller corrects the config, so the balance is
  the credit minus that earlier fee. The withdrawal test has a
  controller withdraw USDC and then USDT from a deposit address funded with ETH, and checks on anvil
  that both are mined EIP-1559 transactions from that address, with nonces 0 and 1, emitting the
  expected `Transfer`. It retries the first withdrawal with its nonce and checks that it fails and
  that the address sent only two transactions. It also checks that other callers are refused, that
  an address without ETH for gas fails, and that bad requests are refused before anything is signed.
  Because the mock tokens hold no balances, the test shows that the ledger signs and sends correct
  transfers, not that a real token's balance moves.

  `scripts/test.sh` downloads Foundry 1.10.0's `anvil` and checks its SHA-256 hash. Set `ANVIL_BIN`
  to use another build.
