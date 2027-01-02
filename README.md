# teeVM

teeVM is an Internet Computer canister that runs a program on private input and signs what the
program prints. Run on a confidential (TEE-backed) ICP subnet, it behaves like an emulated zkVM.
You get a signature from a key that exists only inside the canister and belongs to one program VK.
Anyone holding that program's public key can check that an output came from that program without
seeing the private input.

## How it works

Programs are ordinary command-line programs compiled to WASI preview 1 (`wasm32-wasip1`).

1. **Deploy** the program as raw, gzipped, or xz-compressed Wasm. teeVM checks that it is a valid WASI command
   module, derives a signing seed bound to the module's **VK**, and returns that VK. Call
   `public_keys` with the VK, a `signing_nonce`, and the schemes you want to get the program's
   public keys for that nonce together with a canister attestation from `attestation_key`. The same
   module, scheme, and `signing_nonce` always yield the same public key.
2. **Prepare** a run by sending the VK and a fresh nonce to get an encryption key for your private
   input. `prepare` returns that key even before the module is deployed so you can encrypt early.
   Seal the private input to the principal that will call `run`, because `run` opens the ciphertext
   only for its immediate caller.
3. **Run** the program with the VK, the prepare nonce, the encrypted input, the signature schemes
   to sign with, and a `signing_nonce`. teeVM decrypts the private input inside the canister and
   runs the program:

   | The program sees | Comes from |
   | --- | --- |
   | `stdin` | the decrypted private input |
   | `argv` | `["guest"]` |
   | `stdout` | the **committed output**, signed directly |
   | every clock | always 0 |

   teeVM returns the raw stdout (`committed`) and one signature per requested scheme over those
   exact bytes. When requesting ECDSA, the caller also passes the expected `committed` digest on
   the request, and teeVM signs only when stdout matches it.

## Immutable and updatable programs

`deploy` supports two kinds of programs:

- **Immutable programs** (`signed` null) bind the VK to one exact Wasm binary. Anyone can verify
  the VK by hashing the decompressed Wasm.
- **Updatable programs** (`signed` set) bind the VK to one developer verifying key and signature
  scheme. A deploy cannot use a version lower than the stored version. An equal version replaces
  the Wasm and the developer signature. A lower version is rejected.
  Developers replace an in-development build without a new version. They ship an emergency fix
  without bumping the version. Increment the version for every production deployment so clients
  and verifiers can tell releases apart.
  A first deploy signs the version and the program hash, and stores no previous hash. A replacement
  must include `BLAKE3` of the Wasm stored
  at that VK, and its signature covers the version, the new program hash, and that previous hash.
  Omitting it is rejected before charging, so an older signature cannot replace the module.
  A client cannot hold `run` to one build of an updatable program. `run` takes only the VK, and a
  replacement can land before the call. Output signatures do not include the Wasm hash. Deploy an
  immutable program when the code must stay fixed.
  An update keeps the VK, the encryption keys, and the signing keys. Version `0xffffffff` freezes
  the program. A frozen program rejects every later replacement, including a new deploy of that
  version (an exact repeat of the stored signed deploy remains idempotent).

`module_metadata` is an uncertified query that returns `Immutable` or the stored version, scheme,
public key, previous Wasm hash, and developer signature for an updatable module. A null
`previous_hash` means the signature is `BLAKE3` of the version and the program hash. A present
hash is the Wasm that signature replaced, and the signature covers that hash as well.

## Signature schemes

A single run can sign stdout under one or more of four schemes:

- **ECDSA secp256k1.** Signs a raw prehash matching the caller's `committed` digest, attesting that
  the program emitted a digest the verifier computed itself (such as a Bitcoin SegWit v0 sighash).
- **Schnorr BIP-340 secp256k1.** Signs raw stdout of any length and attests that the program
  emitted those bytes. When a guest prints a Bitcoin Taproot sighash, the signature goes straight
  into a Taproot script-path witness.
- **Ed25519.** Pure Ed25519 over raw stdout of any length, attesting that the program emitted those
  bytes.
- **`fn-dsa-1024-v0-4-0`.** Post-quantum Falcon-1024 (a pre-1.0 FN-DSA draft) over raw stdout of
  any length, attesting that the program emitted those bytes.

## Example guest

[`guests/sha256-preimage`](guests/sha256-preimage/src/main.rs) reads a secret on stdin and writes
its SHA-256 digest to stdout. A BIP-340, Ed25519, or `fn-dsa-1024-v0-4-0` signature attests that
the guest emitted that digest, proving knowledge of a preimage without revealing it.

> **Lock no coins to `guests/sha256-preimage`'s keys.** Because it prints `SHA-256(stdin)` for
> arbitrary input, any caller can pass a Bitcoin SegWit v0 or Taproot sighash preimage and get a
> valid signature under the module's keys.

## Credits

Every paid call (`deploy`, `prepare`, `public_keys`, and `run`) is charged to the caller's
authenticated principal in USD credits held by a companion ledger canister
(`thdmq-qqaaa-aaaay-aae4a-cai` on mainnet). Any non-anonymous principal can self-serve open and
fund an account by sending USDC or USDT on Ethereum mainnet, or USDC on Base mainnet
(`chain_id = 8453`, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), ($10 minimum) to its shared EVM
address from `deposit_address` (`teevm deposit-address`). Finalized deposits are credited
automatically by the deposit watcher; `claim_deposits` (Ethereum) and `claim_deposits_on` (Ethereum
or Base) remain available on the canister and client SDKs as manual fallbacks (for an existing
account, the ledger keeps a `$0.25` pointless-claim fee whenever a manual claim adds no credit,
except when every submitted transaction is valid, finalized, and all matching transfers to the
caller's deposit address were already credited to the caller). Ledger controllers can also grant
credits directly and inspect credited deposit history (`deposits`), issued deposit addresses
(`deposit_addresses`), and stored account balances (`accounts`) via controller-only paged queries
(deposit history and the address registry start at upgrade with no backfill; `accounts` includes all
stored balances). `deploy` charges a fixed base plus per-byte fee, `prepare` defaults to `$0.00`
(folded into `run`), and `public_keys` and `run` bill for the instructions executed. Call the
`prices` query to read the current rates.

## Mainnet onboarding

To fund a new principal on mainnet and run a guest program:

1. **Create a non-anonymous PEM-backed ICP identity** (anonymous callers cannot hold credits or
   claim deposits; `icp identity new` defaults to `--storage keyring`, which has no PEM on disk):

```bash
icp identity new alice --storage plaintext && icp identity default alice
icp identity principal
```

   Alternatively, use `--storage password` and pass `--identity-password-file` to `teevm`, or
   export an existing keyring identity with `icp identity export <name>`.

2. **Get your EVM deposit address** from the mainnet ledger (`thdmq-qqaaa-aaaay-aae4a-cai`; shared across Ethereum and Base):

```bash
teevm --identity alice deposit-address
```

   Or directly with `icp`:

```bash
icp canister call --network ic thdmq-qqaaa-aaaay-aae4a-cai deposit_address '()'
```

   From a checkout of this repository, `-e production ledger` is equivalent to
   `--network ic thdmq-qqaaa-aaaay-aae4a-cai`.

3. **Send USDC or USDT on Ethereum mainnet, or USDC on Base mainnet** (`chain_id = 8453`, `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), to the returned `0x...` address:
   - The ledger's minimum qualifying deposit is **$10.00** (`MINIMUM_PURCHASE`; 1 base unit =
     `$0.000001` = `100` microcents).
   - Default live rates (check `teevm prices` for current values): `deploy` costs `$0.70` base
     (`70_000_000` microcents) plus `$1.00` per MB of uncompressed Wasm, `prepare` is `$0.00`
     (`0` microcents), `run` costs `$0.10` base including `0.4B` guest instructions with a
     `$1.00` (`100_000_000` microcents) upfront `run_reservation`, and `public_keys` (called by
     `teevm run`) reserves `$10.00` up front before settling back to actual instructions used. To
     deploy and run a small guest in one deposit without topping up, send enough to leave `$10.00`
     available after `deploy` (for example, `11 USDC` or `11 USDT`).
   - **Wait for finality** (roughly 15 minutes / 2 epochs after inclusion on Ethereum or L1 finality
     on Base). Finalized deposits (`>= $10`) are **credited automatically** by the deposit watcher,
     opening and funding your account without a manual claim step or controller grant. Unfinalized
     or below-minimum transfers are not credited.

4. **Check your balance** (in microcents; `100_000_000` = `$1.00`, e.g. `1_100_000_000` = `$11.00`):

```bash
teevm --identity alice balance
```

   Or directly with `icp`:

```bash
icp canister call --network ic thdmq-qqaaa-aaaay-aae4a-cai balance_of "(principal \"$(icp identity principal)\")"
```

   If automatic crediting is ever delayed after finality, you can still fall back to claiming
   directly against the ledger canister (or via the Rust / WASI P3 client SDKs):

```bash
# Ethereum (USDC or USDT)
icp canister call --network ic thdmq-qqaaa-aaaay-aae4a-cai claim_deposits '(vec { "0x<tx-hash>" })'

# Base (USDC)
icp canister call --network ic thdmq-qqaaa-aaaay-aae4a-cai claim_deposits_on '(record { chain = variant { Base }; tx_hashes = vec { "0x<tx-hash>" } })'
```

   Manual claims from new accounts (and existing accounts with less than `$0.25` prepaid balance)
   enforce a 60-second per-principal cooldown and a global rate limit. For an existing account,
   manual claims that add no credit (such as invalid, unfinalized, below-minimum, or wrong-address
   transactions, or failed network reads) keep a `$0.25` pointless-claim fee; the fee is refunded
   when any transfer credits and waived when every submitted transaction is valid, finalized, and
   all matching transfers to your deposit address were already credited to your account.

5. **Build, deploy, and run a guest on teeVM** (`tacke-5iaaa-aaaay-aae4q-cai` on mainnet; install
   the CLI first with `just install`):

```bash
cargo build --release --locked -p sha256-preimage --target wasm32-wasip1
teevm --identity alice deploy --wasm target/wasm32-wasip1/release/sha256_preimage.wasm
printf 'my-secret-preimage' | teevm --identity alice run --vk <vk-hex>
```

   `deploy` prints `vk <hex>`. Pass that hex VK to `teevm run`, which seals stdin, executes the
   guest, verifies the Falcon-1024 attestation and stdout signature against the pinned mainnet
   attestation key, and prints `committed`, `signature`, `public-key`, and `attestation`.

## What you are trusting

teeVM keeps private inputs and keys confidential only on a confidential (TEE-backed) ICP subnet,
and signatures rest on the canister code, the canister's controllers, and an offline operator hedge
secret mixed into every key. See [DESIGN.md](DESIGN.md#trust-model) for the full trust model.

## Quick start

Install Rust (the pinned toolchain in `rust-toolchain.toml` installs automatically) and the
[`icp` CLI](https://github.com/dfinity/icp-cli).

```bash
# Run unit and PocketIC end-to-end tests
./scripts/test.sh

# Start a local network, deploy teeVM and the ledger, and grant $11 of local credits
icp network start -d && icp deploy teevm ledger
icp canister call ledger grant "(record { account = principal \"$(icp identity principal)\"; amount = 1_100_000_000 })"
```

After a fresh `icp deploy teevm ledger`, provision the operator hedge secret `S` before calling paid
methods (see [Provisioning S](IMPLEMENTATION.md#provisioning-s)).

## CLI

To install the CLI, install [just](https://github.com/casey/just) and Wasmtime 46 or later. From the repository root:

```bash
just install
```

`just install` writes `teevm` and `tvm` to `$HOME/.local/bin`. Put that directory on `PATH`. Wasmtime must be on `PATH`.

```bash
teevm --help
tvm --help
```

`just test` also needs Python 3 and Node with WebAssembly JSPI.

```bash
just build
just test
```

`just build` compiles the workspace, canisters, guests, and clients. `just test` runs `scripts/test.sh`, `scripts/check-verify-only-deps.sh all`, and `scripts/check-release-hygiene.sh all`.

[`clients/cli/README.md`](clients/cli/README.md) documents the flags and commands.

## Learn more

- [DESIGN.md](DESIGN.md) covers the building blocks, key hierarchy, call flows, guest rules, and
  trust model.
- [IMPLEMENTATION.md](IMPLEMENTATION.md) covers wire formats, cryptographic parameters, billing
  mechanics, stable memory layouts, and mainnet deployment.
- [BUILD.md](BUILD.md) covers the release wasm build and the published module hash.
- [`docs/guest-wasm.md`](docs/guest-wasm.md) lists supported guest Wasm features, module limits,
  `wasi_snapshot_preview1` imports, and offline checking with `teevm check`.
- [`docs/guest-program-canisters.md`](docs/guest-program-canisters.md) explains how deployed guests
  are transformed into per-program canisters.
- [`src/teevm/teevm.did`](src/teevm/teevm.did), [`src/ledger/ledger.did`](src/ledger/ledger.did),
  and [`src/signer/signer.did`](src/signer/signer.did) define the Candid canister interfaces (see
  [`src/signer/README.md`](src/signer/README.md) for the remote signer canister).
- [`clients/README.md`](clients/README.md) lists all teeVM clients (Rust, WASI 0.3 for JS and TS,
  and the CLI) and covers deploying programs, sealed runs, and offline proof verification.
