# teeVM

teeVM is an Internet Computer canister that runs a program on private input and signs what the
program prints. Run on a confidential (TEE-backed) ICP subnet, it behaves like an emulated zkVM.
You don't get a zero-knowledge proof. You get a signature from a key that exists only inside the
canister and belongs to one exact Wasm module. Anyone holding that module's public key can check
that an output came from that module, without ever seeing the private input.

## How it works

Programs are ordinary command-line programs compiled to WASI preview 1 (`wasm32-wasip1`).

1. **Deploy** the program. teeVM checks that it is a valid WASI command module, stores it, and
   creates a signing key for every supported scheme. The module's BLAKE3 hash is its **VK**.
   Deploy returns the VK and each scheme's public key. `public_keys` returns those keys again,
   in the order you name. Name at least one scheme. You can name several. An empty list is
   rejected before any key is read, and that call is not charged. Each scheme may appear only
   once. A repeat, or a scheme teeVM does not define, is rejected the same way. The call fails
   if that module is not deployed.
2. **Prepare** a run: send the VK and a fresh 256-bit nonce, and get back an encryption key for
   the private input. This works before the module is deployed. You get a "not deployed" error
   together with the key, so you can encrypt early. The key does not depend on who called
   `prepare`. Seal the plaintext with your principal in the HPKE `info` (see below). `run` opens
   with the caller's principal, so the principal that seals must be the principal that runs.
   That principal is the immediate caller. A shared proxy or wallet canister is the caller for
   every user behind it, and those users can submit each other's ciphertexts. Seal to the
   principal that actually calls `run`.
3. **Run** the program. teeVM decrypts the private input inside the canister and runs the program:

   | The program sees | Comes from |
   | --- | --- |
   | stdin | the decrypted private input |
   | its only argument | the optional public input, as hex |
   | stdout | becomes the **committed output** |
   | every clock | always 0; time never advances |

   If you pass a public input, it arrives as lowercase hex and is decoded to bytes at the
   boundary. Non-lowercase hex is rejected before the charge, tying the guest's `argv[1]` text to
   the signed bytes. The program's stdout must equal the decoded bytes (not the hex text), or the
   run fails.
   teeVM returns the committed output and one signature per scheme you named, over the statement
   below, in the same order. Name at least one scheme. An empty list is rejected before the program
   starts, and that call is not charged. Each scheme may appear only once. A repeat, or a scheme
   teeVM does not define, is rejected the same way. Verify each signature with the public key
   from deploy.

   The same principal can submit a ciphertext again and gets the same stdout and the same
   signatures. teeVM does not remember nonces. A different principal cannot open that ciphertext.

## Sealing the private input

HPKE base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305. The wire format is
the 32-byte encapsulated key followed by the ciphertext. The `info` is:

```text
"teevm/v0/private-input" || VK || nonce || u32be(len) || principal
```

`VK` and `nonce` are 32 bytes each. `principal` is the canonical bytes of the immediate caller of `run`
(`Principal::as_slice()`), not the text form, and the length is a 4-byte big-endian integer.
The associated data is empty. Rust clients call `teevm::envelope::seal` with that principal.
If a proxy or wallet canister is what calls `run`, seal to that canister. Users who share it
can submit each other's ciphertexts.

## Checking a signature

Every scheme signs the same 32-byte `m`. Rebuild it from the VK, the scheme, the public input,
and the stdout. `H` is SHA-256. Lengths are 4-byte big-endian.

```text
public_input_bytes = 0x00                    if the run passed no public input
                   = 0x01 || public_input    if it passed one (the decoded bytes)

m = H(
    u32be(len) || "teevm/v0/sig" ||
    u32be(len) || scheme_id ||
    u32be(len) || VK ||
    u32be(32)  || H(public_input_bytes) ||
    u32be(32)  || H(stdout)
)
```

`scheme_id` is `ecdsa-secp256k1`, `schnorr-secp256k1`, `ed25519`, or `falcon-1024`. The public
input in `m` is the decoded bytes, not the hex text. `run` rejects non-lowercase hex before it
charges, tying the guest's `argv[1]` text to the signed bytes. Verifiers must check the
`0x00`/`0x01` presence tag, because `(None, S)` and `(Some(S), S)` are different statements. The
nonce is
not in `m`. It only chooses the encryption key, and a replay would carry the same nonce anyway.

| Scheme | Check |
| --- | --- |
| ECDSA secp256k1 | SHA-256(`m`), low-S. Pass `m` to a SHA-256 ECDSA verify. Hash `m` yourself only if the API takes a raw digest. |
| BIP-340 | `m` is the 32-byte message. Do not hash it again. |
| Ed25519 | pure Ed25519 over `m`, not Ed25519ph |
| Falcon-1024 | raw `m`, FN-DSA context `teevm/v0/sig` (those 12 bytes) |

`teevm::signing::verify` does this when given `m`. `teevm::signing::statement` rebuilds `m`.
Signatures from older builds, which signed stdout directly, do not verify.

Signing keys are created when the module is deployed, then kept encrypted. The same module always
signs with the same keys, and a different module can never sign with them. `run` does not create
keys.

Every call is charged to your identity in USD credits. Anonymous calls are refused.

[`guests/sha256-preimage`](guests/sha256-preimage/src/main.rs) is a complete example. It reads a
secret on stdin and prints its SHA-256. Running it with the hash as public input yields a
signature that proves knowledge of the preimage without revealing it.

## Signature schemes

| `SignatureScheme` | Scheme | Public key | Signature |
| --- | --- | --- | --- |
| `Ecdsa_Secp256k1` | ECDSA secp256k1 | 33 bytes | 64 bytes |
| `Schnorr_Secp256k1` | Schnorr BIP-340 secp256k1 | 32 bytes | 64 bytes |
| `Ed25519` | Ed25519 | 32 bytes | 64 bytes |
| `Falcon_1024` | Falcon-1024 (FN-DSA) | 1793 bytes | 1280 bytes |

## Credits

Credits are USD balances kept by a separate ledger canister, one per principal, counted in
microcents (10⁸ is $1.00). You buy them, or a controller of the ledger grants them. To buy, send
USDC or USDT on Ethereum to your address from `deposit_address`, then call `claim_deposits` with the
hashes of those transactions, at most 20, once their blocks are finalized. A claim credits the
transfers in them that were not credited yet, if together they are worth at least $10; a smaller sum
is refused and can be claimed later. A claim that credits nothing costs $0.25 (25,000,000
microcents), including an empty list, a malformed or already-claimed hash, a transfer to someone
else or of another token, and the other results that add no credit. Until a controller configures Ethereum payments, a claim is refused and your balance does not
change. A claim also needs an account that already exists. Without one it is refused, nothing is
stored, and the chain is not read. Once you have an account, a claim that credits nothing costs
$0.25, even when the balance is zero or negative, including an empty list. A claim that credits
something adds that fee back, and the credit is not reduced by it. A claim that credits
anything is not charged, even when some of its hashes add nothing, and the
credit is not reduced by the fee. An anonymous caller is refused and not charged. Each base unit of
either token is a microdollar and buys exactly 100 microcents, and each deposit is credited once. teeVM charges each call once. `deploy`,
`prepare`, and `public_keys` are charged after the request is checked and before the work. A
`public_keys` call is one charge for the whole list. `run`
charges the maximum run price before the guest starts, and after the guest
returns credits back what that price did not use:

| Method | Price |
| --- | --- |
| `deploy` | $0.70 plus $1.00 per MB (10⁶ bytes) of Wasm, prorated per byte |
| `prepare` | $0.01 |
| `public_keys` | $0.01 |
| `run` | $0.10 plus `ceil(instructions × 25,000 / 1,000,000)` microcents ($0.000250 per million instructions). The count is `performance_counter(0)` when the guest returns. The charge taken first is both terms at 40 billion instructions, $10.10, and the rest is credited back |

The `prices` query returns these prices. They are constants in the build: no call changes them, and
only a new build can. A deploy or run price is a `u64` count of microcents. The product of the
numerator and the instruction count is computed in 128 bits, then divided, before that `u64` is
returned. The ledger still refuses an amount that does not fit in an `i64` when it converts `Nat`. The $0.25 pointless-claim fee is a constant in the same way. It is not part
of `prices`, because teeVM does not charge it. teeVM does not read the balance before a charge.
`balance_of` shows your balance to you, the ledger's controllers, and teeVM,
and to nobody else, because a run's charge reveals how many instructions your call had used. Two paid
calls from you may overlap. `deploy`, `prepare`, `public_keys`, and `run` ask the ledger to
`charge` without reading the balance first. The ledger refuses that charge when it would leave the
balance below zero, and writes nothing. A pointless-claim fee still applies from zero or below.
A run charges its $10.10 reservation through `charge` before it decrypts the input or compiles the
module. The ledger accepts the debit when the balance after it is zero or above, and then
decryption and the guest run, including when that balance is zero. It refuses the debit when the
result would be negative: nothing is written, the input is not decrypted, the module is not
loaded, and the run stops.
If decryption fails or the guest returns, the unused part is credited back. If the call hits the
instruction limit or traps during the guest, there is no credit. A request that fails its
pre-charge checks (such as bad arguments, non-lowercase public input, or a missing module) is not
charged. An input that does not decrypt is charged and the unused part of the reservation is
refunded (base fee plus instructions used), stopping free HPKE work at teeVM's cost. A module that
does not validate is charged the deploy fee and is not stored. A guest that returns and then fails,
for example a non-zero exit, is charged for the instructions the call had used.

## What you are trusting

teeVM is only as confidential as the subnet it runs on. Keys come from ICP's
[vetKeys](https://internetcomputer.org/docs/building-apps/network-features/vetkeys/introduction),
but the canister decrypts them in its own memory to sign. Private inputs and keys therefore
stay private only if the subnet's nodes keep canister memory sealed in trusted execution
environments. On an ordinary subnet, a node operator could read them. Mainnet creation places
teeVM and the ledger on the public confidential subnet
`re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`. You also trust the canister
code, since a signature attests "this code produced this output", not a mathematical proof.

## Quick start

You need Rust (the pinned toolchain in `rust-toolchain.toml` installs itself) and the
[`icp` CLI](https://github.com/dfinity/icp-cli).

```bash
./scripts/test.sh                 # unit tests and end-to-end tests on PocketIC with real vetKD
icp network start -d && icp deploy  # local deployment of teeVM and its ledger, with the test vetKD key
icp canister call ledger grant "(record { account = principal \"$(icp identity principal)\"; amount = 1_100_000_000 })"  # $11
./scripts/deploy.sh               # mainnet: both canisters, production vetKD key, public confidential subnet
```

`scripts/deploy.sh` runs `icp deploy -e production --subnet re2t4-faa75-v3vhk-kdmdr-uyrkl-aik2l-ixd6u-p3fyr-zlfkc-6c5af-zae`.
That creates teeVM and the ledger on the public confidential subnet when they are not recorded yet.
The ones already deployed are `tacke-5iaaa-aaaay-aae4q-cai` (teeVM) and `thdmq-qqaaa-aaaay-aae4a-cai`
(ledger), both on that subnet, in
[`.icp/data/mappings/production.ids.json`](.icp/data/mappings/production.ids.json). With those IDs,
`./scripts/deploy.sh` upgrades them and keeps stable memory. Stop teeVM and wait until it is
stopped, so no run is in flight, then upgrade the ledger, then teeVM
(`icp canister stop -e production teevm`, then `./scripts/deploy.sh ledger`, then
`./scripts/deploy.sh teevm`). The teeVM on mainnet charges after the guest. This ledger's `charge`
rejects a negative balance, so a live old teeVM can finish a run and then have the debit refused:
the caller gets `BillingFailed` instead of the result, and teeVM is unpaid. A live teeVM must not
call that debit until the upgrade that charges before the guest. A run does not check that
`credit_unused` exists first. Upgrading teeVM alone leaves the older ledger, whose `charge` still applies
below zero and cannot credit the unused part back, so the whole reservation stays. `--subnet` applies when a canister is
created. A canister that already exists stays on its subnet. The script keeps this subnet and the
`production` environment fixed, refuses another subnet, engine, or environment, and refuses
`--mode reinstall`. `icp.yaml` has no subnet field, and `icp deploy` without `--subnet` selects an
application subnet on its own. Local `icp deploy` targets the local network.

The ledger's Ethereum RPC URL may contain an API key. `payment_config` returns that URL only to a
controller. Anonymous callers and everyone else get `Unauthorized`. Outcall errors name the host.
The deployed ledger is upgraded with `./scripts/deploy.sh ledger`, which keeps stable memory. Do
not reinstall. The steps are in [IMPLEMENTATION.md](IMPLEMENTATION.md), in the section "The RPC URL".

`icp deploy` tells each canister the other's ID. The interfaces are in
[`src/teevm/teevm.did`](src/teevm/teevm.did) and [`src/ledger/ledger.did`](src/ledger/ledger.did).

## Learn more

- [DESIGN.md](DESIGN.md): how the pieces fit together, the key hierarchy, and the trust model.
- [IMPLEMENTATION.md](IMPLEMENTATION.md): the decisions that are not obvious from the code,
  including platform limits for vetKeys and Falcon.

This is a first iteration. USDC and USDT are taken at $1.00, a controller withdraws them from deposit
addresses by hand with `withdraw`, and modules cannot be removed. See the limits in
IMPLEMENTATION.md before relying on it.
