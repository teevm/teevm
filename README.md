# teeVM

teeVM is an Internet Computer canister that runs a program on private input and signs what the
program prints. Run on a confidential (TEE-backed) ICP subnet, it behaves like an emulated zkVM.
You don't get a zero-knowledge proof. You get a signature from a key that exists only inside the
canister and belongs to one exact Wasm module. Anyone holding that module's public key can check
that an output came from that module, without ever seeing the private input.

## How it works

Programs are ordinary command-line programs compiled to WASI preview 1 (`wasm32-wasip1`).

1. **Deploy** the program. teeVM checks that it is a valid WASI command module, stores it, and
   creates a signing key for every supported algorithm. The module's BLAKE3 hash is its **VK**.
   Deploy returns the VK and each algorithm's public key. `public_key` returns one of those keys
   again, and fails if that module is not deployed.
2. **Prepare** a run: send the VK and a fresh 256-bit nonce, and get back an encryption key for
   the private input. This works before the module is deployed. You get a "not deployed" error
   together with the key, so you can encrypt early.
3. **Run** the program. teeVM decrypts the private input inside the canister and runs the program:

   | The program sees | Comes from |
   | --- | --- |
   | stdin | the decrypted private input |
   | its only argument | the optional public input, as hex |
   | stdout | becomes the **committed output** |
   | every clock | always 0; time never advances |

   If you pass a public input, the program's stdout must equal its decoded bytes, or the run fails.
   teeVM returns the committed output and a signature over it. You pick the signature algorithm
   per run, and verify the signature with the public key from deploy.

Signing keys are created when the module is deployed, then kept encrypted. The same module always
signs with the same keys, and a different module can never sign with them. `run` does not create
keys.

Every call is charged to your identity in USD credits. Anonymous calls are refused.

[`guests/sha256-preimage`](guests/sha256-preimage/src/main.rs) is a complete example. It reads a
secret on stdin and prints its SHA-256. Running it with the hash as public input yields a
signature that proves knowledge of the preimage without revealing it.

## Signature algorithms

| `SignatureAlgorithm` | Algorithm | Public key | Signature |
| --- | --- | --- | --- |
| `Ecdsa_Secp256k1` | ECDSA secp256k1 | 33 bytes | 64 bytes |
| `Schnorr_Secp256k1` | Schnorr BIP-340 secp256k1 | 32 bytes | 64 bytes |
| `Ed25519` | Ed25519 | 32 bytes | 64 bytes |
| `Falcon_1024` | Falcon-1024 (FN-DSA) | 1793 bytes | 1280 bytes |

## Credits

Credits are USD balances kept by a separate ledger canister, one per principal, counted in
picodollars (10¹² is $1.00). You buy them, or a controller of the ledger, or a granter a controller
assigns with `set_granters`, grants them. To buy:

- **ICP:** approve the ledger canister on the ICP ledger, then call `buy_with_icp`.
- **BTC:** send to your address from `btc_deposit_address`, then call `claim_btc` once it is
  confirmed.
- **ETH, USDC, or USDT on Ethereum:** send to your address from `eth_deposit_address`, then call
  `claim_eth` with the transaction hash once its block is finalized.

The ledger converts at USD rates its controllers set (`rates` lists them) and credits each deposit
once. teeVM charges each call once, after checking the request and before doing the work:

| Method | Price until a controller changes it with `set_prices` |
| --- | --- |
| `deploy` | $0.70 plus $1.00 per MB (10⁶ bytes) of Wasm, prorated per byte |
| `prepare` | $0.01 |
| `public_key` | $0.01 |
| `run` | $0.10 plus $0.01 per mega-fuel (10⁶ Wasmi fuel) you declare in `mega_fuel_limit`, 1 to 300 |

`get_prices` returns the current prices. Credits you bought must cover each call's whole price. Once
your account has received a grant, one call may take it below zero; after that, every call is
refused until a grant covers the debt. A request that fails its checks, such as a
module that does not validate or an input that does not decrypt, is not charged. A guest that
fails after it started, for example by running out of fuel, is.

## What you are trusting

teeVM is only as confidential as the subnet it runs on. Keys come from ICP's
[vetKeys](https://internetcomputer.org/docs/building-apps/network-features/vetkeys/introduction),
but the canister decrypts them in its own memory to sign. Private inputs and keys therefore
stay private only if the subnet's nodes keep canister memory sealed in trusted execution
environments. On an ordinary subnet, a node operator could read them. You also trust the canister
code, since a signature attests "this code produced this output", not a mathematical proof.

## Quick start

You need Rust (the pinned toolchain in `rust-toolchain.toml` installs itself) and the
[`icp` CLI](https://github.com/dfinity/icp-cli).

```bash
./scripts/test.sh                 # unit tests and end-to-end tests on PocketIC with real vetKD
icp network start -d && icp deploy  # local deployment of teeVM and its ledger, with the test vetKD key
icp canister call ledger grant "(record { account = principal \"$(icp identity principal)\"; amount = 10_000_000_000_000 })"  # $10
icp deploy -e production          # mainnet, with the production vetKD key
```

`icp deploy` tells each canister the other's ID. The interfaces are in
[`src/teevm/teevm.did`](src/teevm/teevm.did) and [`src/ledger/ledger.did`](src/ledger/ledger.did).

## Learn more

- [DESIGN.md](DESIGN.md): how the pieces fit together, the key hierarchy, and the trust model.
- [IMPLEMENTATION.md](IMPLEMENTATION.md): the decisions that are not obvious from the code,
  including platform limits for vetKeys and Falcon.

This is a first iteration. Rates are set by hand, purchased funds are not moved on yet, and modules
cannot be removed. See the limits in IMPLEMENTATION.md before relying on it.
