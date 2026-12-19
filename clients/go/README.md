# teevm Go client

This module is the Go client for teeVM. Crypto, Candid encoding, identity signing, IC envelopes, and certificate verification run in embedded teevm-core Wasm through wazero. HTTP uses `net/http`. The module builds and tests with `CGO_ENABLED=0`.

## Build

From the repository root:

```bash
bash scripts/build-go-wasm.sh
cd clients/go
CGO_ENABLED=0 go test ./...
```

`scripts/build-go-wasm.sh` compiles `teevm-core-wasm` for `wasm32-unknown-unknown` and copies the guest to the path `//go:embed` reads. The compiled `.wasm` is not committed.

## Use

`NewMainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, and the mainnet IC root key. `New` takes a URL, canister ids, and a `RootKey` for PocketIC or another network.

Paid calls need a non-anonymous identity. Load an Ed25519 seed or a secp256k1 secret.

```go
identity := teevm.Ed25519(seed)
client, err := teevm.NewMainnet(ctx, identity)
```

`Ed25519` and `Secp256k1` keep the secret until `New` copies it into the wasm guest.

## Deploy

Build a deploy with `Immutable`, `UpdatableFirst`, or `UpdatableReplace`, then call `Client.Deploy`.

```go
built, err := teevm.Immutable(wasm, false)
vk, err := client.Deploy(ctx, built)
```

## Sealed run

`Client.Run` loads attested public keys, prepares, seals the plaintext to the caller, runs the guest, and checks each signature over `committed`.

`ExpectedStdout` is optional and matches `RunRequest.committed`. Leave it nil unless you need the canister to require those exact stdout bytes. ECDSA secp256k1 requires a 32-byte non-zero `ExpectedStdout`. When `ExpectedStdout` is set, `Run` also checks that `committed` equals those bytes.

```go
ran, err := client.Run(ctx, teevm.RunInput{
    VK: vk,
    Nonce: nonce,
    SigningNonce: signingNonce,
    Plaintext: privateInput,
    Schemes: []teevm.SignatureScheme{teevm.SchemeEd25519},
})
```

Seal to `Client.Caller`. That principal is the immediate caller of `run`.

`Prepare` returns the encryption key. When the module is not deployed, the error Kind is `KindPrepare` and `EncryptionKey` may still be set.

## Offline verification

Query replies are accepted only after the node signatures verify under subnet keys from a certified `read_state` tree. Update replies are accepted only after the IC certificate verifies, including the fail-closed delegation range check. `AttestationKey`, `PublicKeys`, and `Run` already verify their replies. Repeat the checks later with `VerifyAttestationKey`, `VerifyPublicKeys`, and `VerifyStdout`.

## PocketIC

Build the canisters, the example guest, and the wasm helper, then:

```bash
CGO_ENABLED=0 go test -tags pocketic -timeout 15m
```

`scripts/test-go.sh` builds those artifacts and runs the unit tests and the PocketIC test.
