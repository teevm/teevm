# teevm Go client

This module is the Go client for teeVM. Crypto, Candid encoding, identity signing, IC envelopes, and transport certificate verification run in embedded teevm-core Wasm through wazero. HTTP uses `net/http`. The module builds and tests with `CGO_ENABLED=0`.

## Build

From the repository root:

```bash
bash scripts/build-go-wasm.sh
cd clients/go
CGO_ENABLED=0 go test ./...
```

`scripts/build-go-wasm.sh` compiles `teevm-core-wasm` for `wasm32-unknown-unknown` and copies the guest to the path `//go:embed` reads. The compiled `.wasm` is not committed.

## Use

`NewMainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, the mainnet IC root key, and the build-time pinned mainnet Falcon-1024 attestation key (`PinnedAttestationKey()`). `PublicKeys` and `Run` verify directly against that build-time constant without calling `attestation_key()` at runtime, rejecting unexpected key swaps. If a different key is needed (a custom canister, a different hedge secret, or PocketIC), compile a separate Wasm guest with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`.

Paid calls need a non-anonymous identity. Load an Ed25519 seed or a secp256k1 secret.

```go
identity := teevm.Ed25519(seed)
client, err := teevm.NewMainnet(ctx, identity)
```

`Ed25519` and `Secp256k1` keep the secret until `NewMainnet` copies it into the wasm guest.

## Deploy

`Client.Deploy` takes uncompressed Wasm and deploys an immutable module.

```go
vk, err := client.Deploy(ctx, wasm)
```

Use `DeployGzip` to gzip the wire payload. Use `DeployBuilt` with `UpdatableFirst` or `UpdatableReplace` for an updatable module.

## Sealed run

`Client.Run` loads attested public keys, prepares, seals the plaintext to the caller, runs the guest, and checks each signature over `committed`. The default scheme is Falcon-1024. The default signing nonce is 32 zero bytes. `Run` draws a fresh prepare nonce.

`RunWith` takes `RunOptions`. `ExpectedStdout` is optional and matches `RunRequest.committed`. ECDSA secp256k1 requires a 32-byte non-zero `ExpectedStdout`. When `ExpectedStdout` is set, `Run` also checks that `committed` equals those bytes.

```go
ran, err := client.Run(ctx, vk, privateInput)
```

Seal to `Client.Caller`. That principal is the immediate caller of `run`.

`Prepare` returns the encryption key. When the module is not deployed, the error Kind is `KindPrepare` and `EncryptionKey` may still be set.

## Offline verification

Query replies are accepted only after the node signatures verify under subnet keys from a certified `read_state` tree. Update replies are accepted only after the IC certificate verifies, including the fail-closed delegation range check. `PublicKeys` and `Run` already verify their replies against `PinnedAttestationKey()`. Repeat those checks offline with `VerifyPinnedProof`, `VerifyPublicKeys`, and `VerifyStdout` with no IC certificate, IC root key, or wall clock.

If you only verify proofs, import `github.com/teevm/teevm/clients/go/verify`. That package embeds the pinned verify-only Wasm guest (`internal/teevm_verify.wasm`, built by `scripts/build-go-wasm.sh` without `prove`) and has no `net/http`, `crypto/tls`, `crypto/rand`, IC certificate / BLS12-381 / CBOR verification, wall-clock `time` dependency, IC transport, or sealing code.

```go
checked, err := verify.VerifyPinnedProof(verify.PinnedProof{
	VK:           vk,
	SigningNonce: signingNonce,
	PublicKeys:   publicKeys,
	Attestation:  attestation,
	Committed:    committed,
	Signatures:   signatures,
})
```

A zero `Canister` selects `MainnetTeevm`. Verification always uses the build-time constant `PinnedAttestationKey()`.

## PocketIC

Build the canisters, the example guest, and the wasm helper, then:

```bash
CGO_ENABLED=0 go test -tags pocketic -timeout 15m
```

The `pocketic` tag compiles `New` for PocketIC. Production `go test ./...` does not export `New`. The PocketIC test verifies PocketIC's IC attestation certificate once during setup, confirms the mainnet-pinned Wasm rejects PocketIC's `PublicKeys`, and compiles a separate Wasm guest with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>` to run the live suite.

`scripts/test-go.sh` builds those artifacts and runs the mainnet-pinned unit tests, test-vector-pinned unit tests, and the PocketIC test.
