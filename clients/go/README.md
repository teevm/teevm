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

`NewMainnet` talks to `https://ic0.app` with the mainnet teeVM canister, the mainnet ledger, the mainnet IC root key, and the pinned mainnet Falcon-1024 attestation key (`PinnedAttestationKey()`). By default, `PublicKeys` and `Run` verify directly against the pinned key without a cold-start `AttestationKey` query and reject unexpected key swaps. Call `WithPinnedAttestationKeys(...)` for rotation or `WithICCertificateAttestation()` to opt into IC-certificate fetching.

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

Query replies are accepted only after the node signatures verify under subnet keys from a certified `read_state` tree. Update replies are accepted only after the IC certificate verifies, including the fail-closed delegation range check. `AttestationKey`, `PublicKeys`, and `Run` already verify their replies. Repeat all three checks in one call with `VerifyProof`, or call `VerifyAttestationKey`, `VerifyPublicKeys`, and `VerifyStdout` separately.

If you only verify proofs, import `github.com/teevm/teevm/clients/go/verify`. That package embeds the pinned verify-only Wasm guest (`internal/teevm_verify.wasm`, built by `scripts/build-go-wasm.sh` without `prove` or `ic-cert`) and has no `net/http`, `crypto/tls`, `crypto/rand`, IC certificate / BLS12-381 / CBOR verification, wall-clock `time` dependency, IC transport, or sealing code.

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

A zero `Canister` selects `MainnetTeevm`. Nil `AttestationKey` and `AttestationKeys` select `PinnedAttestationKey()`. Set `AttestationKey` for a runtime override or `AttestationKeys` for a key rotation list. Full IC-certificate verification (`VerifyProof`, `VerifyAttestationKey`) remains in `github.com/teevm/teevm/clients/go`.

## PocketIC

Build the canisters, the example guest, and the wasm helper, then:

```bash
CGO_ENABLED=0 go test -tags pocketic -timeout 15m
```

The `pocketic` tag compiles `New` for PocketIC. Production `go test ./...` does not export `New`.

`scripts/test-go.sh` builds those artifacts and runs the unit tests and the PocketIC test.
