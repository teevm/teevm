# teevm Go client

This module (`github.com/teevm/teevm/clients/go`) is the Go client for teeVM. Crypto, Candid encoding, identity signing, IC envelopes, and transport certificate verification run in embedded `teevm-core` Wasm through wazero. HTTP uses `net/http`. The module builds and tests with `CGO_ENABLED=0`.

## Build

From the repository root:

```bash
bash scripts/build-go-wasm.sh
cd clients/go
CGO_ENABLED=0 go test ./...
```

`scripts/build-go-wasm.sh` compiles `teevm-core-wasm` for `wasm32-unknown-unknown` and copies the full guest (`clients/go/internal/teevm_core.wasm`) and verify-only guest (`clients/go/verify/internal/teevm_verify.wasm`) to the paths `//go:embed` reads. The compiled `.wasm` files are not committed.

## Trust assumptions

Confidentiality of private inputs and signing keys rests on running teeVM inside an emulated TEE on the ICP confidential subnet, plus the build-time pinned mainnet Falcon-1024 attestation key (`PinnedAttestationKey()`).

Query replies are accepted only after the node signatures verify under subnet keys from a certified `read_state` tree. Update replies are accepted only after the IC certificate verifies, including the fail-closed delegation range check. `Prices` and `ModuleMetadata` return uncertified canister data. Canister controllers can upgrade the canister and read canister memory. See [`DESIGN.md`](../../DESIGN.md#trust-model) for the full trust model.

## Use

`NewMainnet` talks to `https://ic0.app` with the mainnet teeVM canister (`tacke-5iaaa-aaaay-aae4q-cai`), the mainnet ledger (`thdmq-qqaaa-aaaay-aae4a-cai`), the mainnet IC root key, and `PinnedAttestationKey()`. `PublicKeys` and `Run` verify directly against that build-time constant without calling `attestation_key()` at runtime, rejecting unexpected key swaps. If a different key is needed (a custom canister, a different hedge secret, or PocketIC), compile a separate Wasm guest with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>`.

Paid calls need a non-anonymous identity with a credit account on the ledger. Load an Ed25519 seed or a secp256k1 secret.

```go
identity := teevm.Ed25519(seed)
client, err := teevm.NewMainnet(ctx, identity)
if err != nil {
	return err
}
defer client.Close(ctx)
```

`NewMainnet` takes `Identity` by value, copies the secret into the Wasm guest, and wipes only its internal `client.identity` copy. The caller's `Identity` value remains unchanged.

## Immutable programs

`Client.Deploy` takes uncompressed Wasm and deploys an immutable module whose VK is `BLAKE3` of those bytes. Use `Client.DeployGzip` to gzip the wire payload while keeping the same VK.

`Client.Run` loads attested public keys, prepares, seals the plaintext to `Client.Caller()`, runs the guest, and checks each signature over `committed`. The default scheme is `SchemeFnDsa1024V040` (Falcon-1024). The default signing nonce is 32 zero bytes (`SigningNonce{}`). `Run` draws a fresh prepare nonce.

To verify the returned proof offline against the pinned mainnet attestation key, compute the expected VK locally with `ModuleHash(wasm)` rather than trusting an unverified VK, pass it with `SigningNonce{}` to `VerifyPinnedProof` (a zero `Canister` selects `MainnetTeevm`), and compare `checked.Committed()` against your expected output. Private `stdin` is never revealed or included in the proof, so any public inputs a verifier needs to check must be written to stdout by the guest and verified in `checked.Committed()`.

```go
vk, err := client.Deploy(ctx, wasm)
if err != nil {
	return err
}
ran, err := client.Run(ctx, vk, privateInput)
if err != nil {
	return err
}

expectedHash, err := teevm.ModuleHash(wasm)
if err != nil {
	return err
}
checked, err := teevm.VerifyPinnedProof(teevm.PinnedProof{
	VK:           teevm.VK(expectedHash),
	SigningNonce: teevm.SigningNonce{},
	PublicKeys:   ran.PublicKeys(),
	Attestation:  ran.Attestation(),
	Committed:    ran.Committed(),
	Signatures:   ran.Signatures(),
})
if err != nil {
	return err
}
if !bytes.Equal(checked.Committed(), expectedOutput) {
	return errors.New("unexpected committed output")
}
```

`RunWith` takes `RunOptions` for `Nonce`, `SigningNonce`, `Schemes`, and `ExpectedStdout`. `ExpectedStdout` matches `RunRequest.committed`. `SchemeEcdsaSecp256k1` requires a 32-byte non-zero `ExpectedStdout`. When `ExpectedStdout` is set, `RunWith` checks that `committed` equals those bytes. Seal to `Client.Caller()`, because that principal is the immediate caller of `run`.

`Prepare` returns the encryption key. When the module is not deployed, the error `Kind` is `KindPrepare` and `EncryptionKey` may still be set.

## Updatable programs

An updatable module binds its VK to `BLAKE3(scheme_id || developer_public_key)`. Build version 1 with `UpdatableFirst` over `SignedMessage(1, hash1, nil)` and deploy with `Client.DeployBuilt`. Build a newer version with `UpdatableReplace` over `SignedMessage(2, hash2, hash1[:])`, where `hash1` is `ModuleHash(wasmV1)` of the stored Wasm, and deploy with `Client.DeployBuilt`. Pass `true` as the final `gzip` argument to gzip the wire payload.

Version `0` is rejected, a version lower than the stored version is rejected, an equal version replaces the Wasm, and version `0xffffffff` (`math.MaxUint32`) freezes the module. An exact repeat of the stored signed deploy is accepted, including after a freeze.

Run the updatable VK with `Client.Run`, then verify the returned proof offline with `VerifyPinnedProof` using the expected VK computed from the trusted developer verifying key via `UpdatableVK`, and compare `checked.Committed()` against expected outputs and any guest-committed public inputs.

```go
hash1, err := teevm.ModuleHash(wasmV1)
if err != nil {
	return err
}
msg1, err := teevm.SignedMessage(1, hash1, nil)
if err != nil {
	return err
}
sig1 := ed25519.Sign(developerPriv, msg1[:])
first, err := teevm.UpdatableFirst(wasmV1, 1, teevm.SchemeEd25519, developerPub, sig1, false)
if err != nil {
	return err
}
vk, err := client.DeployBuilt(ctx, first)
if err != nil {
	return err
}

hash2, err := teevm.ModuleHash(wasmV2)
if err != nil {
	return err
}
msg2, err := teevm.SignedMessage(2, hash2, hash1[:])
if err != nil {
	return err
}
sig2 := ed25519.Sign(developerPriv, msg2[:])
replace, err := teevm.UpdatableReplace(wasmV2, 2, teevm.SchemeEd25519, developerPub, sig2, hash1[:], false)
if err != nil {
	return err
}
vk, err = client.DeployBuilt(ctx, replace)
if err != nil {
	return err
}

ran, err := client.Run(ctx, vk, privateInput)
if err != nil {
	return err
}

expectedHash, err := teevm.UpdatableVK(teevm.SchemeEd25519, developerPub)
if err != nil {
	return err
}
checked, err := teevm.VerifyPinnedProof(teevm.PinnedProof{
	VK:           teevm.VK(expectedHash),
	SigningNonce: teevm.SigningNonce{},
	PublicKeys:   ran.PublicKeys(),
	Attestation:  ran.Attestation(),
	Committed:    ran.Committed(),
	Signatures:   ran.Signatures(),
})
if err != nil {
	return err
}
if !bytes.Equal(checked.Committed(), expectedOutput) {
	return errors.New("unexpected committed output")
}
```

`Run` takes only the VK, and stdout signatures do not include the Wasm hash. A client cannot pin `Run` to one build of an updatable module, and `ModuleMetadata` is uncertified canister data. Deploy an immutable program when the code must stay fixed.

## Offline verification and verify-only package

`PublicKeys` and `Run` already verify their replies against `PinnedAttestationKey()`. Repeat those checks offline with `VerifyPinnedProof`, `VerifyPublicKeys`, and `VerifyStdout` with no IC certificate, IC root key, or wall clock.

If you only verify proofs, import `github.com/teevm/teevm/clients/go/verify`. That package embeds the pinned verify-only Wasm guest (`verify/internal/teevm_verify.wasm`, built by `scripts/build-go-wasm.sh` without `prove`) and has no `net/http`, `crypto/tls`, `crypto/rand`, IC certificate, BLS12-381, CBOR verification, direct `time` import, IC transport, or sealing code.

```go
expectedHash, err := verify.ModuleHash(wasm)
if err != nil {
	return err
}
checked, err := verify.VerifyPinnedProof(verify.PinnedProof{
	VK:           verify.VK(expectedHash),
	SigningNonce: signingNonce,
	PublicKeys:   publicKeys,
	Attestation:  attestation,
	Committed:    committed,
	Signatures:   signatures,
})
if err != nil {
	return err
}
if !bytes.Equal(checked.Committed(), expectedOutput) {
	return errors.New("unexpected committed output")
}
```

For an updatable program, derive `expectedHash` with `verify.UpdatableVK(verify.SchemeEd25519, developerPub)`. A zero `Canister` selects `MainnetTeevm`. Verification always uses the build-time constant `verify.PinnedAttestationKey()`. You can also run the attestation and stdout checks separately with `verify.VerifyPublicKeys` and `verify.VerifyStdout`.

## PocketIC

Build the canisters, the example guest, and the Wasm helper, then:

```bash
CGO_ENABLED=0 go test -tags pocketic -timeout 15m
```

The `pocketic` tag compiles `New` for PocketIC. Production `go test ./...` does not export `New`. The PocketIC test verifies PocketIC's IC attestation certificate once during setup, confirms the mainnet-pinned Wasm rejects PocketIC's `PublicKeys`, and compiles a separate Wasm guest with `--features test-overrides` and `TEEVM_ATTESTATION_KEY=<verified-hex>` to run the live suite.

`scripts/test-go.sh` builds those artifacts and runs the mainnet-pinned unit tests, test-vector-pinned unit tests, and the PocketIC test.
