// Package verify checks teeVM runs offline.
//
// It embeds the verify-only teevm-core Wasm build and runs it through wazero. It has no
// HTTP client, IC transport, input sealing, identity, or Candid, so a binary that imports
// only this package links none of them. It builds and tests with CGO_ENABLED=0.
//
// A verified result rests on the IC root key, the subnet certificate, and the teeVM
// attestation key. VerifyProof checks all three for one run. The full client in the parent
// teevm package fetches the inputs that this package checks.
package verify
