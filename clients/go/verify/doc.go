// Package verify checks teeVM runs offline against pinned Falcon-1024
// attestation key(s).
//
// It embeds the verify-only teevm-core Wasm guest and carries no HTTP client,
// IC certificate / BLS / CBOR verification, wall-clock dependency, or sealing code.
// Use github.com/teevm/teevm/clients/go when you need online calls or IC
// state-tree certificate verification.
package verify
