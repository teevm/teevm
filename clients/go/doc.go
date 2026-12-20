// Package teevm is a Go client for the teeVM canister.
//
// Crypto, Candid, identity signing, IC envelope encode and decode, and
// certificate verification run in embedded teevm-core Wasm through wazero.
// HTTP uses net/http. The module builds and tests with CGO_ENABLED=0.
//
// For offline verification without net/http, IC transport, or sealing code,
// import github.com/teevm/teevm/clients/go/verify.
//
// A verified result rests on the IC root key, the subnet certificate, and the
// teeVM attestation key. Query replies must carry node signatures under the
// certified subnet keys. Prices and ModuleMetadata are otherwise uncertified
// canister data.
package teevm
