//go:build !teevm_test_wasm

package verify

import _ "embed"

//go:embed internal/teevm_verify.wasm
var verifyWasm []byte
