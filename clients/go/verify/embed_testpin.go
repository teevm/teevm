//go:build teevm_test_wasm

package verify

import _ "embed"

//go:embed internal/teevm_verify_test.wasm
var verifyWasm []byte
