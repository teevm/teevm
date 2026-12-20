//go:build !teevm_test_wasm

package teevm

import _ "embed"

//go:embed internal/teevm_core.wasm
var coreWasm []byte
