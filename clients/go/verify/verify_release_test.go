//go:build !teevm_test_wasm

package verify

import (
	"bytes"
	"testing"
)

func TestReleaseBuildUsesMainnetAttestationKey(t *testing.T) {
	if !bytes.Equal(PinnedAttestationKey(), MainnetAttestationKey()) {
		t.Fatal("default verify Go build must embed MAINNET_ATTESTATION_KEY without test-overrides")
	}
}
