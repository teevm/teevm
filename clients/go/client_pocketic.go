//go:build pocketic

package teevm

import "context"

// New builds a client for url, teevm, ledger, and rootKey.
//
// This constructor is compiled only with the pocketic build tag. PublicKeys and Run
// verify directly against the build-time PinnedAttestationKey() without calling
// attestation_key() at runtime.
func New(ctx context.Context, url string, teevm, ledger Principal, rootKey RootKey, identity Identity) (*Client, error) {
	return connect(ctx, url, teevm, ledger, rootKey, identity)
}
