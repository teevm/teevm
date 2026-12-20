//go:build pocketic

package teevm

import "context"

// New builds a client for url, teevm, ledger, rootKey, and a verified pinned attestationKey.
//
// This constructor is compiled only with the pocketic build tag. Custom and PocketIC clients
// verify public_keys directly against attestationKey without calling attestation_key() at runtime.
func New(ctx context.Context, url string, teevm, ledger Principal, rootKey RootKey, attestationKey AttestationKey, identity Identity) (*Client, error) {
	client, err := connect(ctx, url, teevm, ledger, rootKey, identity)
	if err != nil {
		return nil, err
	}
	return client.WithPinnedAttestationKeys(attestationKey), nil
}
