//go:build pocketic

package teevm

import "context"

// New builds a client for url, teevm, ledger, and rootKey.
//
// This constructor is compiled only with the pocketic build tag.
func New(ctx context.Context, url string, teevm, ledger Principal, rootKey RootKey, identity Identity) (*Client, error) {
	return connect(ctx, url, teevm, ledger, rootKey, identity)
}
