package teevm

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"time"
)

type attestationPolicy struct {
	useICCert bool
	pinned    [][]byte
}

// Client talks to teeVM and the credit ledger over IC HTTP.
type Client struct {
	http        icHTTP
	wasm        *wasmModule
	teevm       Principal
	ledger      Principal
	rootKey     RootKey
	identity    Identity
	caller      Principal
	now         func() time.Time
	maxAge      time.Duration
	attestation attestationPolicy
}

// NewMainnet builds a client for mainnet canister ids, https://ic0.app, the mainnet root key,
// and the pinned mainnet Falcon-1024 attestation key.
//
// By default, PublicKeys and Run verify directly against PinnedAttestationKey() without a
// cold-start AttestationKey query, rejecting any unexpected key swap. Call
// WithPinnedAttestationKeys for key rotation or WithICCertificateAttestation to opt into
// IC-certificate verification.
func NewMainnet(ctx context.Context, identity Identity) (*Client, error) {
	teevm, err := ParsePrincipal(MainnetTeevm)
	if err != nil {
		return nil, err
	}
	ledger, err := ParsePrincipal(MainnetLedger)
	if err != nil {
		return nil, err
	}
	client, err := connect(ctx, MainnetURL, teevm, ledger, MainnetRootKey(), identity)
	if err != nil {
		return nil, err
	}
	return client.WithPinnedAttestationKeys(PinnedAttestationKey()), nil
}

func connect(ctx context.Context, url string, teevm, ledger Principal, rootKey RootKey, identity Identity) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if url == "" {
		return nil, argumentError("url is empty")
	}
	if len(rootKey.bytes) != RootKeyLen {
		return nil, argumentError(fmt.Sprintf("IC root key must be %d bytes, got %d", RootKeyLen, len(rootKey.bytes)))
	}
	wasm, err := openModule(ctx)
	if err != nil {
		return nil, err
	}
	if err := setIdentity(wasm, identity); err != nil {
		_ = wasm.close(ctx)
		return nil, err
	}
	if err := setRootKey(wasm, rootKey); err != nil {
		_ = wasm.close(ctx)
		return nil, err
	}
	principalBytes, err := wasm.call(opIdentityPrincipal, nil)
	if err != nil {
		_ = wasm.close(ctx)
		return nil, err
	}
	caller, err := principalFromBytes(principalBytes)
	if err != nil {
		_ = wasm.close(ctx)
		return nil, err
	}
	maxAge := CertificateMaxAge()
	client := &Client{
		wasm:        wasm,
		teevm:       teevm,
		ledger:      ledger,
		rootKey:     rootKey,
		identity:    identity,
		caller:      caller,
		now:         time.Now,
		maxAge:      maxAge,
		attestation: attestationPolicy{useICCert: false, pinned: [][]byte{PinnedAttestationKey().Bytes()}},
	}
	client.http = icHTTP{
		url:      trimURL(url),
		client:   &http.Client{Timeout: 5 * time.Minute},
		wasm:     wasm,
		now:      client.now,
		maxAgeNs: uint64(maxAge.Nanoseconds()),
		rootKey:  rootKey.Bytes(),
	}
	wipeIdentity(&client.identity)
	return client, nil
}

// Close releases the wasm runtime.
func (c *Client) Close(ctx context.Context) error {
	return c.wasm.close(ctx)
}

func (c *Client) withClock(now func() time.Time) *Client {
	c.now = now
	c.http.now = now
	return c
}

// WithCertificateMaxAge replaces the certificate age limit.
func (c *Client) WithCertificateMaxAge(maxAge time.Duration) (*Client, error) {
	ns, err := maxAgeNanos(maxAge)
	if err != nil {
		return nil, err
	}
	c.maxAge = maxAge
	c.http.maxAgeNs = ns
	return c, nil
}

// WithPinnedAttestationKeys configures PublicKeys and Run to verify directly against
// keys without querying attestation_key. Supports key rotation. Passing zero keys fails
// closed. Explicit AttestationKey calls also require the certified key to appear in keys.
func (c *Client) WithPinnedAttestationKeys(keys ...AttestationKey) *Client {
	pinned := make([][]byte, 0, len(keys))
	for _, key := range keys {
		pinned = append(pinned, key.Bytes())
	}
	c.attestation = attestationPolicy{useICCert: false, pinned: pinned}
	return c
}

// WithICCertificateAttestation opts into fetching attestation_key and verifying its IC
// state-tree certificate under the client's root key.
func (c *Client) WithICCertificateAttestation() *Client {
	c.attestation = attestationPolicy{useICCert: true}
	return c
}

// PinnedAttestationKeys returns the client's pinned attestation keys, or nil when
// using IC-certificate mode.
func (c *Client) PinnedAttestationKeys() []AttestationKey {
	if c.attestation.useICCert {
		return nil
	}
	out := make([]AttestationKey, len(c.attestation.pinned))
	for i, key := range c.attestation.pinned {
		out[i] = AttestationKey{bytes: cloneBytes(key)}
	}
	return out
}

func maxAgeNanos(maxAge time.Duration) (uint64, error) {
	if maxAge < 0 {
		return 0, argumentError("certificate max age must not be negative")
	}
	return uint64(maxAge.Nanoseconds()), nil
}

// Caller returns the principal of this client's identity.
func (c *Client) Caller() Principal { return c.caller }

func (c *Client) query(ctx context.Context, canister Principal, method string, args []byte) ([]byte, error) {
	return c.http.query(ctx, canister, method, args)
}

func (c *Client) update(ctx context.Context, canister Principal, method string, args []byte) ([]byte, error) {
	return c.http.update(ctx, canister, method, args)
}

// Prices reads the prices query. The replica signatures are checked. The canister data is uncertified.
func (c *Client) Prices(ctx context.Context) (Prices, error) {
	args, err := c.wasm.call(opCandidEmpty, nil)
	if err != nil {
		return Prices{}, err
	}
	reply, err := c.query(ctx, c.teevm, "prices", args)
	if err != nil {
		return Prices{}, err
	}
	var w writer
	w.blob(reply)
	raw, err := c.wasm.call(opDecodePrices, w.buf)
	if err != nil {
		return Prices{}, err
	}
	r := reader{buf: raw}
	var prices Prices
	fields := []*uint64{
		&prices.DeployBase,
		&prices.DeployPerByte,
		&prices.Prepare,
		&prices.PublicKey,
		&prices.RunBase,
		&prices.RunInstructionNumerator,
		&prices.RunInstructionDenominator,
	}
	for _, field := range fields {
		value, err := r.u64()
		if err != nil {
			return Prices{}, decodeError(err.Error())
		}
		*field = value
	}
	return prices, nil
}

// LedgerBalance returns the caller's ledger balance in microcents.
func (c *Client) LedgerBalance(ctx context.Context) (int64, error) {
	var w writer
	w.blob(c.caller.bytes)
	args, err := c.wasm.call(opCandidPrincipal, w.buf)
	if err != nil {
		return 0, err
	}
	reply, err := c.query(ctx, c.ledger, "balance_of", args)
	if err != nil {
		return 0, err
	}
	var dw writer
	dw.blob(reply)
	raw, err := c.wasm.call(opDecodeBalance, dw.buf)
	if err != nil {
		return 0, err
	}
	r := reader{buf: raw}
	return r.i64()
}

// ModuleMetadata reads the module_metadata query. The replica signatures are checked. The canister data is uncertified.
func (c *Client) ModuleMetadata(ctx context.Context, vk VK) (ModuleMetadata, error) {
	var w writer
	w.blob(vk[:])
	args, err := c.wasm.call(opEncodeMetadata, w.buf)
	if err != nil {
		return ModuleMetadata{}, err
	}
	reply, err := c.query(ctx, c.teevm, "module_metadata", args)
	if err != nil {
		return ModuleMetadata{}, err
	}
	var dw writer
	dw.blob(reply)
	raw, err := c.wasm.call(opDecodeMetadata, dw.buf)
	if err != nil {
		return ModuleMetadata{}, err
	}
	return decodeMetadata(raw)
}

func decodeMetadata(raw []byte) (ModuleMetadata, error) {
	r := reader{buf: raw}
	kind, err := r.u8()
	if err != nil {
		return ModuleMetadata{}, decodeError(err.Error())
	}
	if kind == 0 {
		return ModuleMetadata{Kind: ModuleImmutable}, nil
	}
	version, err := r.u32()
	if err != nil {
		return ModuleMetadata{}, decodeError(err.Error())
	}
	scheme, err := r.str()
	if err != nil {
		return ModuleMetadata{}, decodeError(err.Error())
	}
	publicKey, err := r.blob()
	if err != nil {
		return ModuleMetadata{}, decodeError(err.Error())
	}
	previous, hasPrev, err := r.optionalBlob()
	if err != nil {
		return ModuleMetadata{}, decodeError(err.Error())
	}
	signature, err := r.blob()
	if err != nil {
		return ModuleMetadata{}, decodeError(err.Error())
	}
	meta := ModuleMetadata{
		Kind:      ModuleUpdatable,
		Version:   version,
		Scheme:    SignatureScheme(scheme),
		PublicKey: publicKey,
		Signature: signature,
	}
	if hasPrev {
		meta.PreviousHash = previous
	}
	return meta, nil
}

// AttestationKey fetches the canister attestation key and checks its IC certificate.
func (c *Client) AttestationKey(ctx context.Context) (VerifiedAttestationKey, error) {
	args, err := c.wasm.call(opCandidEmpty, nil)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	reply, err := c.query(ctx, c.teevm, "attestation_key", args)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	var dw writer
	dw.blob(reply)
	raw, err := c.wasm.call(opDecodeAttestationKey, dw.buf)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	r := reader{buf: raw}
	publicKey, err := r.blob()
	if err != nil {
		return VerifiedAttestationKey{}, decodeError(err.Error())
	}
	certificate, err := r.blob()
	if err != nil {
		return VerifiedAttestationKey{}, decodeError(err.Error())
	}
	verified, err := VerifyAttestationKey(publicKey, certificate, c.teevm, c.rootKey, c.now(), c.maxAge)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	if !c.attestation.useICCert {
		matched := false
		for _, pinned := range c.attestation.pinned {
			if bytes.Equal(pinned, verified.publicKey) {
				matched = true
				break
			}
		}
		if !matched {
			return VerifiedAttestationKey{}, &Error{Kind: KindVerification, Message: "attestation key does not match the pinned key"}
		}
	}
	verified.certificate = append([]byte(nil), certificate...)
	return verified, nil
}

// PublicKeys fetches scheme public keys and checks the Falcon attestation.
func (c *Client) PublicKeys(ctx context.Context, vk VK, signingNonce SigningNonce, schemes []SignatureScheme) (VerifiedPublicKeys, error) {
	if err := c.paid(); err != nil {
		return VerifiedPublicKeys{}, err
	}
	if len(schemes) == 0 {
		schemes = append([]SignatureScheme(nil), DefaultSchemes...)
	}
	var trustedKeys [][]byte
	if c.attestation.useICCert {
		attestation, err := c.AttestationKey(ctx)
		if err != nil {
			return VerifiedPublicKeys{}, err
		}
		trustedKeys = [][]byte{attestation.publicKey}
	} else {
		trustedKeys = c.attestation.pinned
	}
	var w writer
	w.blob(vk[:])
	w.blob(signingNonce[:])
	w.u32(uint32(len(schemes)))
	for _, scheme := range schemes {
		w.str(string(scheme))
	}
	args, err := c.wasm.call(opEncodePublicKeys, w.buf)
	if err != nil {
		return VerifiedPublicKeys{}, err
	}
	reply, err := c.update(ctx, c.teevm, "public_keys", args)
	if err != nil {
		return VerifiedPublicKeys{}, err
	}
	var dw writer
	dw.blob(reply)
	raw, err := c.wasm.call(opDecodePublicKeys, dw.buf)
	if err != nil {
		return VerifiedPublicKeys{}, err
	}
	keys, attest, err := decodeKeyMap(raw)
	if err != nil {
		return VerifiedPublicKeys{}, err
	}
	if len(keys) != len(uniqueSchemes(schemes)) || !VerifyPublicKeysAny(trustedKeys, vk, signingNonce, c.teevm, keys, attest) {
		return VerifiedPublicKeys{}, &Error{Kind: KindVerification, Message: "public_keys attestation did not verify"}
	}
	for _, scheme := range schemes {
		if _, ok := keys[scheme]; !ok {
			return VerifiedPublicKeys{}, &Error{Kind: KindVerification, Message: "public_keys attestation did not verify"}
		}
	}
	return VerifiedPublicKeys{keys: keys, attestation: attest}, nil
}

func uniqueSchemes(schemes []SignatureScheme) map[SignatureScheme]struct{} {
	out := make(map[SignatureScheme]struct{}, len(schemes))
	for _, scheme := range schemes {
		out[scheme] = struct{}{}
	}
	return out
}

func decodeKeyMap(raw []byte) (map[SignatureScheme][]byte, []byte, error) {
	r := reader{buf: raw}
	count, err := r.u32()
	if err != nil {
		return nil, nil, decodeError(err.Error())
	}
	keys := make(map[SignatureScheme][]byte, count)
	for i := uint32(0); i < count; i++ {
		scheme, err := r.str()
		if err != nil {
			return nil, nil, decodeError(err.Error())
		}
		key, err := r.blob()
		if err != nil {
			return nil, nil, decodeError(err.Error())
		}
		keys[SignatureScheme(scheme)] = key
	}
	attest, err := r.blob()
	if err != nil {
		return nil, nil, decodeError(err.Error())
	}
	return keys, attest, nil
}

// Prepare returns the HPKE encryption key for (vk, nonce).
// When the module is not deployed, the error Kind is KindPrepare and EncryptionKey may still be set.
func (c *Client) Prepare(ctx context.Context, vk VK, nonce Nonce) ([]byte, error) {
	if err := c.paid(); err != nil {
		return nil, err
	}
	var w writer
	w.blob(vk[:])
	w.blob(nonce[:])
	args, err := c.wasm.call(opEncodePrepare, w.buf)
	if err != nil {
		return nil, err
	}
	reply, err := c.update(ctx, c.teevm, "prepare", args)
	if err != nil {
		return nil, err
	}
	var dw writer
	dw.blob(reply)
	return c.wasm.call(opDecodePrepare, dw.buf)
}

// Deploy deploys uncompressed wasm as an immutable module and returns the VK.
func (c *Client) Deploy(ctx context.Context, wasm []byte) (VK, error) {
	built, err := Immutable(wasm, false)
	if err != nil {
		return VK{}, err
	}
	return c.DeployBuilt(ctx, built)
}

// DeployGzip deploys gzipped wasm as an immutable module and returns the VK.
func (c *Client) DeployGzip(ctx context.Context, wasm []byte) (VK, error) {
	built, err := Immutable(wasm, true)
	if err != nil {
		return VK{}, err
	}
	return c.DeployBuilt(ctx, built)
}

func (c *Client) DeployBuilt(ctx context.Context, built BuiltDeploy) (VK, error) {
	if err := c.paid(); err != nil {
		return VK{}, err
	}
	stored, err := c.ModuleMetadata(ctx, built.vk)
	var storedPtr *ModuleMetadata
	switch {
	case err == nil:
		storedPtr = &stored
	case isModuleNotFound(err):
	default:
		return VK{}, err
	}
	if err := CheckAgainstStored(storedPtr, built); err != nil {
		return VK{}, err
	}
	reply, err := c.update(ctx, c.teevm, "deploy", built.request)
	if err != nil {
		return VK{}, err
	}
	var dw writer
	dw.blob(reply)
	vkBytes, err := c.wasm.call(opDecodeDeploy, dw.buf)
	if err != nil {
		return VK{}, err
	}
	vk, err := ParseVK(vkBytes)
	if err != nil {
		return VK{}, err
	}
	if vk != built.vk {
		return VK{}, &Error{Kind: KindVerification, Message: "deployed vk did not match the request"}
	}
	return vk, nil
}

// Run loads attested keys, prepares, seals plaintext to the caller, runs, and verifies stdout.
// It draws a prepare nonce, uses 32 zero bytes as the signing nonce, and requests Falcon-1024.
func (c *Client) Run(ctx context.Context, vk VK, plaintext []byte) (VerifiedRun, error) {
	return c.RunWith(ctx, vk, plaintext, RunOptions{})
}

// RunWith is Run with optional nonce, signing nonce, schemes, and expected stdout.
// ExpectedStdout is optional and matches RunRequest.committed. Nil is allowed unless Schemes
// includes ECDSA secp256k1. When ExpectedStdout is set, committed must equal those bytes.
// Signatures are always checked over the response committed bytes.
func (c *Client) RunWith(ctx context.Context, vk VK, plaintext []byte, options RunOptions) (VerifiedRun, error) {
	if err := c.paid(); err != nil {
		return VerifiedRun{}, err
	}
	schemes := options.Schemes
	if len(schemes) == 0 {
		schemes = append([]SignatureScheme(nil), DefaultSchemes...)
	}
	if options.ExpectedStdout != nil && len(options.ExpectedStdout) > StdoutLimit {
		return VerifiedRun{}, argumentError(fmt.Sprintf("expected stdout must be at most %d bytes, got %d", StdoutLimit, len(options.ExpectedStdout)))
	}
	if containsScheme(schemes, SchemeEcdsaSecp256k1) {
		if options.ExpectedStdout == nil {
			return VerifiedRun{}, argumentError("ecdsa-secp256k1 requires expected stdout")
		}
		if len(options.ExpectedStdout) != 32 {
			return VerifiedRun{}, argumentError(fmt.Sprintf("ecdsa-secp256k1 requires a 32-byte digest, got %d", len(options.ExpectedStdout)))
		}
		var zw writer
		zw.blob(options.ExpectedStdout)
		flag, err := c.wasm.call(opEcdsaPrehashIsZero, zw.buf)
		if err != nil {
			return VerifiedRun{}, err
		}
		if len(flag) == 1 && flag[0] == 1 {
			return VerifiedRun{}, argumentError("ecdsa-secp256k1 rejects a zero digest")
		}
	}
	var nonce Nonce
	if options.Nonce != nil {
		nonce = *options.Nonce
	} else if _, err := rand.Read(nonce[:]); err != nil {
		return VerifiedRun{}, transportError(err.Error())
	}
	var signingNonce SigningNonce
	if options.SigningNonce != nil {
		signingNonce = *options.SigningNonce
	}
	keys, err := c.PublicKeys(ctx, vk, signingNonce, schemes)
	if err != nil {
		return VerifiedRun{}, err
	}
	encryptionKey, err := c.Prepare(ctx, vk, nonce)
	if err != nil {
		return VerifiedRun{}, err
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return VerifiedRun{}, transportError(err.Error())
	}
	encrypted, err := Seal(encryptionKey, vk, nonce, c.caller, plaintext, seed)
	if err != nil {
		return VerifiedRun{}, err
	}
	var w writer
	w.blob(vk[:])
	w.blob(nonce[:])
	w.blob(encrypted)
	w.u32(uint32(len(schemes)))
	for _, scheme := range schemes {
		w.str(string(scheme))
	}
	w.blob(signingNonce[:])
	w.optionalBlob(options.ExpectedStdout, options.ExpectedStdout != nil)
	args, err := c.wasm.call(opEncodeRun, w.buf)
	if err != nil {
		return VerifiedRun{}, err
	}
	reply, err := c.update(ctx, c.teevm, "run", args)
	if err != nil {
		return VerifiedRun{}, err
	}
	var dw writer
	dw.blob(reply)
	raw, err := c.wasm.call(opDecodeRun, dw.buf)
	if err != nil {
		return VerifiedRun{}, err
	}
	committed, signatures, err := decodeRun(raw)
	if err != nil {
		return VerifiedRun{}, err
	}
	if options.ExpectedStdout != nil && !bytes.Equal(committed, options.ExpectedStdout) {
		return VerifiedRun{}, &Error{Kind: KindVerification, Message: "stdout did not match the expected bytes"}
	}
	for _, scheme := range schemes {
		signature, ok := signatures[scheme]
		if !ok {
			return VerifiedRun{}, &Error{Kind: KindVerification, Message: fmt.Sprintf("%s signature did not verify", scheme)}
		}
		publicKey, ok := keys.keys[scheme]
		if !ok || !VerifyStdout(scheme, publicKey, committed, signature) {
			return VerifiedRun{}, &Error{Kind: KindVerification, Message: fmt.Sprintf("%s signature did not verify", scheme)}
		}
	}
	for scheme := range signatures {
		if !containsScheme(schemes, scheme) {
			return VerifiedRun{}, &Error{Kind: KindVerification, Message: fmt.Sprintf("%s signature did not verify", scheme)}
		}
	}
	return VerifiedRun{committed: committed, signatures: signatures, publicKeys: keys.keys, attestation: keys.attestation}, nil
}

func decodeRun(raw []byte) ([]byte, map[SignatureScheme][]byte, error) {
	r := reader{buf: raw}
	committed, err := r.blob()
	if err != nil {
		return nil, nil, decodeError(err.Error())
	}
	count, err := r.u32()
	if err != nil {
		return nil, nil, decodeError(err.Error())
	}
	signatures := make(map[SignatureScheme][]byte, count)
	for i := uint32(0); i < count; i++ {
		scheme, err := r.str()
		if err != nil {
			return nil, nil, decodeError(err.Error())
		}
		signature, err := r.blob()
		if err != nil {
			return nil, nil, decodeError(err.Error())
		}
		signatures[SignatureScheme(scheme)] = signature
	}
	return committed, signatures, nil
}

func (c *Client) paid() error {
	if c.caller.IsAnonymous() {
		return &Error{Kind: KindAnonymous, Message: "anonymous principal cannot call a paid method"}
	}
	return nil
}

func containsScheme(schemes []SignatureScheme, want SignatureScheme) bool {
	for _, scheme := range schemes {
		if scheme == want {
			return true
		}
	}
	return false
}
