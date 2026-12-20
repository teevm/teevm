package verify

import (
	"fmt"
	"time"
)

const (
	// MainnetTeevm is the mainnet teeVM canister id.
	MainnetTeevm = "tacke-5iaaa-aaaay-aae4q-cai"
	// RootKeyLen is the length in bytes of a DER-encoded IC BLS12-381 root public key.
	RootKeyLen = 133
)

// Principal is an Internet Computer principal.
type Principal struct {
	bytes []byte
	text  string
}

// Bytes returns the principal bytes.
func (p Principal) Bytes() []byte { return cloneBytes(p.bytes) }

// String returns the textual principal.
func (p Principal) String() string { return p.text }

// VK is a 32-byte module identifier.
type VK [32]byte

// ParseVK parses a VK from bytes.
func ParseVK(bytes []byte) (VK, error) {
	var vk VK
	if len(bytes) != 32 {
		return vk, argumentError(fmt.Sprintf("vk must be 32 bytes, got %d", len(bytes)))
	}
	copy(vk[:], bytes)
	return vk, nil
}

// Bytes returns the VK bytes.
func (v VK) Bytes() []byte { return cloneBytes(v[:]) }

// SigningNonce is a 32-byte public label mixed into signing-key derivation.
type SigningNonce [32]byte

// SignatureScheme names one stdout signature scheme.
type SignatureScheme string

const (
	// SchemeEcdsaSecp256k1 signs a raw 32-byte prehash.
	SchemeEcdsaSecp256k1 SignatureScheme = "ecdsa-secp256k1"
	// SchemeSchnorrSecp256k1 is BIP-340 over raw stdout.
	SchemeSchnorrSecp256k1 SignatureScheme = "schnorr-secp256k1"
	// SchemeEd25519 is pure Ed25519 over raw stdout.
	SchemeEd25519 SignatureScheme = "ed25519"
	// SchemeFnDsa1024V040 is Falcon-1024 over raw stdout.
	SchemeFnDsa1024V040 SignatureScheme = "fn-dsa-1024-v0-4-0"
)

// AllSchemes is every supported signature scheme.
var AllSchemes = []SignatureScheme{
	SchemeEcdsaSecp256k1,
	SchemeSchnorrSecp256k1,
	SchemeEd25519,
	SchemeFnDsa1024V040,
}

// DefaultSchemes is the scheme set a run signs with when it names none: Falcon-1024.
var DefaultSchemes = []SignatureScheme{SchemeFnDsa1024V040}

// RootKey is a DER-encoded BLS12-381 IC root public key.
type RootKey struct {
	bytes []byte
}

// MainnetRootKey returns the Internet Computer mainnet root key.
func MainnetRootKey() RootKey {
	mod, err := sharedModule()
	if err != nil {
		return RootKey{}
	}
	bytes, err := mod.call(opMainnetRootKey, nil)
	if err != nil {
		return RootKey{}
	}
	return RootKey{bytes: bytes}
}

// ParseRootKey builds a root key from DER bytes.
func ParseRootKey(bytes []byte) (RootKey, error) {
	if len(bytes) != RootKeyLen {
		return RootKey{}, argumentError(fmt.Sprintf("IC root key must be %d bytes, got %d", RootKeyLen, len(bytes)))
	}
	return RootKey{bytes: cloneBytes(bytes)}, nil
}

// Bytes returns the DER root key.
func (k RootKey) Bytes() []byte { return cloneBytes(k.bytes) }

// VerifiedAttestationKey is a Falcon-1024 key whose IC certificate bound certified_data.
type VerifiedAttestationKey struct {
	publicKey   []byte
	certificate []byte
}

// PublicKey returns the certified Falcon-1024 verifying key.
func (v VerifiedAttestationKey) PublicKey() []byte { return cloneBytes(v.publicKey) }

// Certificate returns the CBOR IC certificate from the same attestation_key reply.
func (v VerifiedAttestationKey) Certificate() []byte { return cloneBytes(v.certificate) }

// VerifiedRun is guest stdout whose signatures verified under attested scheme keys.
type VerifiedRun struct {
	committed   []byte
	signatures  map[SignatureScheme][]byte
	publicKeys  map[SignatureScheme][]byte
	attestation []byte
}

// Committed returns the guest stdout that the signatures cover.
func (v VerifiedRun) Committed() []byte { return cloneBytes(v.committed) }

// Signatures returns the stdout signatures.
func (v VerifiedRun) Signatures() map[SignatureScheme][]byte { return cloneKeyMap(v.signatures) }

// PublicKeys returns the attested scheme public keys used to check Signatures.
func (v VerifiedRun) PublicKeys() map[SignatureScheme][]byte { return cloneKeyMap(v.publicKeys) }

// Attestation returns the Falcon-1024 attestation of PublicKeys.
func (v VerifiedRun) Attestation() []byte { return cloneBytes(v.attestation) }

// Proof is one run as an offline verifier receives it. AttestationKey and Certificate come
// from the attestation_key reply, PublicKeys and Attestation from public_keys, and Committed
// and Signatures from run.
//
// A zero RootKey selects MainnetRootKey. A zero MaxAge selects CertificateMaxAge.
type Proof struct {
	AttestationKey []byte
	Certificate    []byte
	Canister       Principal
	RootKey        RootKey
	Now            time.Time
	MaxAge         time.Duration
	VK             VK
	SigningNonce   SigningNonce
	PublicKeys     map[SignatureScheme][]byte
	Attestation    []byte
	Committed      []byte
	Signatures     map[SignatureScheme][]byte
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func cloneKeyMap(in map[SignatureScheme][]byte) map[SignatureScheme][]byte {
	out := make(map[SignatureScheme][]byte, len(in))
	for scheme, key := range in {
		out[scheme] = cloneBytes(key)
	}
	return out
}
