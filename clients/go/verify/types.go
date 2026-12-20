package verify

import "fmt"

const (
	// MainnetTeevm is the mainnet teeVM canister id.
	MainnetTeevm = "tacke-5iaaa-aaaay-aae4q-cai"
	// AttestationKeyLen is the length in bytes of a Falcon-1024 attestation verifying key.
	AttestationKeyLen = 1793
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

// MainnetAttestationKey returns the hardcoded mainnet teeVM Falcon-1024 attestation key.
func MainnetAttestationKey() []byte {
	mod, err := sharedModule()
	if err != nil {
		return nil
	}
	bytes, err := mod.call(opMainnetAttestationKey, nil)
	if err != nil {
		return nil
	}
	return bytes
}

// PinnedAttestationKey returns the build-time pinned Falcon-1024 attestation key.
func PinnedAttestationKey() []byte {
	mod, err := sharedModule()
	if err != nil {
		return nil
	}
	bytes, err := mod.call(opPinnedAttestationKey, nil)
	if err != nil {
		return nil
	}
	return bytes
}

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

// PinnedProof is one run checked offline against PinnedAttestationKey().
// Needs no IC certificate, IC root key, or wall clock.
//
// A zero Canister selects MainnetTeevm.
type PinnedProof struct {
	Canister     Principal
	VK           VK
	SigningNonce SigningNonce
	PublicKeys   map[SignatureScheme][]byte
	Attestation  []byte
	Committed    []byte
	Signatures   map[SignatureScheme][]byte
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
