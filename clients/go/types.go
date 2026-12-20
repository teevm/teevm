package teevm

import (
	"fmt"
	"time"
)

const (
	// MainnetURL is the Internet Computer mainnet HTTP endpoint.
	MainnetURL = "https://ic0.app"
	// MainnetTeevm is the mainnet teeVM canister id.
	MainnetTeevm = "tacke-5iaaa-aaaay-aae4q-cai"
	// MainnetLedger is the mainnet credit-ledger canister id.
	MainnetLedger = "thdmq-qqaaa-aaaay-aae4a-cai"
	// StdoutLimit is the maximum expected stdout length accepted by Run, in bytes.
	StdoutLimit = 1024 * 1024
	// RootKeyLen is the length in bytes of a DER-encoded IC BLS12-381 root public key.
	RootKeyLen = 133
	// AttestationKeyLen is the length in bytes of a Falcon-1024 attestation verifying key.
	AttestationKeyLen = 1793
)

// Principal is an Internet Computer principal.
type Principal struct {
	bytes []byte
	text  string
}

// Bytes returns the principal bytes.
func (p Principal) Bytes() []byte {
	out := make([]byte, len(p.bytes))
	copy(out, p.bytes)
	return out
}

// String returns the textual principal.
func (p Principal) String() string { return p.text }

// IsAnonymous reports whether p is the anonymous principal.
func (p Principal) IsAnonymous() bool {
	return len(p.bytes) == 1 && p.bytes[0] == 4
}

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
func (v VK) Bytes() []byte {
	out := make([]byte, 32)
	copy(out, v[:])
	return out
}

// Nonce is a 32-byte prepare nonce.
type Nonce [32]byte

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
	out := make([]byte, len(bytes))
	copy(out, bytes)
	return RootKey{bytes: out}, nil
}

// Bytes returns the DER root key.
func (k RootKey) Bytes() []byte {
	out := make([]byte, len(k.bytes))
	copy(out, k.bytes)
	return out
}

// AttestationKey is a validated 1793-byte Falcon-1024 attestation verifying key.
type AttestationKey struct {
	bytes []byte
}

// MainnetAttestationKey returns the hardcoded mainnet teeVM Falcon-1024 attestation key.
func MainnetAttestationKey() AttestationKey {
	mod, err := sharedModule()
	if err != nil {
		return AttestationKey{}
	}
	bytes, err := mod.call(opMainnetAttestationKey, nil)
	if err != nil {
		return AttestationKey{}
	}
	return AttestationKey{bytes: bytes}
}

// PinnedAttestationKey returns the default pinned Falcon-1024 attestation key for this build.
func PinnedAttestationKey() AttestationKey {
	mod, err := sharedModule()
	if err != nil {
		return AttestationKey{}
	}
	bytes, err := mod.call(opPinnedAttestationKey, nil)
	if err != nil {
		return AttestationKey{}
	}
	return AttestationKey{bytes: bytes}
}

// ParseAttestationKey validates raw Falcon-1024 attestation verifying key bytes.
func ParseAttestationKey(bytes []byte) (AttestationKey, error) {
	mod, err := sharedModule()
	if err != nil {
		return AttestationKey{}, err
	}
	var w writer
	w.blob(bytes)
	validated, err := mod.call(opValidateAttestationKey, w.buf)
	if err != nil {
		return AttestationKey{}, err
	}
	return AttestationKey{bytes: validated}, nil
}

// Bytes returns the raw 1793-byte Falcon-1024 verifying key.
func (k AttestationKey) Bytes() []byte {
	return cloneBytes(k.bytes)
}

// Prices is what each paid method costs, in microcents.
type Prices struct {
	DeployBase                uint64
	DeployPerByte             uint64
	Prepare                   uint64
	PublicKey                 uint64
	RunBase                   uint64
	RunInstructionNumerator   uint64
	RunInstructionDenominator uint64
}

// ModuleKind distinguishes immutable and updatable modules.
type ModuleKind int

const (
	// ModuleImmutable binds the VK to the Wasm hash.
	ModuleImmutable ModuleKind = iota
	// ModuleUpdatable binds the VK to a developer verifying key.
	ModuleUpdatable
)

// ModuleMetadata is the uncertified module_metadata reply.
type ModuleMetadata struct {
	Kind         ModuleKind
	Version      uint32
	Scheme       SignatureScheme
	PublicKey    []byte
	PreviousHash []byte
	Signature    []byte
}

// Signed is a developer signature for an updatable module.
type Signed struct {
	Version      uint32
	Scheme       SignatureScheme
	PublicKey    []byte
	PreviousHash []byte
	Signature    []byte
}

// BuiltDeploy is a deploy request whose VK and signature have been checked.
type BuiltDeploy struct {
	vk      VK
	wasm    []byte
	gzip    bool
	signed  *Signed
	request []byte
}

// VK returns the VK this request must produce.
func (b BuiltDeploy) VK() VK { return b.vk }

// RunOptions are optional fields for RunWith.
//
// A nil Nonce draws a fresh prepare nonce. A nil SigningNonce is 32 zero bytes.
// Empty Schemes selects Falcon-1024. ExpectedStdout is RunRequest.committed.
type RunOptions struct {
	Nonce          *Nonce
	SigningNonce   *SigningNonce
	Schemes        []SignatureScheme
	ExpectedStdout []byte
}

// DefaultSchemes is the default run and public-keys scheme set: Falcon-1024.
var DefaultSchemes = []SignatureScheme{SchemeFnDsa1024V040}

// VerifiedAttestationKey is a Falcon-1024 key whose IC certificate bound certified_data.
type VerifiedAttestationKey struct {
	publicKey   []byte
	certificate []byte
}

// PublicKey returns the certified Falcon-1024 verifying key.
func (v VerifiedAttestationKey) PublicKey() []byte {
	out := make([]byte, len(v.publicKey))
	copy(out, v.publicKey)
	return out
}

// Certificate returns the CBOR IC certificate from the same attestation_key reply.
func (v VerifiedAttestationKey) Certificate() []byte {
	out := make([]byte, len(v.certificate))
	copy(out, v.certificate)
	return out
}

// VerifiedPublicKeys are scheme keys whose Falcon attestation verified.
type VerifiedPublicKeys struct {
	keys        map[SignatureScheme][]byte
	attestation []byte
}

// Keys returns the attested scheme public keys.
func (v VerifiedPublicKeys) Keys() map[SignatureScheme][]byte {
	return cloneKeyMap(v.keys)
}

// Attestation returns the Falcon-1024 attestation bytes.
func (v VerifiedPublicKeys) Attestation() []byte {
	out := make([]byte, len(v.attestation))
	copy(out, v.attestation)
	return out
}

// VerifiedRun is guest stdout with verified signatures. When ExpectedStdout was set, Committed
// equals those bytes.
type VerifiedRun struct {
	committed   []byte
	signatures  map[SignatureScheme][]byte
	publicKeys  map[SignatureScheme][]byte
	attestation []byte
}

// Committed returns the guest stdout that the signatures cover.
func (v VerifiedRun) Committed() []byte {
	out := make([]byte, len(v.committed))
	copy(out, v.committed)
	return out
}

// Signatures returns the stdout signatures.
func (v VerifiedRun) Signatures() map[SignatureScheme][]byte {
	return cloneKeyMap(v.signatures)
}

// PublicKeys returns the attested scheme public keys used to check Signatures.
func (v VerifiedRun) PublicKeys() map[SignatureScheme][]byte {
	return cloneKeyMap(v.publicKeys)
}

// Attestation returns the Falcon-1024 attestation of PublicKeys.
func (v VerifiedRun) Attestation() []byte {
	out := make([]byte, len(v.attestation))
	copy(out, v.attestation)
	return out
}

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

// PinnedProof is one run checked offline against pinned Falcon-1024 attestation key(s).
// Needs no IC certificate, IC root key, or wall clock.
//
// A zero Canister selects MainnetTeevm. When both AttestationKey and AttestationKeys
// are nil, PinnedAttestationKey() is used. Set AttestationKey for a single runtime
// override, or AttestationKeys for a key rotation list (a non-nil empty slice fails
// closed). Setting both AttestationKey and AttestationKeys returns KindArgument.
type PinnedProof struct {
	Canister        Principal
	AttestationKey  []byte
	AttestationKeys [][]byte
	VK              VK
	SigningNonce    SigningNonce
	PublicKeys      map[SignatureScheme][]byte
	Attestation     []byte
	Committed       []byte
	Signatures      map[SignatureScheme][]byte
}

func cloneKeyMap(in map[SignatureScheme][]byte) map[SignatureScheme][]byte {
	out := make(map[SignatureScheme][]byte, len(in))
	for scheme, key := range in {
		copied := make([]byte, len(key))
		copy(copied, key)
		out[scheme] = copied
	}
	return out
}

func parse32(field string, bytes []byte) ([32]byte, error) {
	var out [32]byte
	if len(bytes) != 32 {
		return out, argumentError(fmt.Sprintf("%s must be 32 bytes, got %d", field, len(bytes)))
	}
	copy(out[:], bytes)
	return out, nil
}
