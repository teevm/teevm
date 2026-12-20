package verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
)

type schemeHex struct {
	Scheme string `json:"scheme"`
	Bytes  string `json:"bytes"`
}

// proofVector is ../testdata/proof-vector.json: one run signed by test IC and teeVM keys.
type proofVector struct {
	AttestationKey string      `json:"attestationKey"`
	CanisterID     string      `json:"canisterId"`
	VK             string      `json:"vk"`
	SigningNonce   string      `json:"signingNonce"`
	PublicKeys     []schemeHex `json:"publicKeys"`
	Attestation    string      `json:"attestation"`
	Committed      string      `json:"committed"`
	Signatures     []schemeHex `json:"signatures"`
}

func validPinnedProof(t *testing.T) PinnedProof {
	t.Helper()
	raw, err := os.ReadFile("../testdata/proof-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v proofVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	schemes := func(list []schemeHex) map[SignatureScheme][]byte {
		out := make(map[SignatureScheme][]byte, len(list))
		for _, item := range list {
			out[SignatureScheme(item.Scheme)] = unhex(item.Bytes)
		}
		return out
	}
	canister, err := ParsePrincipal(v.CanisterID)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := ParseVK(unhex(v.VK))
	if err != nil {
		t.Fatal(err)
	}
	return PinnedProof{
		Canister:       canister,
		AttestationKey: unhex(v.AttestationKey),
		VK:             vk,
		SigningNonce:   SigningNonce(unhex(v.SigningNonce)),
		PublicKeys:     schemes(v.PublicKeys),
		Attestation:    unhex(v.Attestation),
		Committed:      unhex(v.Committed),
		Signatures:     schemes(v.Signatures),
	}
}

func wantError(t *testing.T, err error, kind Kind, message string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("got %v, want *Error", err)
	}
	if e.Kind != kind || e.Message != message {
		t.Fatalf("got kind %d %q, want kind %d %q", e.Kind, e.Message, kind, message)
	}
}

func flip(b []byte, at int) {
	if at < 0 {
		at += len(b)
	}
	b[at] ^= 1
}

func TestMainnetAndPinnedAttestationKey(t *testing.T) {
	rawHex, err := os.ReadFile("../../rust/teevm-core/src/mainnet_attestation_key.hex")
	if err != nil {
		t.Fatal(err)
	}
	wantKey, err := hex.DecodeString(strings.TrimSpace(string(rawHex)))
	if err != nil {
		t.Fatal(err)
	}
	key := MainnetAttestationKey()
	if got := len(key.Bytes()); got != AttestationKeyLen {
		t.Fatalf("mainnet attestation key is %d bytes", got)
	}
	if !bytes.Equal(key.Bytes(), wantKey) {
		t.Fatal("mainnet attestation key does not match teevm-core pin file")
	}
	if !bytes.Equal(PinnedAttestationKey().Bytes(), key.Bytes()) {
		t.Fatal("default pinned key does not match mainnet key")
	}
	parsed, err := ParseAttestationKey(key.Bytes())
	if err != nil || !bytes.Equal(parsed.Bytes(), key.Bytes()) {
		t.Fatalf("parse mainnet attestation key: %v", err)
	}
	_, err = ParseAttestationKey([]byte{1, 2, 3})
	wantError(t, err, KindArgument, "attestation key must be 1793 bytes, got 3")
}

func TestVerifyPinnedProofAcceptsOverrideAndRotation(t *testing.T) {
	proof := validPinnedProof(t)
	want := validPinnedProof(t)
	run, err := VerifyPinnedProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(run.Committed(), want.Committed) {
		t.Fatal("committed mismatch")
	}
	if !maps.EqualFunc(run.Signatures(), want.Signatures, bytes.Equal) {
		t.Fatal("signatures mismatch")
	}
	if !maps.EqualFunc(run.PublicKeys(), want.PublicKeys, bytes.Equal) {
		t.Fatal("public keys mismatch")
	}
	if !bytes.Equal(run.Attestation(), want.Attestation) {
		t.Fatal("attestation mismatch")
	}
	flip(proof.Committed, 0)
	if !bytes.Equal(run.Committed(), want.Committed) {
		t.Fatal("VerifiedRun shares bytes with the proof")
	}

	rotated := validPinnedProof(t)
	rotated.AttestationKeys = [][]byte{MainnetAttestationKey().Bytes(), rotated.AttestationKey}
	rotated.AttestationKey = nil
	if _, err := VerifyPinnedProof(rotated); err != nil {
		t.Fatalf("key rotation list rejected: %v", err)
	}
}

func TestVerifyPinnedProofRejectsTamperingAndDefaults(t *testing.T) {
	other, err := ParsePrincipal("aaaaa-aa")
	if err != nil {
		t.Fatal(err)
	}
	const attestation = "public_keys attestation did not verify"
	cases := []struct {
		name    string
		tamper  func(p *PinnedProof)
		kind    Kind
		message string
	}{
		{"default mainnet pin rejects test key", func(p *PinnedProof) { p.AttestationKey = nil }, KindVerification, attestation},
		{"empty key list fails closed", func(p *PinnedProof) { p.AttestationKey = nil; p.AttestationKeys = [][]byte{} }, KindVerification, attestation},
		{"default mainnet canister rejects test canister", func(p *PinnedProof) { p.Canister = Principal{} }, KindVerification, attestation},
		{"other canister", func(p *PinnedProof) { p.Canister = other }, KindVerification, attestation},
		{"wrong attestation key", func(p *PinnedProof) { flip(p.AttestationKey, 100) }, KindVerification, attestation},
		{"conflicting key fields", func(p *PinnedProof) { p.AttestationKeys = [][]byte{p.AttestationKey} }, KindArgument, "set either AttestationKey or AttestationKeys, not both"},
		{"attestation", func(p *PinnedProof) { flip(p.Attestation, 10) }, KindVerification, attestation},
		{"public key", func(p *PinnedProof) { flip(p.PublicKeys[SchemeEd25519], 0) }, KindVerification, attestation},
		{"vk", func(p *PinnedProof) { flip(p.VK[:], 0) }, KindVerification, attestation},
		{"signing nonce", func(p *PinnedProof) { flip(p.SigningNonce[:], 0) }, KindVerification, attestation},
		{"falcon signature", func(p *PinnedProof) { flip(p.Signatures[SchemeFnDsa1024V040], 5) }, KindVerification, "fn-dsa-1024-v0-4-0 signature did not verify"},
		{"ed25519 signature", func(p *PinnedProof) { flip(p.Signatures[SchemeEd25519], 0) }, KindVerification, "ed25519 signature did not verify"},
		{"missing signature", func(p *PinnedProof) { delete(p.Signatures, SchemeSchnorrSecp256k1) }, KindVerification, "schnorr-secp256k1 signature did not verify"},
		{"stdout", func(p *PinnedProof) { flip(p.Committed, 0) }, KindVerification, "ecdsa-secp256k1 signature did not verify"},
		{"unknown signature scheme", func(p *PinnedProof) { p.Signatures["bogus"] = []byte{1} }, KindArgument, "unknown scheme bogus"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proof := validPinnedProof(t)
			tc.tamper(&proof)
			_, err := VerifyPinnedProof(proof)
			wantError(t, err, tc.kind, tc.message)
		})
	}
}

func TestVerifyStepsAcceptValidRun(t *testing.T) {
	proof := validPinnedProof(t)
	if !VerifyPublicKeys(proof.AttestationKey, proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, proof.Attestation) {
		t.Fatal("public keys did not verify")
	}
	if !VerifyPublicKeysAny([][]byte{MainnetAttestationKey().Bytes(), proof.AttestationKey}, proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, proof.Attestation) {
		t.Fatal("public keys rotation list did not verify")
	}
	if VerifyPublicKeys(nil, proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, proof.Attestation) {
		t.Fatal("default mainnet key verified test attestation")
	}
	if VerifyPublicKeysAny(nil, proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, proof.Attestation) {
		t.Fatal("empty key list verified attestation")
	}
	badAttestation := bytes.Clone(proof.Attestation)
	flip(badAttestation, 10)
	if VerifyPublicKeys(proof.AttestationKey, proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, badAttestation) {
		t.Fatal("tampered attestation verified")
	}

	for scheme, publicKey := range proof.PublicKeys {
		signature := proof.Signatures[scheme]
		if !VerifyStdout(scheme, publicKey, proof.Committed, signature) {
			t.Fatalf("%s stdout did not verify", scheme)
		}
		flipped := bytes.Clone(signature)
		flip(flipped, 0)
		if VerifyStdout(scheme, publicKey, proof.Committed, flipped) {
			t.Fatalf("%s flipped signature verified", scheme)
		}
	}
}

func TestEmbeddedGuestIsVerifyOnly(t *testing.T) {
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	t.Cleanup(func() { _ = rt.Close(ctx) })
	compiled, err := rt.CompileModule(ctx, verifyWasm)
	if err != nil {
		t.Fatal(err)
	}
	if imports := compiled.ImportedFunctions(); len(imports) != 0 {
		t.Fatalf("verify guest imports %d host functions", len(imports))
	}

	mod, err := sharedModule()
	if err != nil {
		t.Fatal(err)
	}
	var excludedOps []int32
	for op := int32(1); op <= 32; op++ {
		excludedOps = append(excludedOps, op)
	}
	// IC-certificate ops (36, 42, 43, 49) and prove-only ops (45..48) are absent.
	excludedOps = append(excludedOps, 36, 42, 43, 45, 46, 47, 48, 49)
	for _, op := range excludedOps {
		_, err := mod.call(op, nil)
		wantError(t, err, KindDecode, fmt.Sprintf("unknown wasm op %d", op))
	}
}

func TestDependenciesExcludeNetworkClientAndWallClock(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not on PATH")
	}
	out, err := exec.Command(gobin, "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		switch dep {
		case "net/http", "crypto/tls", "crypto/rand", "github.com/teevm/teevm/clients/go":
			t.Errorf("verify depends on %s", dep)
		}
	}
	direct, err := exec.Command(gobin, "list", "-f", "{{join .Imports \" \"}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range strings.Fields(string(direct)) {
		if imp == "time" {
			t.Errorf("verify directly imports wall-clock package %s", imp)
		}
	}
}

func TestModuleHashMatchesKnownBlake3(t *testing.T) {
	got, err := ModuleHash([]byte("hello teevm"))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got[:]) != "e9cc6c43fda35d71053ee04a0b8b464a3281a85420d340145bafeff05588363f" {
		t.Fatalf("module hash %x", got)
	}
}

func TestPrincipalRoundTrip(t *testing.T) {
	p, err := ParsePrincipal(MainnetTeevm)
	if err != nil {
		t.Fatal(err)
	}
	if p.String() != MainnetTeevm {
		t.Fatalf("principal text %s", p)
	}
	again, err := PrincipalFromBytes(p.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if again.String() != MainnetTeevm {
		t.Fatalf("principal from bytes %s", again)
	}
	_, err = ParsePrincipal("not a principal")
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindArgument {
		t.Fatalf("got %v", err)
	}
}

func TestVKRejectsWrongLength(t *testing.T) {
	_, err := ParseVK(make([]byte, 31))
	wantError(t, err, KindArgument, "vk must be 32 bytes, got 31")
}
