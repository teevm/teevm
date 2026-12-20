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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

type schemeHex struct {
	Scheme string `json:"scheme"`
	Bytes  string `json:"bytes"`
}

// proofVector is ../testdata/proof-vector.json: one run signed by test IC and teeVM keys.
type proofVector struct {
	AttestationKey       string      `json:"attestationKey"`
	Certificate          string      `json:"certificate"`
	UncoveredCertificate string      `json:"uncoveredCertificate"`
	CanisterID           string      `json:"canisterId"`
	RootKey              string      `json:"rootKey"`
	NowNs                string      `json:"nowNs"`
	VK                   string      `json:"vk"`
	SigningNonce         string      `json:"signingNonce"`
	PublicKeys           []schemeHex `json:"publicKeys"`
	Attestation          string      `json:"attestation"`
	Committed            string      `json:"committed"`
	Signatures           []schemeHex `json:"signatures"`
}

// validProof returns a fresh copy of the vector run and the delegated certificate whose
// canister range does not cover the canister.
func validProof(t *testing.T) (Proof, []byte) {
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
	root, err := ParseRootKey(unhex(v.RootKey))
	if err != nil {
		t.Fatal(err)
	}
	nowNs, err := strconv.ParseInt(v.NowNs, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := ParseVK(unhex(v.VK))
	if err != nil {
		t.Fatal(err)
	}
	return Proof{
		AttestationKey: unhex(v.AttestationKey),
		Certificate:    unhex(v.Certificate),
		Canister:       canister,
		RootKey:        root,
		Now:            time.Unix(0, nowNs),
		VK:             vk,
		SigningNonce:   SigningNonce(unhex(v.SigningNonce)),
		PublicKeys:     schemes(v.PublicKeys),
		Attestation:    unhex(v.Attestation),
		Committed:      unhex(v.Committed),
		Signatures:     schemes(v.Signatures),
	}, unhex(v.UncoveredCertificate)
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

func TestVerifyProofAcceptsValidRun(t *testing.T) {
	proof, _ := validProof(t)
	want, _ := validProof(t)
	run, err := VerifyProof(proof)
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
}

func TestVerifyProofHonorsMaxAge(t *testing.T) {
	proof, _ := validProof(t)
	proof.Now = proof.Now.Add(time.Hour)
	_, err := VerifyProof(proof)
	wantError(t, err, KindVerification, "IC certificate did not verify")
	proof.MaxAge = 2 * time.Hour
	if _, err := VerifyProof(proof); err != nil {
		t.Fatalf("certificate within MaxAge rejected: %v", err)
	}
}

func TestVerifyProofRejectsTampering(t *testing.T) {
	other, err := ParsePrincipal("aaaaa-aa")
	if err != nil {
		t.Fatal(err)
	}
	const (
		certificate = "IC certificate did not verify"
		binding     = "certified data does not bind the attestation key"
		attestation = "public_keys attestation did not verify"
	)
	cases := []struct {
		name    string
		tamper  func(p *Proof, uncovered []byte)
		kind    Kind
		message string
	}{
		{"certificate", func(p *Proof, _ []byte) { flip(p.Certificate, -1) }, KindVerification, certificate},
		{"uncovered canister range", func(p *Proof, uncovered []byte) { p.Certificate = uncovered }, KindVerification, certificate},
		{"default mainnet root key", func(p *Proof, _ []byte) { p.RootKey = RootKey{} }, KindVerification, certificate},
		{"explicit mainnet root key", func(p *Proof, _ []byte) { p.RootKey = MainnetRootKey() }, KindVerification, certificate},
		{"other canister", func(p *Proof, _ []byte) { p.Canister = other }, KindVerification, certificate},
		{"stale certificate", func(p *Proof, _ []byte) { p.Now = p.Now.Add(CertificateMaxAge() + time.Nanosecond) }, KindVerification, certificate},
		{"short max age", func(p *Proof, _ []byte) { p.MaxAge, p.Now = time.Nanosecond, p.Now.Add(2*time.Nanosecond) }, KindVerification, certificate},
		{"attestation key", func(p *Proof, _ []byte) { flip(p.AttestationKey, 100) }, KindVerification, binding},
		{"attestation", func(p *Proof, _ []byte) { flip(p.Attestation, 10) }, KindVerification, attestation},
		{"public key", func(p *Proof, _ []byte) { flip(p.PublicKeys[SchemeEd25519], 0) }, KindVerification, attestation},
		{"vk", func(p *Proof, _ []byte) { flip(p.VK[:], 0) }, KindVerification, attestation},
		{"signing nonce", func(p *Proof, _ []byte) { flip(p.SigningNonce[:], 0) }, KindVerification, attestation},
		{"falcon signature", func(p *Proof, _ []byte) { flip(p.Signatures[SchemeFnDsa1024V040], 5) }, KindVerification, "fn-dsa-1024-v0-4-0 signature did not verify"},
		{"ed25519 signature", func(p *Proof, _ []byte) { flip(p.Signatures[SchemeEd25519], 0) }, KindVerification, "ed25519 signature did not verify"},
		{"missing signature", func(p *Proof, _ []byte) { delete(p.Signatures, SchemeSchnorrSecp256k1) }, KindVerification, "schnorr-secp256k1 signature did not verify"},
		{"stdout", func(p *Proof, _ []byte) { flip(p.Committed, 0) }, KindVerification, "ecdsa-secp256k1 signature did not verify"},
		{"unknown signature scheme", func(p *Proof, _ []byte) { p.Signatures["bogus"] = []byte{1} }, KindArgument, "unknown scheme bogus"},
		{"negative max age", func(p *Proof, _ []byte) { p.MaxAge = -time.Second }, KindArgument, "certificate max age must not be negative"},
		{"time before epoch", func(p *Proof, _ []byte) { p.Now = time.Unix(-1, 0) }, KindArgument, "now must not be before the Unix epoch"},
		{"zero time", func(p *Proof, _ []byte) { p.Now = time.Time{} }, KindArgument, "now must not be before the Unix epoch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proof, uncovered := validProof(t)
			tc.tamper(&proof, uncovered)
			_, err := VerifyProof(proof)
			wantError(t, err, tc.kind, tc.message)
		})
	}
}

func TestVerifyStepsAcceptValidRun(t *testing.T) {
	proof, _ := validProof(t)
	key, err := VerifyAttestationKey(proof.AttestationKey, proof.Certificate, proof.Canister, proof.RootKey, proof.Now, CertificateMaxAge())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.PublicKey(), proof.AttestationKey) || !bytes.Equal(key.Certificate(), proof.Certificate) {
		t.Fatal("verified attestation key mismatch")
	}
	_, err = VerifyAttestationKey(proof.AttestationKey, proof.Certificate, proof.Canister, RootKey{}, proof.Now, CertificateMaxAge())
	wantError(t, err, KindVerification, "IC certificate did not verify")
	_, err = VerifyAttestationKey(proof.AttestationKey, proof.Certificate, proof.Canister, proof.RootKey, proof.Now, -time.Second)
	wantError(t, err, KindArgument, "certificate max age must not be negative")
	_, err = VerifyAttestationKey(proof.AttestationKey, proof.Certificate, proof.Canister, proof.RootKey, time.Unix(-1, 0), CertificateMaxAge())
	wantError(t, err, KindArgument, "now must not be before the Unix epoch")

	if !VerifyPublicKeys(key.PublicKey(), proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, proof.Attestation) {
		t.Fatal("public keys did not verify")
	}
	badAttestation := bytes.Clone(proof.Attestation)
	flip(badAttestation, 10)
	if VerifyPublicKeys(key.PublicKey(), proof.VK, proof.SigningNonce, proof.Canister, proof.PublicKeys, badAttestation) {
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
	var proveOps []int32
	for op := int32(1); op <= 32; op++ {
		proveOps = append(proveOps, op)
	}
	proveOps = append(proveOps, 45, 46, 47, 48)
	for _, op := range proveOps {
		_, err := mod.call(op, nil)
		wantError(t, err, KindDecode, fmt.Sprintf("unknown wasm op %d", op))
	}
}

func TestDependenciesExcludeNetworkClient(t *testing.T) {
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

func TestRootKeyAndVKRejectWrongLength(t *testing.T) {
	if got := len(MainnetRootKey().Bytes()); got != RootKeyLen {
		t.Fatalf("mainnet root key is %d bytes", got)
	}
	_, err := ParseRootKey([]byte{1, 2, 3})
	wantError(t, err, KindArgument, "IC root key must be 133 bytes, got 3")
	_, err = ParseVK(make([]byte, 31))
	wantError(t, err, KindArgument, "vk must be 32 bytes, got 31")
}
