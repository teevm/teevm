package teevm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/teevm/teevm/clients/go/verify"
)

func TestWasmLoads(t *testing.T) {
	mod, err := openModule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mod.close(context.Background()) })
	if _, err := mod.call(opCandidEmpty, nil); err != nil {
		t.Fatal(err)
	}
}

func TestModuleHashMatchesKnownBlake3(t *testing.T) {
	got, err := ModuleHash([]byte("hello teevm"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("e9cc6c43fda35d71053ee04a0b8b464a3281a85420d340145bafeff05588363f")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:], want) {
		t.Fatalf("module hash %x", got)
	}
}

func TestEd25519PrincipalIsStable(t *testing.T) {
	id := Ed25519([32]byte{0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51, 0x51})
	mod, err := openModule(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mod.close(context.Background()) })
	if err := setIdentity(mod, id); err != nil {
		t.Fatal(err)
	}
	first, err := mod.call(opIdentityPrincipal, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := mod.call(opIdentityPrincipal, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("principal changed")
	}
	p, err := principalFromBytes(first)
	if err != nil {
		t.Fatal(err)
	}
	if p.IsAnonymous() || p.String() == "" {
		t.Fatalf("principal %s", p)
	}
}

func TestCandidRoundtripPrices(t *testing.T) {
	mod, err := sharedModule()
	if err != nil {
		t.Fatal(err)
	}
	want := Prices{
		DeployBase:                70,
		DeployPerByte:             1,
		Prepare:                   2,
		PublicKey:                 3,
		RunBase:                   4,
		RunInstructionNumerator:   5,
		RunInstructionDenominator: 6,
	}
	var w writer
	w.u64(want.DeployBase)
	w.u64(want.DeployPerByte)
	w.u64(want.Prepare)
	w.u64(want.PublicKey)
	w.u64(want.RunBase)
	w.u64(want.RunInstructionNumerator)
	w.u64(want.RunInstructionDenominator)
	encoded, err := mod.call(opEncodePrices, w.buf)
	if err != nil {
		t.Fatal(err)
	}
	var dw writer
	dw.blob(encoded)
	raw, err := mod.call(opDecodePrices, dw.buf)
	if err != nil {
		t.Fatal(err)
	}
	r := reader{buf: raw}
	got := Prices{}
	fields := []*uint64{
		&got.DeployBase, &got.DeployPerByte, &got.Prepare, &got.PublicKey,
		&got.RunBase, &got.RunInstructionNumerator, &got.RunInstructionDenominator,
	}
	for _, field := range fields {
		value, err := r.u64()
		if err != nil {
			t.Fatal(err)
		}
		*field = value
	}
	if got != want {
		t.Fatalf("got %+v", got)
	}
}

func TestVerifyStdoutRejectsFlippedSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stdout := []byte("hello teevm")
	sig := ed25519.Sign(priv, stdout)
	if !VerifyStdout(SchemeEd25519, pub, stdout, sig) {
		t.Fatal("valid signature rejected")
	}
	sig[0] ^= 1
	if VerifyStdout(SchemeEd25519, pub, stdout, sig) {
		t.Fatal("flipped signature accepted")
	}
}

func TestRunExpectedStdoutRules(t *testing.T) {
	ctx := context.Background()
	teevmID, err := ParsePrincipal(MainnetTeevm)
	if err != nil {
		t.Fatal(err)
	}
	ledgerID, err := ParsePrincipal(MainnetLedger)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connect(ctx, "http://127.0.0.1:1", teevmID, ledgerID, MainnetRootKey(), Ed25519([32]byte{1}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(ctx) })
	_, err = client.RunWith(ctx, VK{}, nil, RunOptions{
		Schemes: []SignatureScheme{SchemeEcdsaSecp256k1},
	})
	if err == nil {
		t.Fatal("expected ecdsa to require expected stdout")
	}
	if e, ok := err.(*Error); !ok || e.Kind != KindArgument {
		t.Fatalf("got %v", err)
	}
	_, err = client.RunWith(ctx, VK{}, nil, RunOptions{
		Schemes: []SignatureScheme{SchemeEd25519},
	})
	if err == nil {
		t.Fatal("expected transport failure after accepting nil expected stdout")
	}
	if e, ok := err.(*Error); ok && e.Kind == KindArgument {
		t.Fatalf("nil expected stdout rejected: %v", err)
	}
}

func TestAnonymousPaidCallFailsWithoutHTTP(t *testing.T) {
	ctx := context.Background()
	teevm, err := ParsePrincipal(MainnetTeevm)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := ParsePrincipal(MainnetLedger)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connect(ctx, "http://127.0.0.1:1", teevm, ledger, MainnetRootKey(), Anonymous())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(ctx) })
	_, err = client.Deploy(ctx, []byte("wasm"))
	if err == nil {
		t.Fatal("expected anonymous error")
	}
	if e, ok := err.(*Error); !ok || e.Kind != KindAnonymous {
		t.Fatalf("got %v", err)
	}
}

func TestSecp256k1RejectsInvalidSecret(t *testing.T) {
	_, err := Secp256k1([32]byte{})
	if err == nil {
		t.Fatal("expected invalid secp256k1 secret")
	}
	e, ok := err.(*Error)
	if !ok || e.Kind != KindIdentity {
		t.Fatalf("got %v", err)
	}
}

func TestNegativeCertificateMaxAgeRejected(t *testing.T) {
	ctx := context.Background()
	teevmID, err := ParsePrincipal(MainnetTeevm)
	if err != nil {
		t.Fatal(err)
	}
	ledgerID, err := ParsePrincipal(MainnetLedger)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connect(ctx, "http://127.0.0.1:1", teevmID, ledgerID, MainnetRootKey(), Anonymous())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(ctx) })
	if _, err := client.WithCertificateMaxAge(-time.Second); err == nil {
		t.Fatal("expected negative max age error")
	}
}

func TestVerifyQueryRejectsBadInputs(t *testing.T) {
	mod, err := sharedModule()
	if err != nil {
		t.Fatal(err)
	}
	var w writer
	w.blob([]byte{1, 2, 3})
	w.blob([]byte{1})
	w.blob([]byte{1})
	w.blob([]byte{4})
	w.blob(MainnetRootKey().Bytes())
	w.u128(u128le(1))
	w.u128(u128le(1))
	if _, err := mod.call(opVerifyQuery, w.buf); err == nil {
		t.Fatal("expected short request id to fail")
	}
	var badCert writer
	badCert.blob([]byte{1, 2, 3})
	badCert.blob(make([]byte, 32))
	badCert.blob([]byte{1})
	badCert.blob([]byte{4})
	badCert.blob(MainnetRootKey().Bytes())
	badCert.u128(u128le(1))
	badCert.u128(u128le(1))
	if _, err := mod.call(opVerifyQuery, badCert.buf); err == nil {
		t.Fatal("expected bad certificate to fail")
	}
}

func TestRootKeyRejectsWrongLength(t *testing.T) {
	_, err := ParseRootKey([]byte{1, 2, 3})
	if err == nil {
		t.Fatal("expected length error")
	}
	e, ok := err.(*Error)
	if !ok || e.Kind != KindArgument {
		t.Fatalf("got %v", err)
	}
}

type schemeHex struct {
	Scheme string `json:"scheme"`
	Bytes  string `json:"bytes"`
}

// proofVector is testdata/proof-vector.json: one run signed by test IC and teeVM keys.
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

func loadProofVector(t *testing.T) (PinnedProof, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/proof-vector.json")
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
		Canister:     canister,
		VK:           vk,
		SigningNonce: SigningNonce(unhex(v.SigningNonce)),
		PublicKeys:   schemes(v.PublicKeys),
		Attestation:  unhex(v.Attestation),
		Committed:    unhex(v.Committed),
		Signatures:   schemes(v.Signatures),
	}, unhex(v.AttestationKey)
}

// toVerifyPinnedProof copies p into the verify package's PinnedProof type.
func toVerifyPinnedProof(t *testing.T, p PinnedProof) verify.PinnedProof {
	t.Helper()
	var canister verify.Principal
	if len(p.Canister.Bytes()) > 0 {
		var err error
		canister, err = verify.PrincipalFromBytes(p.Canister.Bytes())
		if err != nil {
			t.Fatal(err)
		}
	}
	schemes := func(in map[SignatureScheme][]byte) map[verify.SignatureScheme][]byte {
		out := make(map[verify.SignatureScheme][]byte, len(in))
		for scheme, b := range in {
			out[verify.SignatureScheme(scheme)] = bytes.Clone(b)
		}
		return out
	}
	return verify.PinnedProof{
		Canister:     canister,
		VK:           verify.VK(p.VK),
		SigningNonce: verify.SigningNonce(p.SigningNonce),
		PublicKeys:   schemes(p.PublicKeys),
		Attestation:  bytes.Clone(p.Attestation),
		Committed:    bytes.Clone(p.Committed),
		Signatures:   schemes(p.Signatures),
	}
}

// verifyPinnedBoth runs p through VerifyPinnedProof in this package and in the verify
// package and fails unless both return the same Kind and Message.
func verifyPinnedBoth(t *testing.T, p PinnedProof) (VerifiedRun, error) {
	t.Helper()
	other := toVerifyPinnedProof(t, p)
	run, err := VerifyPinnedProof(p)
	_, otherErr := verify.VerifyPinnedProof(other)
	if (err == nil) != (otherErr == nil) {
		t.Fatalf("teevm %v, verify %v", err, otherErr)
	}
	if err != nil {
		var e *Error
		var oe *verify.Error
		if !errors.As(err, &e) || !errors.As(otherErr, &oe) {
			t.Fatalf("teevm %v, verify %v", err, otherErr)
		}
		if int(e.Kind) != int(oe.Kind) || e.Message != oe.Message {
			t.Fatalf("teevm kind %d %q, verify kind %d %q", e.Kind, e.Message, oe.Kind, oe.Message)
		}
	}
	return run, err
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

func TestVerifyPinnedProofMatchesVerifyPackage(t *testing.T) {
	pinned, vectorKey := loadProofVector(t)
	if !bytes.Equal(PinnedAttestationKey(), vectorKey) {
		if !bytes.Equal(PinnedAttestationKey(), MainnetAttestationKey()) {
			t.Fatal("default pinned key does not match mainnet key")
		}
		_, err := verifyPinnedBoth(t, pinned)
		wantError(t, err, KindVerification, "public_keys attestation did not verify")
		return
	}
	want, _ := loadProofVector(t)
	run, err := verifyPinnedBoth(t, pinned)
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
	flip(pinned.Committed, 0)
	if !bytes.Equal(run.Committed(), want.Committed) {
		t.Fatal("VerifiedRun shares bytes with the proof")
	}
	_, err = verifyPinnedBoth(t, pinned)
	wantError(t, err, KindVerification, "ecdsa-secp256k1 signature did not verify")
}

func TestMainnetClientConstructsWithBuildTimePin(t *testing.T) {
	ctx := context.Background()
	client, err := NewMainnet(ctx, Ed25519([32]byte{1}))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	if got := len(PinnedAttestationKey()); got != AttestationKeyLen {
		t.Fatalf("pinned attestation key is %d bytes", got)
	}
}

func TestVerifyPackageMatchesClient(t *testing.T) {
	wasm := []byte("hello teevm")
	hash, err := ModuleHash(wasm)
	if err != nil {
		t.Fatal(err)
	}
	otherHash, err := verify.ModuleHash(wasm)
	if err != nil || otherHash != hash {
		t.Fatalf("module hash %x, verify %x %v", hash, otherHash, err)
	}
	for _, previous := range [][]byte{nil, bytes.Repeat([]byte{7}, 32)} {
		msg, err := SignedMessage(3, hash, previous)
		if err != nil {
			t.Fatal(err)
		}
		otherMsg, err := verify.SignedMessage(3, hash, previous)
		if err != nil || otherMsg != msg {
			t.Fatalf("signed message %x, verify %x %v", msg, otherMsg, err)
		}
	}
	vk, err := UpdatableVK(SchemeEd25519, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	otherVK, err := verify.UpdatableVK(verify.SchemeEd25519, hash[:])
	if err != nil || otherVK != vk {
		t.Fatalf("updatable vk %x, verify %x %v", vk, otherVK, err)
	}
	if !bytes.Equal(MainnetAttestationKey(), verify.MainnetAttestationKey()) {
		t.Fatal("mainnet attestation keys differ")
	}
	if !bytes.Equal(PinnedAttestationKey(), verify.PinnedAttestationKey()) {
		t.Fatal("pinned attestation keys differ")
	}
}

func TestClientDoesNotEmbedVerifyPackage(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not on PATH")
	}
	out, err := exec.Command(gobin, "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep == "github.com/teevm/teevm/clients/go/verify" {
			t.Fatal("teevm depends on the verify package, so binaries embed both guests")
		}
	}
}
