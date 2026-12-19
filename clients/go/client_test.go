package teevm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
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
	client, err := New(ctx, "http://127.0.0.1:1", teevmID, ledgerID, MainnetRootKey(), Ed25519([32]byte{1}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(ctx) })
	_, err = client.Run(ctx, RunInput{
		Schemes: []SignatureScheme{SchemeEcdsaSecp256k1},
	})
	if err == nil {
		t.Fatal("expected ecdsa to require expected stdout")
	}
	if e, ok := err.(*Error); !ok || e.Kind != KindArgument {
		t.Fatalf("got %v", err)
	}
	_, err = client.Run(ctx, RunInput{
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
	client, err := New(ctx, "http://127.0.0.1:1", teevm, ledger, MainnetRootKey(), Anonymous())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(ctx) })
	built, err := Immutable([]byte("wasm"), false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Deploy(ctx, built)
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
	client, err := New(ctx, "http://127.0.0.1:1", teevmID, ledgerID, MainnetRootKey(), Anonymous())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(ctx) })
	if _, err := client.WithCertificateMaxAge(-time.Second); err == nil {
		t.Fatal("expected negative max age error")
	}
	_, err = VerifyAttestationKey(nil, nil, teevmID, MainnetRootKey(), time.Now(), -time.Second)
	if err == nil {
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
