//go:build pocketic

package teevm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type pocketInfo struct {
	URL             string `json:"url"`
	Teevm           string `json:"teevm"`
	Ledger          string `json:"ledger"`
	RootKeyHex      string `json:"root_key_hex"`
	IdentitySeedHex string `json:"identity_seed_hex"`
	GuestWasm       string `json:"guest_wasm"`
}

func TestPocketICDeployRunVerifyAndTamper(t *testing.T) {
	helper := os.Getenv("TEEVM_GO_E2E")
	if helper == "" {
		helper = filepath.Join("e2e", "target", "release", "teevm-go-e2e")
	}
	cmd := exec.Command(helper)
	cmd.Env = os.Environ()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	stdoutReader := bufio.NewReader(stdout)
	var info pocketInfo
	for {
		line, err := stdoutReader.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		if err := json.Unmarshal(line, &info); err != nil {
			t.Fatal(err)
		}
		break
	}

	rootBytes, err := hex.DecodeString(info.RootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseRootKey(rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	seedBytes, err := hex.DecodeString(info.IdentitySeedHex)
	if err != nil {
		t.Fatal(err)
	}
	var seed [32]byte
	copy(seed[:], seedBytes)
	teevmID, err := ParsePrincipal(info.Teevm)
	if err != nil {
		t.Fatal(err)
	}
	ledgerID, err := ParsePrincipal(info.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	client, err := New(ctx, info.URL, teevmID, ledgerID, root, Ed25519(seed))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)

	startBalance, err := client.LedgerBalance(ctx)
	if err != nil {
		t.Fatal(err)
	}

	guest, err := os.ReadFile(info.GuestWasm)
	if err != nil {
		t.Fatal(err)
	}
	built, err := Immutable(guest, false)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := client.Deploy(ctx, built)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := ModuleHash(guest)
	if err != nil {
		t.Fatal(err)
	}
	if vk != hash {
		t.Fatalf("vk %x hash %x", vk, hash)
	}

	attestation, err := client.AttestationKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	args, err := client.wasm.call(opCandidEmpty, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawReply, err := client.Query(ctx, teevmID, "attestation_key", args)
	if err != nil {
		t.Fatal(err)
	}
	var dw writer
	dw.blob(rawReply)
	decoded, err := client.wasm.call(opDecodeAttestationKey, dw.buf)
	if err != nil {
		t.Fatal(err)
	}
	decodedReader := reader{buf: decoded}
	rawKey, err := decodedReader.blob()
	if err != nil {
		t.Fatal(err)
	}
	rawCert, err := decodedReader.blob()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawKey, attestation.PublicKey()) {
		t.Fatal("attestation key mismatch")
	}

	tamperedKey := append([]byte(nil), rawKey...)
	tamperedKey[10] ^= 1
	if _, err := VerifyAttestationKey(tamperedKey, rawCert, teevmID, root, time.Now(), client.maxAge); err == nil {
		t.Fatal("tampered attestation key verified")
	}
	tamperedCert := append([]byte(nil), rawCert...)
	tamperedCert[len(tamperedCert)/2] ^= 1
	if _, err := VerifyAttestationKey(rawKey, tamperedCert, teevmID, root, time.Now(), client.maxAge); err == nil {
		t.Fatal("tampered certificate verified")
	}

	var signingNonce SigningNonce
	for i := range signingNonce {
		signingNonce[i] = 0x51
	}
	keys, err := client.PublicKeys(ctx, vk, signingNonce, AllSchemes)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPublicKeys(attestation.PublicKey(), vk, signingNonce, teevmID, keys.Keys(), keys.Attestation()) {
		t.Fatal("public keys did not verify")
	}
	badAttest := keys.Attestation()
	badAttest[6] ^= 1
	if VerifyPublicKeys(attestation.PublicKey(), vk, signingNonce, teevmID, keys.Keys(), badAttest) {
		t.Fatal("tampered public-keys attestation verified")
	}

	plaintext := []byte("hello teevm")
	sum := sha256.Sum256(plaintext)
	var nonce Nonce
	for i := range nonce {
		nonce[i] = 0x09
	}
	ran, err := client.Run(ctx, RunInput{
		VK:             vk,
		Nonce:          nonce,
		SigningNonce:   signingNonce,
		Plaintext:      plaintext,
		Schemes:        AllSchemes,
		ExpectedStdout: sum[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ran.Committed(), sum[:]) {
		t.Fatal("committed stdout mismatch")
	}
	if !VerifyStdout(SchemeEd25519, ran.PublicKeys()[SchemeEd25519], ran.Committed(), ran.Signatures()[SchemeEd25519]) {
		t.Fatal("ed25519 stdout did not verify")
	}
	flipped := append([]byte(nil), ran.Signatures()[SchemeEd25519]...)
	flipped[0] ^= 1
	if VerifyStdout(SchemeEd25519, ran.PublicKeys()[SchemeEd25519], ran.Committed(), flipped) {
		t.Fatal("flipped stdout signature verified")
	}
	if !VerifyStdout(SchemeSchnorrSecp256k1, ran.PublicKeys()[SchemeSchnorrSecp256k1], ran.Committed(), ran.Signatures()[SchemeSchnorrSecp256k1]) {
		t.Fatal("schnorr stdout did not verify")
	}

	endBalance, err := client.LedgerBalance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if endBalance >= startBalance {
		t.Fatalf("ledger balance did not decrease: start %d end %d", startBalance, endBalance)
	}
}
