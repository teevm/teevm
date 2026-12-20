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

	"github.com/teevm/teevm/clients/go/verify"
)

type pocketInfo struct {
	URL               string `json:"url"`
	Teevm             string `json:"teevm"`
	Ledger            string `json:"ledger"`
	RootKeyHex        string `json:"root_key_hex"`
	AttestationKeyHex string `json:"attestation_key_hex"`
	IdentitySeedHex   string `json:"identity_seed_hex"`
	GuestWasm         string `json:"guest_wasm"`
}

func TestPocketICDeployRunVerifyAndTamper(t *testing.T) {
	if os.Getenv("TEEVM_GO_LIVE_INFO") != "" {
		t.Skip("orchestrator skipped in child test process")
	}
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
	var line []byte
	var info pocketInfo
	for {
		var err error
		line, err = stdoutReader.ReadBytes('\n')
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

	// Verify the default mainnet-pinned build rejects PocketIC's public_keys.
	root, seed, teevmID, ledgerID := decodePocketParams(t, info)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	mainnetBuildClient, err := New(ctx, info.URL, teevmID, ledgerID, root, Ed25519(seed))
	if err != nil {
		t.Fatal(err)
	}
	defer mainnetBuildClient.Close(ctx)
	guest, err := os.ReadFile(info.GuestWasm)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := mainnetBuildClient.Deploy(ctx, guest)
	if err != nil {
		t.Fatal(err)
	}
	var signingNonce SigningNonce
	for i := range signingNonce {
		signingNonce[i] = 0x51
	}
	if _, err := mainnetBuildClient.PublicKeys(ctx, vk, signingNonce, []SignatureScheme{SchemeEd25519}); err == nil {
		t.Fatal("mainnet-pinned build accepted PocketIC key")
	}

	// Build a separate Go Wasm guest embedding PocketIC's verified attestation key,
	// restoring the mainnet Wasm guests in Cleanup.
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	coreWasmPath := filepath.Join("internal", "teevm_core.wasm")
	verifyWasmPath := filepath.Join("verify", "internal", "teevm_verify.wasm")
	origCoreWasm, err := os.ReadFile(coreWasmPath)
	if err != nil {
		t.Fatal(err)
	}
	origVerifyWasm, err := os.ReadFile(verifyWasmPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(coreWasmPath, origCoreWasm, 0o644)
		_ = os.WriteFile(verifyWasmPath, origVerifyWasm, 0o644)
	})

	buildGuest := func(targetDir string, extraArgs ...string) string {
		args := append([]string{
			"build", "--release", "--locked", "-p", "teevm-core-wasm",
			"--target", "wasm32-unknown-unknown",
			"--target-dir", filepath.Join(repoRoot, targetDir),
		}, extraArgs...)
		c := exec.Command("cargo", args...)
		c.Dir = repoRoot
		c.Env = append(os.Environ(), "TEEVM_ATTESTATION_KEY="+info.AttestationKeyHex)
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		if err := c.Run(); err != nil {
			t.Fatalf("cargo %v: %v", args, err)
		}
		return filepath.Join(repoRoot, targetDir, "wasm32-unknown-unknown", "release", "teevm_core_wasm.wasm")
	}
	bakedCore := buildGuest("target/go-test", "--features", "test-overrides")
	bakedVerify := buildGuest("target/go-verify-test", "--no-default-features", "--features", "test-overrides")

	coreBytes, err := os.ReadFile(bakedCore)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coreWasmPath, coreBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	verifyBytes, err := os.ReadFile(bakedVerify)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(verifyWasmPath, verifyBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	child := exec.Command("go", "test", "-tags", "pocketic", "-run", "^TestPocketICLive$", "-count=1", "-v")
	child.Env = append(os.Environ(), "CGO_ENABLED=0", "TEEVM_GO_LIVE_INFO="+string(bytes.TrimSpace(line)))
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	if err := child.Run(); err != nil {
		t.Fatalf("pocketic live build failed: %v", err)
	}
}

func TestPocketICLive(t *testing.T) {
	rawInfo := os.Getenv("TEEVM_GO_LIVE_INFO")
	if rawInfo == "" {
		t.Skip("run via TestPocketICDeployRunVerifyAndTamper")
	}
	var info pocketInfo
	if err := json.Unmarshal([]byte(rawInfo), &info); err != nil {
		t.Fatal(err)
	}
	root, seed, teevmID, ledgerID := decodePocketParams(t, info)
	rawKey, err := hex.DecodeString(info.AttestationKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(PinnedAttestationKey(), rawKey) {
		t.Fatal("baked teevm PinnedAttestationKey does not match PocketIC key")
	}
	if !bytes.Equal(verify.PinnedAttestationKey(), rawKey) {
		t.Fatal("baked verify PinnedAttestationKey does not match PocketIC key")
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
	vk, err := client.Deploy(ctx, guest)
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

	var signingNonce SigningNonce
	for i := range signingNonce {
		signingNonce[i] = 0x51
	}
	keys, err := client.PublicKeys(ctx, vk, signingNonce, AllSchemes)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPublicKeys(vk, signingNonce, teevmID, keys.Keys(), keys.Attestation()) {
		t.Fatal("public keys did not verify")
	}
	badAttest := keys.Attestation()
	badAttest[6] ^= 1
	if VerifyPublicKeys(vk, signingNonce, teevmID, keys.Keys(), badAttest) {
		t.Fatal("tampered public-keys attestation verified")
	}

	plaintext := []byte("hello teevm")
	sum := sha256.Sum256(plaintext)
	var nonce Nonce
	for i := range nonce {
		nonce[i] = 0x09
	}
	ran, err := client.RunWith(ctx, vk, plaintext, RunOptions{
		Nonce:          &nonce,
		SigningNonce:   &signingNonce,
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

	pinnedProof := PinnedProof{
		Canister:     teevmID,
		VK:           vk,
		SigningNonce: signingNonce,
		PublicKeys:   ran.PublicKeys(),
		Attestation:  ran.Attestation(),
		Committed:    ran.Committed(),
		Signatures:   ran.Signatures(),
	}
	if _, err := verifyPinnedBoth(t, pinnedProof); err != nil {
		t.Fatalf("live pinned proof did not verify: %v", err)
	}

	tamperedStdout := pinnedProof
	tamperedStdout.Committed = append([]byte(nil), pinnedProof.Committed...)
	tamperedStdout.Committed[0] ^= 1
	_, err = verifyPinnedBoth(t, tamperedStdout)
	wantError(t, err, KindVerification, "ecdsa-secp256k1 signature did not verify")

	edKeys, err := client.PublicKeys(ctx, vk, signingNonce, []SignatureScheme{SchemeEd25519})
	if err != nil {
		t.Fatal(err)
	}
	extra := pinnedProof
	extra.PublicKeys = edKeys.Keys()
	extra.Attestation = edKeys.Attestation()
	_, err = verifyPinnedBoth(t, extra)
	wantError(t, err, KindVerification, "ecdsa-secp256k1 signature did not verify")
	extra.Signatures = map[SignatureScheme][]byte{SchemeEd25519: pinnedProof.Signatures[SchemeEd25519]}
	if _, err := verifyPinnedBoth(t, extra); err != nil {
		t.Fatalf("ed25519-only pinned proof did not verify: %v", err)
	}

	var openNonce Nonce
	for i := range openNonce {
		openNonce[i] = 0x0a
	}
	openRun, err := client.RunWith(ctx, vk, plaintext, RunOptions{
		Nonce:        &openNonce,
		SigningNonce: &signingNonce,
		Schemes:      []SignatureScheme{SchemeEd25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(openRun.Committed(), sum[:]) {
		t.Fatal("optional committed stdout mismatch")
	}
	if !VerifyStdout(SchemeEd25519, openRun.PublicKeys()[SchemeEd25519], openRun.Committed(), openRun.Signatures()[SchemeEd25519]) {
		t.Fatal("optional run signature did not verify")
	}

	endBalance, err := client.LedgerBalance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if endBalance >= startBalance {
		t.Fatalf("ledger balance did not decrease: start %d end %d", startBalance, endBalance)
	}

	body, requestID, cert := liveQuery(t, ctx, client, teevmID)
	if _, err := verifyQuery(client, body, requestID, cert, teevmID, time.Now(), client.maxAge); err != nil {
		t.Fatalf("live query did not verify: %v", err)
	}
	tamperedBody := append([]byte(nil), body...)
	tamperedBody[len(tamperedBody)/2] ^= 1
	if _, err := verifyQuery(client, tamperedBody, requestID, cert, teevmID, time.Now(), client.maxAge); err == nil {
		t.Fatal("tampered query reply verified")
	}
	wrongID := append([]byte(nil), requestID...)
	wrongID[0] ^= 1
	if _, err := verifyQuery(client, body, wrongID, cert, teevmID, time.Now(), client.maxAge); err == nil {
		t.Fatal("query reply verified under the wrong request id")
	}
	unsigned := []byte{
		0xa2,
		0x65, 's', 't', 'a', 't', 'u', 's',
		0x67, 'r', 'e', 'p', 'l', 'i', 'e', 'd',
		0x65, 'r', 'e', 'p', 'l', 'y',
		0xa1,
		0x63, 'a', 'r', 'g',
		0x40,
	}
	if _, err := verifyQuery(client, unsigned, requestID, cert, teevmID, time.Now(), client.maxAge); err == nil {
		t.Fatal("unsigned query reply verified")
	}
	if _, err := verifyQuery(client, body, requestID, cert, teevmID, time.Now().Add(time.Hour), client.maxAge); err == nil {
		t.Fatal("stale query signature verified")
	}
}

func decodePocketParams(t *testing.T, info pocketInfo) (RootKey, [32]byte, Principal, Principal) {
	t.Helper()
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
	return root, seed, teevmID, ledgerID
}

func liveQuery(t *testing.T, ctx context.Context, client *Client, canister Principal) ([]byte, []byte, []byte) {
	t.Helper()
	args, err := client.wasm.call(opCandidEmpty, nil)
	if err != nil {
		t.Fatal(err)
	}
	expiry, nonce, err := client.http.expiryNonce()
	if err != nil {
		t.Fatal(err)
	}
	var w writer
	w.blob(canister.bytes)
	w.str("prices")
	w.blob(args)
	w.u64(expiry)
	w.blob(nonce)
	packed, err := client.wasm.call(opEncodeQuery, w.buf)
	if err != nil {
		t.Fatal(err)
	}
	envelope, requestID, err := unpackEnvelope(packed)
	if err != nil {
		t.Fatal(err)
	}
	status, body, err := client.http.postOrFallback(ctx, canister, "query", envelope)
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Fatalf("query status %d", status)
	}
	cert, err := client.http.subnetCertificate(ctx, canister)
	if err != nil {
		t.Fatal(err)
	}
	return body, requestID, cert
}

func verifyQuery(client *Client, body, requestID, cert []byte, canister Principal, now time.Time, maxAge time.Duration) ([]byte, error) {
	var w writer
	w.blob(body)
	w.blob(requestID)
	w.blob(cert)
	w.blob(canister.bytes)
	w.blob(client.rootKey.Bytes())
	w.u128(u128le(uint64(now.UnixNano())))
	w.u128(u128le(uint64(maxAge.Nanoseconds())))
	return client.wasm.call(opVerifyQuery, w.buf)
}
