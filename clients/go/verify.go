package teevm

import (
	"fmt"
	"time"
)

// CertificateMaxAge is the default certificate age limit.
func CertificateMaxAge() time.Duration {
	mod, err := sharedModule()
	if err != nil {
		return 5 * time.Minute
	}
	raw, err := mod.call(opCertificateMaxAge, nil)
	if err != nil || len(raw) != 16 {
		return 5 * time.Minute
	}
	ns := uint64(raw[0]) | uint64(raw[1])<<8 | uint64(raw[2])<<16 | uint64(raw[3])<<24 |
		uint64(raw[4])<<32 | uint64(raw[5])<<40 | uint64(raw[6])<<48 | uint64(raw[7])<<56
	return time.Duration(ns)
}

// ModuleHash returns BLAKE3 of wasm.
func ModuleHash(wasm []byte) ([32]byte, error) {
	var out [32]byte
	mod, err := sharedModule()
	if err != nil {
		return out, err
	}
	var w writer
	w.blob(wasm)
	hash, err := mod.call(opModuleHash, w.buf)
	if err != nil {
		return out, err
	}
	return parse32("module hash", hash)
}

// SignedMessage returns the digest an updatable deploy signs.
func SignedMessage(version uint32, newHash [32]byte, previousHash []byte) ([32]byte, error) {
	var out [32]byte
	mod, err := sharedModule()
	if err != nil {
		return out, err
	}
	var w writer
	w.u32(version)
	w.blob(newHash[:])
	w.optionalBlob(previousHash, previousHash != nil)
	hash, err := mod.call(opSignedMessage, w.buf)
	if err != nil {
		return out, err
	}
	return parse32("signed message", hash)
}

// UpdatableVK returns BLAKE3 of scheme_id || public_key.
func UpdatableVK(scheme SignatureScheme, publicKey []byte) ([32]byte, error) {
	var out [32]byte
	mod, err := sharedModule()
	if err != nil {
		return out, err
	}
	var w writer
	w.str(string(scheme))
	w.blob(publicKey)
	hash, err := mod.call(opUpdatableVK, w.buf)
	if err != nil {
		return out, err
	}
	return parse32("updatable vk", hash)
}

// Immutable builds an immutable deploy. gzip wraps the Wasm. The VK is BLAKE3 of the uncompressed bytes.
func Immutable(wasm []byte, gzip bool) (BuiltDeploy, error) {
	mod, err := sharedModule()
	if err != nil {
		return BuiltDeploy{}, err
	}
	var w writer
	w.blob(wasm)
	if gzip {
		w.u8(1)
	} else {
		w.u8(0)
	}
	packed, err := mod.call(opImmutable, w.buf)
	if err != nil {
		return BuiltDeploy{}, err
	}
	return unpackBuilt(packed, wasm, gzip, nil)
}

// UpdatableFirst builds the first developer-signed deploy.
func UpdatableFirst(wasm []byte, version uint32, scheme SignatureScheme, publicKey, signature []byte, gzip bool) (BuiltDeploy, error) {
	mod, err := sharedModule()
	if err != nil {
		return BuiltDeploy{}, err
	}
	var w writer
	w.blob(wasm)
	w.u32(version)
	w.str(string(scheme))
	w.blob(publicKey)
	w.blob(signature)
	if gzip {
		w.u8(1)
	} else {
		w.u8(0)
	}
	packed, err := mod.call(opUpdatableFirst, w.buf)
	if err != nil {
		return BuiltDeploy{}, err
	}
	signed := &Signed{Version: version, Scheme: scheme, PublicKey: cloneBytes(publicKey), Signature: cloneBytes(signature)}
	return unpackBuilt(packed, wasm, gzip, signed)
}

// UpdatableReplace builds a replacement deploy. previousHash is BLAKE3 of the stored Wasm.
func UpdatableReplace(wasm []byte, version uint32, scheme SignatureScheme, publicKey, signature, previousHash []byte, gzip bool) (BuiltDeploy, error) {
	mod, err := sharedModule()
	if err != nil {
		return BuiltDeploy{}, err
	}
	var w writer
	w.blob(wasm)
	w.u32(version)
	w.str(string(scheme))
	w.blob(publicKey)
	w.blob(signature)
	w.blob(previousHash)
	if gzip {
		w.u8(1)
	} else {
		w.u8(0)
	}
	packed, err := mod.call(opUpdatableReplace, w.buf)
	if err != nil {
		return BuiltDeploy{}, err
	}
	signed := &Signed{
		Version:      version,
		Scheme:       scheme,
		PublicKey:    cloneBytes(publicKey),
		PreviousHash: cloneBytes(previousHash),
		Signature:    cloneBytes(signature),
	}
	return unpackBuilt(packed, wasm, gzip, signed)
}

func unpackBuilt(packed, wasm []byte, gzip bool, signed *Signed) (BuiltDeploy, error) {
	r := reader{buf: packed}
	vkBytes, err := r.blob()
	if err != nil {
		return BuiltDeploy{}, decodeError(err.Error())
	}
	request, err := r.blob()
	if err != nil {
		return BuiltDeploy{}, decodeError(err.Error())
	}
	vk, err := ParseVK(vkBytes)
	if err != nil {
		return BuiltDeploy{}, err
	}
	return BuiltDeploy{vk: vk, wasm: cloneBytes(wasm), gzip: gzip, signed: signed, request: request}, nil
}

func writeBuilt(w *writer, built BuiltDeploy) {
	w.blob(built.wasm)
	if built.gzip {
		w.u8(1)
	} else {
		w.u8(0)
	}
	if built.signed == nil {
		w.u8(0)
		return
	}
	w.u8(1)
	w.u32(built.signed.Version)
	w.str(string(built.signed.Scheme))
	w.blob(built.signed.PublicKey)
	w.blob(built.signed.Signature)
	w.optionalBlob(built.signed.PreviousHash, built.signed.PreviousHash != nil)
}

func writeMetadata(w *writer, metadata ModuleMetadata) {
	if metadata.Kind == ModuleImmutable {
		w.u8(0)
		return
	}
	w.u8(1)
	w.u32(metadata.Version)
	w.str(string(metadata.Scheme))
	w.blob(metadata.PublicKey)
	w.optionalBlob(metadata.PreviousHash, metadata.PreviousHash != nil)
	w.blob(metadata.Signature)
}

// CheckAgainstStored checks a deploy against stored module metadata.
// stored is nil when the VK is not deployed.
func CheckAgainstStored(stored *ModuleMetadata, built BuiltDeploy) error {
	mod, err := sharedModule()
	if err != nil {
		return err
	}
	var w writer
	if stored == nil {
		w.u8(0)
	} else {
		w.u8(1)
		writeMetadata(&w, *stored)
	}
	writeBuilt(&w, built)
	_, err = mod.call(opCheckAgainstStored, w.buf)
	return err
}

// VerifyAttestationKey checks an attestation_key reply against rootKey.
func VerifyAttestationKey(publicKey, certificate []byte, canister Principal, rootKey RootKey, now time.Time, maxAge time.Duration) (VerifiedAttestationKey, error) {
	maxAgeNs, err := maxAgeNanos(maxAge)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	mod, err := sharedModule()
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	var w writer
	w.blob(publicKey)
	w.blob(certificate)
	w.blob(canister.bytes)
	w.blob(rootKey.bytes)
	w.u128(u128le(uint64(now.UnixNano())))
	w.u128(u128le(maxAgeNs))
	verified, err := mod.call(opVerifyAttestationKey, w.buf)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	return VerifiedAttestationKey{publicKey: verified, certificate: append([]byte(nil), certificate...)}, nil
}

// VerifyPublicKeys reports whether attestation verifies for keys under attestationKey.
// Empty attestationKey selects PinnedAttestationKey(). A zero canister selects MainnetTeevm.
func VerifyPublicKeys(attestationKey []byte, vk VK, signingNonce SigningNonce, canister Principal, keys map[SignatureScheme][]byte, attestation []byte) bool {
	mod, err := sharedModule()
	if err != nil {
		return false
	}
	var w writer
	w.blob(attestationKey)
	w.blob(vk[:])
	w.blob(signingNonce[:])
	w.blob(canister.bytes)
	writeKeyMap(&w, keys)
	w.blob(attestation)
	out, err := mod.call(opVerifyPublicKeys, w.buf)
	return err == nil && len(out) == 1 && out[0] == 1
}

// VerifyPublicKeysAny reports whether attestation verifies for keys under any key in attestationKeys.
// A zero canister selects MainnetTeevm. An empty attestationKeys slice fails closed.
func VerifyPublicKeysAny(attestationKeys [][]byte, vk VK, signingNonce SigningNonce, canister Principal, keys map[SignatureScheme][]byte, attestation []byte) bool {
	mod, err := sharedModule()
	if err != nil {
		return false
	}
	var w writer
	writeBlobList(&w, attestationKeys)
	w.blob(vk[:])
	w.blob(signingNonce[:])
	w.blob(canister.bytes)
	writeKeyMap(&w, keys)
	w.blob(attestation)
	out, err := mod.call(opVerifyPublicKeysAny, w.buf)
	return err == nil && len(out) == 1 && out[0] == 1
}

// VerifyPinnedProof checks a whole run offline under pinned attestation key(s):
// the Falcon attestation of PublicKeys, then a stdout signature for every scheme
// in PublicKeys. Needs no IC certificate, IC root key, or wall clock.
func VerifyPinnedProof(proof PinnedProof) (VerifiedRun, error) {
	if proof.AttestationKey != nil && proof.AttestationKeys != nil {
		return VerifiedRun{}, argumentError("set either AttestationKey or AttestationKeys, not both")
	}
	mod, err := sharedModule()
	if err != nil {
		return VerifiedRun{}, err
	}
	var w writer
	w.blob(proof.Canister.bytes)
	switch {
	case proof.AttestationKey != nil:
		w.u8(1)
		writeBlobList(&w, [][]byte{proof.AttestationKey})
	case proof.AttestationKeys != nil:
		w.u8(1)
		writeBlobList(&w, proof.AttestationKeys)
	default:
		w.u8(0)
	}
	w.blob(proof.VK[:])
	w.blob(proof.SigningNonce[:])
	writeKeyMap(&w, proof.PublicKeys)
	w.blob(proof.Attestation)
	w.blob(proof.Committed)
	writeKeyMap(&w, proof.Signatures)
	if _, err := mod.call(opVerifyPinnedProof, w.buf); err != nil {
		return VerifiedRun{}, err
	}
	return VerifiedRun{
		committed:   cloneBytes(proof.Committed),
		signatures:  cloneKeyMap(proof.Signatures),
		publicKeys:  cloneKeyMap(proof.PublicKeys),
		attestation: cloneBytes(proof.Attestation),
	}, nil
}

func writeBlobList(w *writer, items [][]byte) {
	w.u32(uint32(len(items)))
	for _, item := range items {
		w.blob(item)
	}
}

// VerifyProof checks a whole run offline: the IC certificate that binds AttestationKey, the
// Falcon attestation of PublicKeys, then a stdout signature for every scheme in PublicKeys.
// Signatures must hold no other scheme. It stops at the first failed check and returns
// KindVerification.
func VerifyProof(proof Proof) (VerifiedRun, error) {
	maxAgeNs, err := maxAgeNanos(proof.MaxAge)
	if err != nil {
		return VerifiedRun{}, err
	}
	nowNs := proof.Now.UnixNano()
	if nowNs < 0 {
		return VerifiedRun{}, argumentError("now must not be before the Unix epoch")
	}
	mod, err := sharedModule()
	if err != nil {
		return VerifiedRun{}, err
	}
	var w writer
	w.blob(proof.AttestationKey)
	w.blob(proof.Certificate)
	w.blob(proof.Canister.bytes)
	w.blob(proof.RootKey.bytes)
	w.u128(u128le(uint64(nowNs)))
	if maxAgeNs == 0 {
		w.u8(0)
	} else {
		w.u8(1)
		w.u128(u128le(maxAgeNs))
	}
	w.blob(proof.VK[:])
	w.blob(proof.SigningNonce[:])
	writeKeyMap(&w, proof.PublicKeys)
	w.blob(proof.Attestation)
	w.blob(proof.Committed)
	writeKeyMap(&w, proof.Signatures)
	if _, err := mod.call(opVerifyProof, w.buf); err != nil {
		return VerifiedRun{}, err
	}
	return VerifiedRun{
		committed:   cloneBytes(proof.Committed),
		signatures:  cloneKeyMap(proof.Signatures),
		publicKeys:  cloneKeyMap(proof.PublicKeys),
		attestation: cloneBytes(proof.Attestation),
	}, nil
}

func writeKeyMap(w *writer, keys map[SignatureScheme][]byte) {
	w.u32(uint32(len(keys)))
	for scheme, key := range keys {
		w.str(string(scheme))
		w.blob(key)
	}
}

// VerifyStdout reports whether signature verifies over committed under scheme and publicKey.
func VerifyStdout(scheme SignatureScheme, publicKey, committed, signature []byte) bool {
	mod, err := sharedModule()
	if err != nil {
		return false
	}
	var w writer
	w.str(string(scheme))
	w.blob(publicKey)
	w.blob(committed)
	w.blob(signature)
	out, err := mod.call(opVerifyStdout, w.buf)
	return err == nil && len(out) == 1 && out[0] == 1
}

// Seal encrypts plaintext to encryptionKey for (vk, nonce) and caller.
// seed is 32 bytes of host entropy for the ChaCha RNG.
func Seal(encryptionKey []byte, vk VK, nonce Nonce, caller Principal, plaintext, seed []byte) ([]byte, error) {
	if len(seed) != 32 {
		return nil, argumentError(fmt.Sprintf("seal seed must be 32 bytes, got %d", len(seed)))
	}
	mod, err := sharedModule()
	if err != nil {
		return nil, err
	}
	var w writer
	w.blob(encryptionKey)
	w.blob(vk[:])
	w.blob(nonce[:])
	w.blob(caller.bytes)
	w.blob(plaintext)
	w.blob(seed)
	return mod.call(opSeal, w.buf)
}

func setRootKey(mod *wasmModule, rootKey RootKey) error {
	var w writer
	w.blob(rootKey.bytes)
	_, err := mod.call(opSetRootKey, w.buf)
	return err
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
