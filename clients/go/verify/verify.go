package verify

import (
	"encoding/binary"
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
	return time.Duration(binary.LittleEndian.Uint64(raw[:8]))
}

// ModuleHash returns BLAKE3 of wasm.
func ModuleHash(wasm []byte) ([32]byte, error) {
	var w writer
	w.blob(wasm)
	return call32(opModuleHash, "module hash", w.buf)
}

// SignedMessage returns the digest an updatable deploy signs.
func SignedMessage(version uint32, newHash [32]byte, previousHash []byte) ([32]byte, error) {
	var w writer
	w.u32(version)
	w.blob(newHash[:])
	w.optionalBlob(previousHash, previousHash != nil)
	return call32(opSignedMessage, "signed message", w.buf)
}

// UpdatableVK returns BLAKE3 of scheme_id || public_key.
func UpdatableVK(scheme SignatureScheme, publicKey []byte) ([32]byte, error) {
	var w writer
	w.str(string(scheme))
	w.blob(publicKey)
	return call32(opUpdatableVK, "updatable vk", w.buf)
}

// VerifyAttestationKey checks an attestation_key reply against rootKey.
// A zero rootKey selects MainnetRootKey.
func VerifyAttestationKey(publicKey, certificate []byte, canister Principal, rootKey RootKey, now time.Time, maxAge time.Duration) (VerifiedAttestationKey, error) {
	nowNs, maxAgeNs, err := clock(now, maxAge)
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
	w.u128(u128le(nowNs))
	w.u128(u128le(maxAgeNs))
	verified, err := mod.call(opVerifyAttestationKey, w.buf)
	if err != nil {
		return VerifiedAttestationKey{}, err
	}
	return VerifiedAttestationKey{publicKey: verified, certificate: cloneBytes(certificate)}, nil
}

// VerifyPublicKeys reports whether attestation verifies for keys under attestationKey.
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

// VerifyProof checks a whole run offline: the IC certificate that binds AttestationKey, the
// Falcon attestation of PublicKeys, then a stdout signature for every scheme in PublicKeys.
// Signatures must hold no other scheme. It stops at the first failed check and returns
// KindVerification.
func VerifyProof(proof Proof) (VerifiedRun, error) {
	nowNs, maxAgeNs, err := clock(proof.Now, proof.MaxAge)
	if err != nil {
		return VerifiedRun{}, err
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
	w.u128(u128le(nowNs))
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

func clock(now time.Time, maxAge time.Duration) (uint64, uint64, error) {
	if maxAge < 0 {
		return 0, 0, argumentError("certificate max age must not be negative")
	}
	nowNs := now.UnixNano()
	if nowNs < 0 {
		return 0, 0, argumentError("now must not be before the Unix epoch")
	}
	return uint64(nowNs), uint64(maxAge), nil
}

func writeKeyMap(w *writer, keys map[SignatureScheme][]byte) {
	w.u32(uint32(len(keys)))
	for scheme, key := range keys {
		w.str(string(scheme))
		w.blob(key)
	}
}

func call32(op int32, field string, input []byte) ([32]byte, error) {
	var out [32]byte
	mod, err := sharedModule()
	if err != nil {
		return out, err
	}
	raw, err := mod.call(op, input)
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, &Error{Kind: KindDecode, Message: fmt.Sprintf("%s must be 32 bytes, got %d", field, len(raw))}
	}
	copy(out[:], raw)
	return out, nil
}
