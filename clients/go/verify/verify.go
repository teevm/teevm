package verify

import "fmt"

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

// VerifyPinnedProof checks a whole run offline under pinned attestation key(s):
// the Falcon attestation of PublicKeys, then a stdout signature for every scheme
// in PublicKeys. Signatures must hold no other scheme. Needs no IC certificate,
// IC root key, or wall clock.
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
