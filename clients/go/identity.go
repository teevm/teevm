package teevm

// Identity authenticates IC HTTP requests.
type Identity struct {
	kind   byte
	secret [32]byte
}

// Anonymous returns the unsigned anonymous identity.
func Anonymous() Identity {
	return Identity{}
}

// Ed25519 builds an identity from a 32-byte seed.
func Ed25519(seed [32]byte) Identity {
	return Identity{kind: 1, secret: seed}
}

// Secp256k1 builds an identity from a 32-byte secret.
func Secp256k1(secret [32]byte) (Identity, error) {
	id := Identity{kind: 2, secret: secret}
	mod, err := sharedModule()
	if err != nil {
		return Identity{}, err
	}
	var w writer
	w.blob(secret[:])
	if _, err := mod.call(opCheckSecp256k1, w.buf); err != nil {
		return Identity{}, err
	}
	return id, nil
}

func setIdentity(mod *wasmModule, id Identity) error {
	var w writer
	w.u8(id.kind)
	if id.kind != 0 {
		w.blob(id.secret[:])
	}
	_, err := mod.call(opSetIdentity, w.buf)
	return err
}

func wipeIdentity(id *Identity) {
	for i := range id.secret {
		id.secret[i] = 0
	}
}
