package teevm

import "fmt"

// Kind classifies a client error so callers can branch.
type Kind int

const (
	// KindArgument is a rejected local argument.
	KindArgument Kind = iota + 1
	// KindTransport is an HTTP or URL failure.
	KindTransport
	// KindDecode is a Candid or wasm encoding failure.
	KindDecode
	// KindCanister is a teeVM canister error.
	KindCanister
	// KindPrepare is a prepare error.
	KindPrepare
	// KindLedger is a ledger error.
	KindLedger
	// KindSeal is an HPKE seal failure.
	KindSeal
	// KindVerification is a failed offline check.
	KindVerification
	// KindIdentity is a rejected identity secret.
	KindIdentity
	// KindAnonymous is a paid call from the anonymous principal.
	KindAnonymous
)

// Error is a typed client failure.
type Error struct {
	Kind Kind
	// Message is the human-readable failure text.
	Message string
	// Variant is the canister or ledger variant name when Kind is KindCanister,
	// KindPrepare, or KindLedger.
	Variant string
	// EncryptionKey is set on a prepare ModuleNotFound reply that still includes a key.
	EncryptionKey []byte
}

// Error returns the failure text.
func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("teevm: kind %d", e.Kind)
	}
	return e.Message
}

func argumentError(message string) *Error {
	return &Error{Kind: KindArgument, Message: message}
}

func transportError(message string) *Error {
	return &Error{Kind: KindTransport, Message: message}
}

func decodeError(message string) *Error {
	return &Error{Kind: KindDecode, Message: message}
}

const (
	wasmErrGeneric        = 1
	wasmErrArgument       = 2
	wasmErrDecode         = 3
	wasmErrCanister       = 4
	wasmErrPrepare        = 5
	wasmErrLedger         = 6
	wasmErrSeal           = 7
	wasmErrVerification   = 8
	wasmErrIdentity       = 9
	wasmErrModuleNotFound = 11
)

func parseWasmError(raw []byte) *Error {
	r := reader{buf: raw}
	code, err := r.u32()
	if err != nil {
		return &Error{Kind: KindDecode, Message: "wasm error was truncated"}
	}
	message, err := r.str()
	if err != nil {
		return &Error{Kind: KindDecode, Message: "wasm error was truncated"}
	}
	key, hasKey, err := r.optionalBlob()
	if err != nil {
		return &Error{Kind: KindDecode, Message: "wasm error was truncated"}
	}
	variant, err := r.str()
	if err != nil {
		return &Error{Kind: KindDecode, Message: "wasm error was truncated"}
	}
	out := &Error{Message: message, Variant: variant}
	if hasKey {
		out.EncryptionKey = key
	}
	switch code {
	case wasmErrArgument:
		out.Kind = KindArgument
	case wasmErrDecode:
		out.Kind = KindDecode
	case wasmErrCanister, wasmErrModuleNotFound:
		out.Kind = KindCanister
		if code == wasmErrModuleNotFound {
			out.Variant = "ModuleNotFound"
		}
	case wasmErrPrepare:
		out.Kind = KindPrepare
	case wasmErrLedger:
		out.Kind = KindLedger
	case wasmErrSeal:
		out.Kind = KindSeal
	case wasmErrVerification:
		out.Kind = KindVerification
	case wasmErrIdentity:
		out.Kind = KindIdentity
	default:
		out.Kind = KindTransport
		if message == "" {
			out.Message = "wasm call failed"
		}
	}
	return out
}

func isModuleNotFound(err error) bool {
	e, ok := err.(*Error)
	return ok && e.Kind == KindCanister && e.Variant == "ModuleNotFound"
}
