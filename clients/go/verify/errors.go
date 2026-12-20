package verify

import "fmt"

// Kind classifies a verification error so callers can branch.
//
// Values match the Kind values of the parent teevm package.
type Kind int

const (
	// KindArgument is a rejected local argument.
	KindArgument Kind = 1
	// KindDecode is a malformed wasm input or output.
	KindDecode Kind = 3
	// KindVerification is a failed offline check.
	KindVerification Kind = 8
)

// Error is a typed verification failure.
type Error struct {
	Kind Kind
	// Message is the human-readable failure text.
	Message string
}

// Error returns the failure text.
func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("teevm verify: kind %d", e.Kind)
	}
	return e.Message
}

func argumentError(message string) *Error {
	return &Error{Kind: KindArgument, Message: message}
}

const (
	wasmErrArgument     = 2
	wasmErrVerification = 8
)

func parseWasmError(raw []byte) *Error {
	truncated := &Error{Kind: KindDecode, Message: "wasm error was truncated"}
	r := reader{buf: raw}
	code, err := r.u32()
	if err != nil {
		return truncated
	}
	message, err := r.str()
	if err != nil {
		return truncated
	}
	if _, _, err := r.optionalBlob(); err != nil {
		return truncated
	}
	if _, err := r.str(); err != nil {
		return truncated
	}
	out := &Error{Kind: KindDecode, Message: message}
	switch code {
	case wasmErrArgument:
		out.Kind = KindArgument
	case wasmErrVerification:
		out.Kind = KindVerification
	}
	if out.Message == "" {
		out.Message = "wasm call failed"
	}
	return out
}
