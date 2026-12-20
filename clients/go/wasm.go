package teevm

// Wasm guest ABI: alloc, dealloc, call, last_error_ptr, last_error_len.
// call returns (out_ptr << 32) | out_len. On error it returns 0 and last_error
// holds a u32 code, message blob, optional encryption key, and variant blob.
// Input and output use the length-prefixed encoding in codec.go.

import (
	"context"
	"fmt"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	opSetIdentity            int32 = 1
	opIdentityPrincipal      int32 = 2
	opIdentityDER            int32 = 3
	opSign                   int32 = 4
	opSetRootKey             int32 = 5
	opEncodeQuery            int32 = 6
	opEncodeCall             int32 = 7
	opEncodeReadState        int32 = 8
	opDecodeQuery            int32 = 9
	opDecodeCall             int32 = 10
	opDecodeReadState        int32 = 11
	opRequestStatus          int32 = 12
	opCandidEmpty            int32 = 13
	opCandidPrincipal        int32 = 14
	opDecodePrices           int32 = 15
	opDecodeBalance          int32 = 16
	opEncodeMetadata         int32 = 17
	opDecodeMetadata         int32 = 18
	opDecodeAttestationKey   int32 = 19
	opEncodePublicKeys       int32 = 20
	opDecodePublicKeys       int32 = 21
	opEncodePrepare          int32 = 22
	opDecodePrepare          int32 = 23
	opEncodeDeploy           int32 = 24
	opDecodeDeploy           int32 = 25
	opEncodeRun              int32 = 26
	opDecodeRun              int32 = 27
	opSeal                   int32 = 28
	opImmutable              int32 = 29
	opUpdatableFirst         int32 = 30
	opUpdatableReplace       int32 = 31
	opCheckAgainstStored     int32 = 32
	opModuleHash             int32 = 33
	opSignedMessage          int32 = 34
	opUpdatableVK            int32 = 35
	opVerifyAttestationKey   int32 = 36
	opVerifyPublicKeys       int32 = 37
	opVerifyStdout           int32 = 38
	opParsePrincipalText     int32 = 39
	opParsePrincipalBytes    int32 = 40
	opPrincipalText          int32 = 41
	opMainnetRootKey         int32 = 42
	opCertificateMaxAge      int32 = 43
	opEcdsaPrehashIsZero     int32 = 44
	opEncodePrices           int32 = 45
	opEncodeReadPaths        int32 = 46
	opVerifyQuery            int32 = 47
	opCheckSecp256k1         int32 = 48
	opVerifyProof            int32 = 49
	opMainnetAttestationKey  int32 = 50
	opPinnedAttestationKey   int32 = 51
	opVerifyPinnedProof      int32 = 52
	opVerifyPublicKeysAny    int32 = 53
	opValidateAttestationKey int32 = 54
)

type wasmModule struct {
	mu       sync.Mutex
	runtime  wazero.Runtime
	module   api.Module
	alloc    api.Function
	dealloc  api.Function
	invokeFn api.Function
	errPtr   api.Function
	errLen   api.Function
}

var (
	sharedOnce sync.Once
	shared     *wasmModule
	sharedErr  error
)

func sharedModule() (*wasmModule, error) {
	sharedOnce.Do(func() {
		shared, sharedErr = openModule(context.Background())
	})
	return shared, sharedErr
}

func openModule(ctx context.Context) (*wasmModule, error) {
	if len(coreWasm) == 0 {
		return nil, fmt.Errorf("embedded teevm-core wasm is empty; run scripts/build-go-wasm.sh")
	}
	rt := wazero.NewRuntime(ctx)
	compiled, err := rt.CompileModule(ctx, coreWasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	mod, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	m := &wasmModule{
		runtime:  rt,
		module:   mod,
		alloc:    mod.ExportedFunction("alloc"),
		dealloc:  mod.ExportedFunction("dealloc"),
		invokeFn: mod.ExportedFunction("call"),
		errPtr:   mod.ExportedFunction("last_error_ptr"),
		errLen:   mod.ExportedFunction("last_error_len"),
	}
	if m.alloc == nil || m.dealloc == nil || m.invokeFn == nil || m.errPtr == nil || m.errLen == nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("teevm-core wasm is missing an export")
	}
	return m, nil
}

func (m *wasmModule) close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runtime.Close(ctx)
}

func (m *wasmModule) invoke(op int32, input []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx := context.Background()
	var ptr uint32
	if len(input) > 0 {
		results, err := m.alloc.Call(ctx, uint64(len(input)))
		if err != nil {
			return nil, err
		}
		ptr = uint32(results[0])
		if !m.module.Memory().Write(ptr, input) {
			return nil, fmt.Errorf("wasm memory write failed")
		}
		defer m.dealloc.Call(ctx, uint64(ptr), uint64(len(input)))
	}
	results, err := m.invokeFn.Call(ctx, uint64(uint32(op)), uint64(ptr), uint64(len(input)))
	if err != nil {
		return nil, err
	}
	packed := results[0]
	if packed == 0 {
		err := m.lastError(ctx)
		if err == nil {
			return []byte{}, nil
		}
		return nil, err
	}
	outPtr := uint32(packed >> 32)
	outLen := uint32(packed)
	out, ok := m.module.Memory().Read(outPtr, outLen)
	if !ok {
		return nil, fmt.Errorf("wasm memory read failed")
	}
	copied := make([]byte, len(out))
	copy(copied, out)
	_, _ = m.dealloc.Call(ctx, uint64(outPtr), uint64(outLen))
	return copied, nil
}

func (m *wasmModule) lastError(ctx context.Context) error {
	ptrRes, err := m.errPtr.Call(ctx)
	if err != nil {
		return err
	}
	lenRes, err := m.errLen.Call(ctx)
	if err != nil {
		return err
	}
	if lenRes[0] == 0 {
		return nil
	}
	raw, ok := m.module.Memory().Read(uint32(ptrRes[0]), uint32(lenRes[0]))
	if !ok {
		return fmt.Errorf("wasm last error read failed")
	}
	copied := make([]byte, len(raw))
	copy(copied, raw)
	return parseWasmError(copied)
}

func (m *wasmModule) call(op int32, input []byte) ([]byte, error) {
	return m.invoke(op, input)
}

func parsePrincipalText(text string) (Principal, error) {
	mod, err := sharedModule()
	if err != nil {
		return Principal{}, err
	}
	var w writer
	w.str(text)
	bytes, err := mod.call(opParsePrincipalText, w.buf)
	if err != nil {
		return Principal{}, err
	}
	return principalFromBytes(bytes)
}

func principalFromBytes(bytes []byte) (Principal, error) {
	mod, err := sharedModule()
	if err != nil {
		return Principal{}, err
	}
	var w writer
	w.blob(bytes)
	canonical, err := mod.call(opParsePrincipalBytes, w.buf)
	if err != nil {
		return Principal{}, err
	}
	var tw writer
	tw.blob(canonical)
	textBytes, err := mod.call(opPrincipalText, tw.buf)
	if err != nil {
		return Principal{}, err
	}
	return Principal{bytes: canonical, text: string(textBytes)}, nil
}

// ParsePrincipal parses a textual principal.
func ParsePrincipal(text string) (Principal, error) {
	return parsePrincipalText(text)
}

// PrincipalFromBytes parses principal bytes.
func PrincipalFromBytes(bytes []byte) (Principal, error) {
	return principalFromBytes(bytes)
}
