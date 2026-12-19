package teevm

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	ingressWindow = 4 * time.Minute
	pollAttempts  = 60
	pollSleep     = 500 * time.Millisecond
	maxHTTPBody   = 16 << 20
)

type icHTTP struct {
	url      string
	client   *http.Client
	wasm     *wasmModule
	now      func() time.Time
	maxAgeNs uint64
	rootKey  []byte
}

func (h *icHTTP) query(ctx context.Context, canister Principal, method string, args []byte) ([]byte, error) {
	expiry, nonce, err := h.expiryNonce()
	if err != nil {
		return nil, err
	}
	var w writer
	w.blob(canister.bytes)
	w.str(method)
	w.blob(args)
	w.u64(expiry)
	w.blob(nonce)
	packed, err := h.wasm.call(opEncodeQuery, w.buf)
	if err != nil {
		return nil, err
	}
	envelope, requestID, err := unpackEnvelope(packed)
	if err != nil {
		return nil, err
	}
	status, body, err := h.postOrFallback(ctx, canister, "query", envelope)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, transportError(fmt.Sprintf("query status %d", status))
	}
	cert, err := h.subnetCertificate(ctx, canister)
	if err != nil {
		return nil, err
	}
	now := uint64(h.now().UnixNano())
	var dw writer
	dw.blob(body)
	dw.blob(requestID)
	dw.blob(cert)
	dw.blob(canister.bytes)
	dw.blob(h.rootKey)
	dw.u128(u128le(now))
	dw.u128(u128le(h.maxAgeNs))
	return h.wasm.call(opVerifyQuery, dw.buf)
}

func (h *icHTTP) subnetCertificate(ctx context.Context, canister Principal) ([]byte, error) {
	expiry, _, err := h.expiryNonce()
	if err != nil {
		return nil, err
	}
	var w writer
	w.u32(1)
	w.u32(1)
	w.blob([]byte("subnet"))
	w.u64(expiry)
	packed, err := h.wasm.call(opEncodeReadPaths, w.buf)
	if err != nil {
		return nil, err
	}
	envelope, _, err := unpackEnvelope(packed)
	if err != nil {
		return nil, err
	}
	status, body, err := h.postOrFallback(ctx, canister, "read_state", envelope)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, transportError(fmt.Sprintf("read_state status %d", status))
	}
	var dw writer
	dw.blob(body)
	return h.wasm.call(opDecodeReadState, dw.buf)
}

func (h *icHTTP) update(ctx context.Context, canister Principal, method string, args []byte) ([]byte, error) {
	expiry, nonce, err := h.expiryNonce()
	if err != nil {
		return nil, err
	}
	var w writer
	w.blob(canister.bytes)
	w.str(method)
	w.blob(args)
	w.u64(expiry)
	w.blob(nonce)
	packed, err := h.wasm.call(opEncodeCall, w.buf)
	if err != nil {
		return nil, err
	}
	envelope, requestID, err := unpackEnvelope(packed)
	if err != nil {
		return nil, err
	}
	status, body, err := h.postOrFallback(ctx, canister, "call", envelope)
	if err != nil {
		return nil, err
	}
	if status == 202 || len(body) == 0 {
		return h.poll(ctx, canister, requestID)
	}
	if status != 200 {
		return nil, transportError(fmt.Sprintf("call status %d", status))
	}
	var dw writer
	dw.blob(body)
	decoded, err := h.wasm.call(opDecodeCall, dw.buf)
	if err != nil {
		return nil, err
	}
	r := reader{buf: decoded}
	kind, err := r.u8()
	if err != nil {
		return nil, decodeError(err.Error())
	}
	switch kind {
	case 0:
		return h.poll(ctx, canister, requestID)
	case 1:
		cert, err := r.blob()
		if err != nil {
			return nil, decodeError(err.Error())
		}
		return h.certifiedReply(canister, requestID, cert)
	case 2:
		message, err := r.str()
		if err != nil {
			return nil, decodeError(err.Error())
		}
		return nil, transportError(message)
	default:
		return nil, decodeError("unknown call reply")
	}
}

func (h *icHTTP) poll(ctx context.Context, canister Principal, requestID []byte) ([]byte, error) {
	for i := 0; i < pollAttempts; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		expiry, _, err := h.expiryNonce()
		if err != nil {
			return nil, err
		}
		var w writer
		w.blob(requestID)
		w.u64(expiry)
		packed, err := h.wasm.call(opEncodeReadState, w.buf)
		if err != nil {
			return nil, err
		}
		envelope, _, err := unpackEnvelope(packed)
		if err != nil {
			return nil, err
		}
		status, body, err := h.postOrFallback(ctx, canister, "read_state", envelope)
		if err != nil {
			return nil, err
		}
		if status != 200 {
			return nil, transportError(fmt.Sprintf("read_state status %d", status))
		}
		var dw writer
		dw.blob(body)
		cert, err := h.wasm.call(opDecodeReadState, dw.buf)
		if err != nil {
			return nil, err
		}
		reply, pending, err := h.lookup(canister, requestID, cert)
		if err != nil {
			return nil, err
		}
		if !pending {
			return reply, nil
		}
		timer := time.NewTimer(pollSleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, transportError("update call did not finish")
}

func (h *icHTTP) certifiedReply(canister Principal, requestID, certificate []byte) ([]byte, error) {
	reply, pending, err := h.lookup(canister, requestID, certificate)
	if err != nil {
		return nil, err
	}
	if pending {
		return nil, transportError("call certificate is not terminal")
	}
	return reply, nil
}

func (h *icHTTP) lookup(canister Principal, requestID, certificate []byte) ([]byte, bool, error) {
	now := uint64(h.now().UnixNano())
	var w writer
	w.blob(canister.bytes)
	w.blob(requestID)
	w.blob(certificate)
	w.blob(h.rootKey)
	w.u128(u128le(now))
	w.u128(u128le(h.maxAgeNs))
	decoded, err := h.wasm.call(opRequestStatus, w.buf)
	if err != nil {
		return nil, false, err
	}
	r := reader{buf: decoded}
	kind, err := r.u8()
	if err != nil {
		return nil, false, decodeError(err.Error())
	}
	switch kind {
	case 0:
		return nil, true, nil
	case 1:
		reply, err := r.blob()
		return reply, false, err
	case 2:
		message, err := r.str()
		if err != nil {
			return nil, false, decodeError(err.Error())
		}
		return nil, false, transportError(message)
	default:
		return nil, false, decodeError("unknown request status")
	}
}

func (h *icHTTP) postOrFallback(ctx context.Context, canister Principal, method string, body []byte) (int, []byte, error) {
	v3 := fmt.Sprintf("%s/api/v3/canister/%s/%s", h.url, canister.text, method)
	status, resp, err := h.post(ctx, v3, body)
	if err != nil {
		return 0, nil, err
	}
	if status != 404 {
		return status, resp, nil
	}
	v2 := fmt.Sprintf("%s/api/v2/canister/%s/%s", h.url, canister.text, method)
	return h.post(ctx, v2, body)
}

func (h *icHTTP) post(ctx context.Context, url string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, transportError(err.Error())
	}
	req.Header.Set("Content-Type", "application/cbor")
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, transportError(err.Error())
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody+1))
	if err != nil {
		return 0, nil, transportError(err.Error())
	}
	if len(data) > maxHTTPBody {
		return 0, nil, transportError("HTTP body exceeds 16 MiB")
	}
	return resp.StatusCode, data, nil
}

func (h *icHTTP) expiryNonce() (uint64, []byte, error) {
	now := h.now()
	expiry := uint64(now.Add(ingressWindow).UnixNano())
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return 0, nil, transportError(err.Error())
	}
	return expiry, nonce, nil
}

func unpackEnvelope(packed []byte) ([]byte, []byte, error) {
	r := reader{buf: packed}
	envelope, err := r.blob()
	if err != nil {
		return nil, nil, decodeError(err.Error())
	}
	requestID, err := r.blob()
	if err != nil {
		return nil, nil, decodeError(err.Error())
	}
	if err := r.finish(); err != nil {
		return nil, nil, decodeError(err.Error())
	}
	return envelope, requestID, nil
}

func trimURL(url string) string {
	return strings.TrimRight(url, "/")
}
