package teevm

// Length-prefixed binary encoding shared with the wasm guest.
// Integers are little-endian. A blob is a u32 length followed by that many bytes.
// A string is a blob of UTF-8. An optional blob is a u8 present flag and, when
// present, a blob. u128 values are 16 little-endian bytes.

import (
	"encoding/binary"
	"fmt"
)

type writer struct {
	buf []byte
}

func (w *writer) u8(v byte) { w.buf = append(w.buf, v) }

func (w *writer) u32(v uint32) {
	w.buf = binary.LittleEndian.AppendUint32(w.buf, v)
}

func (w *writer) u64(v uint64) {
	w.buf = binary.LittleEndian.AppendUint64(w.buf, v)
}

func (w *writer) u128(v [16]byte) { w.buf = append(w.buf, v[:]...) }

func (w *writer) blob(v []byte) {
	w.u32(uint32(len(v)))
	w.buf = append(w.buf, v...)
}

func (w *writer) str(v string) { w.blob([]byte(v)) }

func (w *writer) optionalBlob(v []byte, present bool) {
	if !present {
		w.u8(0)
		return
	}
	w.u8(1)
	w.blob(v)
}

type reader struct {
	buf []byte
	off int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || r.off+n > len(r.buf) {
		return nil, fmt.Errorf("truncated wasm output")
	}
	out := r.buf[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *reader) u8() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *reader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func (r *reader) i64() (int64, error) {
	v, err := r.u64()
	return int64(v), err
}

func (r *reader) blob() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	b, err := r.take(int(n))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out, nil
}

func (r *reader) str() (string, error) {
	b, err := r.blob()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *reader) optionalBlob() ([]byte, bool, error) {
	flag, err := r.u8()
	if err != nil {
		return nil, false, err
	}
	switch flag {
	case 0:
		return nil, false, nil
	case 1:
		b, err := r.blob()
		return b, true, err
	default:
		return nil, false, fmt.Errorf("optional flag must be 0 or 1")
	}
}

func (r *reader) finish() error {
	if r.off != len(r.buf) {
		return fmt.Errorf("trailing bytes in wasm output")
	}
	return nil
}

func u128le(n uint64) [16]byte {
	var out [16]byte
	binary.LittleEndian.PutUint64(out[:8], n)
	return out
}
