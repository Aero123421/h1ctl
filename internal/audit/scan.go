package audit

import (
	"bytes"
	"io"
	"slices"
)

// scanChunk is how much scanLines reads per call. Entries are a few hundred
// bytes, so the newest ones usually sit in the first chunk.
const scanChunk = 64 << 10

// scanLines calls fn with every non-empty line of r[:size], last line first,
// until fn returns false. It reads backwards in chunks, so looking at the
// newest entries costs the same however large the log has grown. Lines longer
// than maxLineBytes are skipped. The slice passed to fn is only valid during
// the call.
func scanLines(r io.ReaderAt, size int64, fn func(line []byte) bool) error {
	chunk := make([]byte, min(size, scanChunk))
	var (
		carry    []byte // start of a line whose beginning is in an earlier chunk
		skipping bool   // inside an over-long line, discarding until it starts
	)
	for end := size; end > 0; {
		start := max(0, end-int64(len(chunk)))
		buf := chunk[:end-start]
		if n, err := r.ReadAt(buf, start); n < len(buf) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		end = start

		for {
			i := bytes.LastIndexByte(buf, '\n')
			if i < 0 {
				break
			}
			line := buf[i+1:]
			if len(carry) > 0 {
				line = slices.Concat(line, carry)
				carry = nil
			}
			if !skipping && len(line) > 0 && len(line) <= maxLineBytes && !fn(line) {
				return nil
			}
			skipping = false
			buf = buf[:i]
		}

		switch {
		case skipping:
		case len(buf)+len(carry) > maxLineBytes:
			skipping, carry = true, nil
		default:
			carry = slices.Concat(buf, carry)
		}
	}
	if !skipping && len(carry) > 0 {
		fn(carry)
	}
	return nil
}
