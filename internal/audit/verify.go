package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// Verify checks the whole chain from the first line: every line must parse,
// seq must count up from 1 without gaps, each prev_hash must equal the
// previous entry's hash and every hash must recompute from its entry. It stops
// at the first problem. A missing or empty log verifies with Head "genesis".
//
// Corruption is reported in the result (OK is false, Entries and Head describe
// the intact prefix, BrokenAt and Problem the first bad line); the error is
// only for I/O failures.
func (l *Log) Verify() (VerifyResult, error) {
	f, err := os.Open(l.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return VerifyResult{OK: true, Head: Genesis}, nil
	}
	if err != nil {
		return VerifyResult{}, fmt.Errorf("audit: open log: %w", err)
	}
	defer f.Close()

	var res VerifyResult
	err = withLock(f, false, func() (err error) {
		res, err = verifyChain(f)
		return err
	})
	if err != nil {
		return VerifyResult{}, err
	}
	return res, nil
}

func verifyChain(r io.Reader) (VerifyResult, error) {
	br := bufio.NewReaderSize(r, scanChunk)
	res := VerifyResult{Head: Genesis}
	broken := func(line int, problem string) (VerifyResult, error) {
		res.BrokenAt, res.Problem = line, problem
		return res, nil
	}
	var buf []byte
	for n := 1; ; n++ {
		line, end, err := readLine(br, buf)
		if err == io.EOF {
			res.OK = true
			return res, nil
		}
		if err != nil {
			return VerifyResult{}, fmt.Errorf("audit: read log: %w", err)
		}
		buf = line
		switch end {
		case lineTooLong:
			return broken(n, fmt.Sprintf("line exceeds %d bytes", maxLineBytes))
		case lineUnterminated:
			return broken(n, "final line has no newline (interrupted write)")
		}

		e, err := parseLine(line)
		if err != nil {
			return broken(n, "line is not a valid audit entry")
		}
		if want := uint64(res.Entries) + 1; e.Seq != want {
			return broken(n, fmt.Sprintf("seq is %d, want %d", e.Seq, want))
		}
		if e.PrevHash != res.Head {
			return broken(n, "prev_hash does not match the previous entry")
		}
		if h, err := hashOf(e); err != nil || h != e.Hash {
			return broken(n, "hash does not match the entry content")
		}
		res.Entries++
		res.Head = e.Hash
	}
}

// lineEnd says how readLine's line ended.
type lineEnd int

const (
	lineTerminated   lineEnd = iota // ended with a newline
	lineUnterminated                // the file ended first
	lineTooLong                     // longer than maxLineBytes; content dropped
)

// readLine reads the next line without its newline into buf's storage. It
// returns io.EOF only when no bytes remained.
func readLine(br *bufio.Reader, buf []byte) (line []byte, end lineEnd, err error) {
	line = buf[:0]
	long := false
	for {
		part, err := br.ReadSlice('\n')
		// The newline is not part of the limit, so allow one extra byte.
		if !long && len(line)+len(part) > maxLineBytes+1 {
			long = true
			line = line[:0]
		}
		if !long {
			line = append(line, part...)
		}
		switch err {
		case bufio.ErrBufferFull:
			continue
		case nil:
			end = lineTerminated
		case io.EOF:
			if len(part) == 0 && len(line) == 0 && !long {
				return nil, 0, io.EOF
			}
			end = lineUnterminated
		default:
			return nil, 0, err
		}
		line = bytes.TrimSuffix(line, []byte{'\n'})
		if long || len(line) > maxLineBytes {
			end = lineTooLong
		}
		return line, end, nil
	}
}
