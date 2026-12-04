// Package tty talks to the human at the controlling terminal: it decides
// whether a session is interactive, opens /dev/tty (CONIN$/CONOUT$ on
// Windows) independently of stdin/stdout, flushes input typed ahead of a
// prompt, and renders the inline "h1ctl needs your OK" approval prompt.
//
// Prompts never use stdin or stdout: stdin may carry a request body
// (--file -) and stdout carries exactly one JSON envelope.
package tty

import (
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/x/term"
)

// Terminal is an open controlling terminal.
type Terminal interface {
	io.ReadWriter
	// Raw switches the terminal to raw (unbuffered, no echo) input and
	// returns a function that restores the previous mode.
	Raw() (restore func(), err error)
	// Flush discards input that was typed but not yet read, so keys
	// pressed before a prompt appeared cannot answer it.
	Flush() error
	Close() error
}

// Environment variables that force non-interactive behavior.
const (
	EnvNoPrompt = "H1CTL_NO_PROMPT"
	EnvCI       = "CI"
)

// Interactive reports whether a human is plausibly at a terminal: prompts
// are not disabled via H1CTL_NO_PROMPT or CI, stdin or stderr is a terminal
// (an agent harness usually pipes all three standard streams), the
// controlling terminal can be opened, and, on Unix, this process is in the
// terminal's foreground process group (a background job must not read keys
// meant for another program). Windows consoles have no process groups, so
// that last check does not exist there (see foreground in fg_windows.go).
func Interactive(getenv func(string) string, stdin, stderr *os.File) bool {
	if truthy(getenv(EnvNoPrompt)) || truthy(getenv(EnvCI)) {
		return false
	}
	if !IsTerminal(stdin) && !IsTerminal(stderr) {
		return false
	}
	t, err := Open()
	if err != nil {
		return false
	}
	defer t.Close()
	ft, ok := t.(*fileTerminal)
	return ok && foreground(ft.in)
}

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool { return f != nil && term.IsTerminal(f.Fd()) }

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// fileTerminal implements Terminal over OS file handles.
type fileTerminal struct {
	in, out *os.File
}

func (t *fileTerminal) Read(p []byte) (int, error)  { return t.in.Read(p) }
func (t *fileTerminal) Write(p []byte) (int, error) { return t.out.Write(p) }

func (t *fileTerminal) Raw() (func(), error) {
	state, err := term.MakeRaw(t.in.Fd())
	if err != nil {
		return nil, err
	}
	return func() { _ = term.Restore(t.in.Fd(), state) }, nil
}

func (t *fileTerminal) Flush() error { return flushInput(t.in) }

// Width reports the terminal's width in cells, or 0 when it is unknown.
func (t *fileTerminal) Width() int {
	w, _, err := term.GetSize(t.out.Fd())
	if err != nil {
		return 0
	}
	return w
}

func (t *fileTerminal) Close() error {
	err := t.in.Close()
	if t.out != t.in {
		if cerr := t.out.Close(); err == nil {
			err = cerr
		}
	}
	return err
}
