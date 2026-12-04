package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/cli"
)

// TestMain lets a test run this binary's main in a child process, with the
// real process-level behavior (signals, exit codes) that h1ctl has.
func TestMain(m *testing.M) {
	if os.Getenv("H1CTL_TEST_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// TestBrokenStdoutPipeIsReported runs h1ctl with stdout on a pipe nobody
// reads, as when an agent harness gives up on a call. h1ctl must report the
// lost result on stderr and exit 1, not die by SIGPIPE before the result
// handling (and the audit record of a finished call) can run.
func TestBrokenStdoutPipeIsReported(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close() // no reader: the first write fails with EPIPE
	defer w.Close()
	cmd := exec.Command(os.Args[0], "version")
	cmd.Env = append(os.Environ(), "H1CTL_TEST_RUN_MAIN=1")
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != cli.ExitInternal {
		t.Fatalf("h1ctl with a broken stdout pipe: %v (exit code %d), want exit %d; stderr %q",
			err, exitCode(exit), cli.ExitInternal, stderr.String())
	}
	if !strings.Contains(stderr.String(), "could not write the result to stdout") {
		t.Errorf("stderr must report the lost result: %q", stderr.String())
	}
}

func exitCode(e *exec.ExitError) int {
	if e == nil {
		return 0
	}
	return e.ExitCode()
}
