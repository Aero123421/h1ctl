package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"testing"
)

// The multi-process test re-executes this test binary as a child. The
// environment variables carry the log path and the number of appends, and the
// child blocks on stdin so every child starts at the same moment.
const (
	childPathEnv  = "H1CTL_AUDIT_TEST_CHILD_PATH"
	childCountEnv = "H1CTL_AUDIT_TEST_CHILD_COUNT"
	// childReserveEnv switches the child to reservations against this
	// limit; it prints how many succeeded.
	childReserveEnv = "H1CTL_AUDIT_TEST_CHILD_RESERVE"
)

func TestMain(m *testing.M) {
	if path := os.Getenv(childPathEnv); path != "" {
		os.Exit(runChild(path, os.Getenv(childCountEnv)))
	}
	os.Exit(m.Run())
}

// runChild appends count entries to the log at path once stdin closes.
func runChild(path, count string) int {
	n, err := strconv.Atoi(count)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad count:", err)
		return 2
	}
	io.Copy(io.Discard, os.Stdin)
	l := Open(path)
	if limit, err := strconv.Atoi(os.Getenv(childReserveEnv)); err == nil {
		won := 0
		for range n {
			switch _, err := l.Reserve(started("capped.tool"), epoch, limit); {
			case err == nil:
				won++
			case !errors.Is(err, ErrLimitReached):
				fmt.Fprintln(os.Stderr, "reserve:", err)
				return 1
			}
		}
		fmt.Println(won)
		return 0
	}
	for i := range n {
		if _, err := l.Append(call(fmt.Sprintf("proc.%d.%d", os.Getpid(), i))); err != nil {
			fmt.Fprintln(os.Stderr, "append:", err)
			return 1
		}
	}
	return 0
}

// assertContiguous fails unless the log verifies with want entries whose seqs
// are exactly 1..want.
func assertContiguous(t *testing.T, l *Log, want int) []Entry {
	t.Helper()
	res, err := l.Verify()
	if err != nil || !res.OK || res.Entries != want {
		t.Fatalf("Verify = %+v, %v; want OK with %d entries", res, err, want)
	}
	got, err := l.Read(Filter{})
	if err != nil || len(got) != want {
		t.Fatalf("Read returned %d entries, %v; want %d", len(got), err, want)
	}
	for i, e := range got {
		if wantSeq := uint64(want - i); e.Seq != wantSeq {
			t.Fatalf("entry %d from the newest has seq %d, want %d", i, e.Seq, wantSeq)
		}
	}
	return got
}

func TestAppendFromManyGoroutines(t *testing.T) {
	const workers, each = 16, 10
	l := newLog(t)
	l.Now = nil // the injected clock is not safe for concurrent use

	var (
		start   = make(chan struct{})
		wg      sync.WaitGroup
		mu      sync.Mutex
		seqs    []uint64
		failure error
	)
	for w := range workers {
		wg.Go(func() {
			<-start
			for i := range each {
				e, err := l.Append(call(fmt.Sprintf("worker.%d.%d", w, i)))
				mu.Lock()
				if err != nil {
					failure = err
				}
				seqs = append(seqs, e.Seq)
				mu.Unlock()
			}
		})
	}
	close(start)
	wg.Wait()
	if failure != nil {
		t.Fatal(failure)
	}

	slices.Sort(seqs)
	for i, s := range seqs {
		if s != uint64(i+1) {
			t.Fatalf("returned seqs are not exactly 1..%d: %v", workers*each, seqs)
		}
	}
	assertContiguous(t, l, workers*each)
}

func TestAppendFromManyProcesses(t *testing.T) {
	const procs, each = 4, 15
	l := newLog(t)

	type child struct {
		cmd    *exec.Cmd
		stdin  io.WriteCloser
		stderr *bytes.Buffer
	}
	var children []child
	for range procs {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), childPathEnv+"="+l.Path, childCountEnv+"="+strconv.Itoa(each))
		stderr := new(bytes.Buffer)
		cmd.Stderr = stderr
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		children = append(children, child{cmd, stdin, stderr})
	}
	for _, c := range children {
		c.stdin.Close() // release every child at once
	}
	for _, c := range children {
		if err := c.cmd.Wait(); err != nil {
			t.Errorf("child failed: %v: %s", err, c.stderr)
		}
	}

	got := assertContiguous(t, l, procs*each)
	perProc := map[string]int{}
	for _, e := range got {
		var pid, i int
		if _, err := fmt.Sscanf(e.Tool, "proc.%d.%d", &pid, &i); err != nil {
			t.Fatalf("unexpected tool %q", e.Tool)
		}
		perProc[strconv.Itoa(pid)]++
	}
	if len(perProc) != procs {
		t.Errorf("entries came from %d processes, want %d: %v", len(perProc), procs, perProc)
	}
	for pid, n := range perProc {
		if n != each {
			t.Errorf("process %s wrote %d entries, want %d", pid, n, each)
		}
	}
}

func TestReadersDoNotBlockEachOther(t *testing.T) {
	l := newLog(t)
	appendN(t, l, 3)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got, err := l.Read(Filter{}); err != nil || len(got) != 3 {
				t.Errorf("Read = %d entries, %v", len(got), err)
			}
			if res, err := l.Verify(); err != nil || !res.OK {
				t.Errorf("Verify = %+v, %v", res, err)
			}
		})
	}
	wg.Wait()
}

// Review finding: concurrent invocations used to pass the hourly-cap check
// before any of them was logged. Reserve makes check-and-record atomic
// across goroutines and processes.
func TestReserveIsAtomicAcrossGoroutines(t *testing.T) {
	const workers, limit = 32, 5
	l := newLog(t)
	l.Now = nil
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		won  int
		errs []error
	)
	start := make(chan struct{})
	for range workers {
		wg.Go(func() {
			<-start
			_, err := l.Reserve(started("capped.tool"), epoch, limit)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrLimitReached):
				errs = append(errs, err)
			}
		})
	}
	close(start)
	wg.Wait()
	if len(errs) > 0 || won != limit {
		t.Fatalf("%d reservations succeeded (errors %v), want exactly %d", won, errs, limit)
	}
	assertContiguous(t, l, limit)
}

func TestReserveIsAtomicAcrossProcesses(t *testing.T) {
	const procs, each, limit = 4, 5, 7
	l := newLog(t)
	var (
		cmds   []*exec.Cmd
		stdins []io.WriteCloser
		outs   []*bytes.Buffer
	)
	for range procs {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), childPathEnv+"="+l.Path, childCountEnv+"="+strconv.Itoa(each),
			childReserveEnv+"="+strconv.Itoa(limit))
		out := new(bytes.Buffer)
		cmd.Stdout, cmd.Stderr = out, out
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds, stdins, outs = append(cmds, cmd), append(stdins, stdin), append(outs, out)
	}
	for _, s := range stdins {
		s.Close()
	}
	total := 0
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("child failed: %v: %s", err, outs[i])
		}
		n, err := strconv.Atoi(string(bytes.TrimSpace(outs[i].Bytes())))
		if err != nil {
			t.Fatalf("child output %q: %v", outs[i], err)
		}
		total += n
	}
	if total != limit {
		t.Fatalf("%d reservations succeeded across %d processes, want exactly %d", total, procs, limit)
	}
	assertContiguous(t, l, limit)
}
