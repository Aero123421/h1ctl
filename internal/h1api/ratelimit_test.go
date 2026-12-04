package h1api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Aero123421/h1ctl/internal/config"
)

func TestWriteBucketRefillsOverTwentySeconds(t *testing.T) {
	var hits atomic.Int32
	c, ft := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, `{"data":{}}`)
	}), Options{})
	submit := Call{Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"}}
	run := func(n int) {
		for range n {
			if _, err := c.Execute(context.Background(), submit); err != nil {
				t.Fatal(err)
			}
		}
	}

	run(25)
	if len(ft.Waits()) != 0 {
		t.Fatalf("waited %v within the burst of 25", ft.Waits())
	}
	run(1)
	// 25 tokens per 20 s refill one token every 800 ms.
	if want := []time.Duration{800 * time.Millisecond}; !reflect.DeepEqual(ft.Waits(), want) {
		t.Fatalf("waits = %v, want %v", ft.Waits(), want)
	}
	ft.Advance(20 * time.Second)
	run(25)
	if len(ft.Waits()) != 1 || hits.Load() != 51 {
		t.Errorf("after a full refill: waits = %v, requests = %d; want no new wait, 51", ft.Waits(), hits.Load())
	}
}

func TestStructuredScopesAlsoDrawFromReadBucket(t *testing.T) {
	c, ft := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"data":[],"links":{}}`)
	}), Options{})
	read := Call{Tool: lookup(t, "payments.balance")}
	scopes := Call{Tool: lookup(t, "scopes.list"), Path: map[string]string{"handle": "security"}}
	for i := range 600 {
		call := read
		if i >= 550 {
			call = scopes
		}
		if _, err := c.Execute(context.Background(), call); err != nil {
			t.Fatal(err)
		}
	}
	if len(ft.Waits()) != 0 {
		t.Fatalf("waited %v within 550 reads + 50 scopes", ft.Waits())
	}
	if _, err := c.Execute(context.Background(), read); err != nil {
		t.Fatal(err)
	}
	// The 50 scopes requests used read tokens too, so the 601st read waits
	// for one token at 600/min.
	if want := []time.Duration{100 * time.Millisecond}; !reflect.DeepEqual(ft.Waits(), want) {
		t.Errorf("waits = %v, want %v", ft.Waits(), want)
	}
}

func TestBucketWaitHonorsContextCancellation(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, `{"data":{}}`)
	}), Options{})
	submit := Call{Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"}}
	for range 25 {
		if _, err := c.Execute(context.Background(), submit); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Execute(ctx, submit)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if hits.Load() != 25 {
		t.Errorf("server saw %d requests, want 25", hits.Load())
	}
}

func TestRealSleepHonorsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleepContext = %v, want context.Canceled", err)
	}
}

var rateBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func countingOK(hits *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, `{"data":{}}`)
	})
}

// sharedClient is a client for url that shares rate state through dir and
// takes its time from now and sleep.
func sharedClient(t *testing.T, url, dir string, creds config.Credentials,
	now func() time.Time, sleep func(context.Context, time.Duration) error) *Client {
	t.Helper()
	c, err := NewForTesting(url, creds, Options{RateStateDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	c.now, c.sleep = now, sleep
	return c
}

// statePath is the account's shared state file: ratelimit- plus the first
// 16 hex digits of the username's SHA-256.
func statePath(dir, username string) string {
	sum := sha256.Sum256([]byte(username))
	return filepath.Join(dir, "ratelimit-"+hex.EncodeToString(sum[:])[:16]+".json")
}

// stamps renders n copies of at as a JSON array body.
func stamps(at time.Time, n int) string {
	s := strconv.FormatInt(at.UnixNano(), 10)
	return strings.Repeat(s+",", n-1) + s
}

func writeState(t *testing.T, dir, content string) string {
	t.Helper()
	path := statePath(dir, testCreds.Username)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runWrites(t *testing.T, c *Client, n int) {
	t.Helper()
	for range n {
		if _, err := c.Execute(context.Background(), Call{Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSharedRateStateCoordinatesClients(t *testing.T) {
	dir := t.TempDir()
	var hits atomic.Int32
	srv := httptest.NewServer(countingOK(&hits))
	t.Cleanup(srv.Close)
	ft := &fakeTime{now: rateBase}
	first := sharedClient(t, srv.URL, dir, testCreds, ft.Now, ft.Sleep)
	second := sharedClient(t, srv.URL, dir, testCreds, ft.Now, ft.Sleep)

	for i := range 25 {
		runWrites(t, []*Client{first, second}[i%2], 1)
	}
	if len(ft.Waits()) != 0 {
		t.Fatalf("waited %v within 25 writes shared by two clients", ft.Waits())
	}
	runWrites(t, second, 1)
	// HackerOne allows 25 writes in any 20 s, so the 26th waits until the
	// first leaves that window.
	if want := []time.Duration{20 * time.Second}; !reflect.DeepEqual(ft.Waits(), want) {
		t.Fatalf("26th write: waits = %v, want %v", ft.Waits(), want)
	}
	if hits.Load() != 26 {
		t.Errorf("server saw %d writes, want 26", hits.Load())
	}

	fi, err := os.Stat(statePath(dir, testCreds.Username))
	if err != nil {
		t.Fatalf("per-account state file: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %v, want 0600", fi.Mode().Perm())
	}

	// Another account in the same directory has a budget of its own.
	other := sharedClient(t, srv.URL, dir, config.Credentials{Username: "other-ident", Token: "t"}, ft.Now, ft.Sleep)
	runWrites(t, other, 25)
	if len(ft.Waits()) != 1 {
		t.Errorf("another account's 25 writes waited: waits = %v", ft.Waits())
	}
}

// roundClock is a fake clock shared by concurrent clients. It moves only
// when the test advances it, and Sleep parks the caller until then, so every
// request admitted in one round starts at the same fake instant.
type roundClock struct {
	mu     sync.Mutex
	now    time.Time
	waits  []time.Duration
	wake   chan struct{}
	parked chan struct{} // one value per Sleep call
}

func (r *roundClock) Now() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

func (r *roundClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	r.waits = append(r.waits, d)
	wake := r.wake
	r.mu.Unlock()
	r.parked <- struct{}{}
	select {
	case <-wake:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// advance moves the clock and wakes every parked sleeper.
func (r *roundClock) advance(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.now = r.now.Add(d)
	close(r.wake)
	r.wake = make(chan struct{})
}

func TestSharedRateStateLimitsConcurrentClients(t *testing.T) {
	const clients = 60
	dir := t.TempDir()
	clock := &roundClock{now: rateBase, wake: make(chan struct{}), parked: make(chan struct{}, clients)}
	var mu sync.Mutex
	var starts []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		starts = append(starts, clock.Now())
		mu.Unlock()
		writeJSON(w, 200, `{"data":{}}`)
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	done := make(chan error, clients)
	submit := Call{Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"}}
	for range clients {
		c := sharedClient(t, srv.URL, dir, testCreds, clock.Now, clock.Sleep)
		go func() {
			_, err := c.Execute(ctx, submit)
			done <- err
		}()
	}
	// A round lasts until every client has finished or parked in Sleep; only
	// then does the clock move, so each start time is its admission round.
	for running, finished := clients, 0; finished < clients; {
		parked := 0
		for ; running > 0; running-- {
			select {
			case <-clock.parked:
				parked++
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				finished++
			case <-time.After(10 * time.Second):
				t.Fatalf("clients did not settle: %d still running", running)
			}
		}
		if parked > 0 {
			clock.advance(20 * time.Second)
		}
		running = parked
	}

	mu.Lock()
	defer mu.Unlock()
	if len(starts) != clients {
		t.Fatalf("server saw %d writes, want %d", len(starts), clients)
	}
	slices.SortFunc(starts, func(a, b time.Time) int { return a.Compare(b) })
	for i, j := 0, 0; i < len(starts); i++ {
		for j < len(starts) && starts[j].Sub(starts[i]) < 20*time.Second {
			j++
		}
		if j-i > 25 {
			t.Fatalf("%d writes started within 20s of %v, want at most 25", j-i, starts[i].Sub(rateBase))
		}
	}
	perRound := map[time.Duration]int{}
	for _, s := range starts {
		perRound[s.Sub(rateBase)]++
	}
	if want := map[time.Duration]int{0: 25, 20 * time.Second: 25, 40 * time.Second: 10}; !reflect.DeepEqual(perRound, want) {
		t.Errorf("writes per start offset = %v, want %v", perRound, want)
	}
	for _, w := range clock.waits {
		if w != 20*time.Second {
			t.Errorf("a client waited %v, want 20s", w)
		}
	}
}

func TestSharedRateStateDiscardsFutureEntries(t *testing.T) {
	dir := t.TempDir()
	// A full window stamped an hour ahead, as a clock later set back leaves.
	writeState(t, dir, `{"write":[`+stamps(rateBase.Add(time.Hour), 25)+`]}`)
	var hits atomic.Int32
	c, ft := newTestClient(t, countingOK(&hits), Options{RateStateDir: dir})
	runWrites(t, c, 25)
	if len(ft.Waits()) != 0 {
		t.Errorf("waited %v behind entries from the future", ft.Waits())
	}
}

func TestSharedRateStateRecoversFromCorruptFile(t *testing.T) {
	full := stamps(rateBase, 25) // a full write window at the clock's start
	for _, tc := range []struct {
		name, content string
		unreadable    bool
	}{
		{name: "not JSON", content: "garbage"},
		{name: "truncated", content: `{"write":[` + stamps(rateBase, 3) + `,`},
		{name: "wrong type", content: `{"write":"soon"}`},
		{name: "empty", content: ""},
		// Unmarshal fills "write" before it fails on "read"; the file as a
		// whole still counts as empty.
		{name: "valid entries beside an error", content: `{"write":[` + full + `],"read":"x"}`},
		{name: "unreadable", content: `{"write":[` + full + `]}`, unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeState(t, dir, tc.content)
			if tc.unreadable {
				if runtime.GOOS == "windows" || os.Geteuid() == 0 {
					t.Skip("needs Unix permissions that bind the user")
				}
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			var hits atomic.Int32
			c, ft := newTestClient(t, countingOK(&hits), Options{RateStateDir: dir})
			runWrites(t, c, 25)
			if len(ft.Waits()) != 0 {
				t.Fatalf("waited %v; a corrupt file must count as empty", ft.Waits())
			}
			// The rewritten file now carries the 25 writes.
			runWrites(t, c, 1)
			if want := []time.Duration{20 * time.Second}; !reflect.DeepEqual(ft.Waits(), want) {
				t.Errorf("26th write: waits = %v, want %v", ft.Waits(), want)
			}
		})
	}
}

// Rate limiting is a courtesy to HackerOne, not a security boundary: when the
// state directory cannot be used, requests still go out under this process's
// own buckets.
func TestUnusableRateStateDirFallsBackToProcessBuckets(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	c, ft := newTestClient(t, countingOK(&hits), Options{RateStateDir: notADir})
	runWrites(t, c, 26)
	if want := []time.Duration{800 * time.Millisecond}; !reflect.DeepEqual(ft.Waits(), want) || hits.Load() != 26 {
		t.Errorf("waits = %v after %d writes, want %v after 26", ft.Waits(), hits.Load(), want)
	}
}

// A structured scopes request needs room in the scopes and read windows
// alike; a plain read draws from the read window only.
func TestSharedRateStateChecksEveryClassOfARequest(t *testing.T) {
	scopes := Call{Tool: lookup(t, "scopes.list"), Path: map[string]string{"handle": "security"}}
	read := Call{Tool: lookup(t, "payments.balance")}
	for _, tc := range []struct {
		name, state string
		call        Call
		wantWaits   []time.Duration
	}{
		{"full read window holds back scopes", `{"read":[` + stamps(rateBase, 600) + `]}`, scopes, []time.Duration{time.Minute}},
		{"full scopes window leaves reads alone", `{"scopes":[` + stamps(rateBase, 50) + `]}`, read, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeState(t, dir, tc.state)
			c, ft := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, 200, `{"data":[],"links":{}}`)
			}), Options{RateStateDir: dir})
			if _, err := c.Execute(context.Background(), tc.call); err != nil {
				t.Fatal(err)
			}
			if got := ft.Waits(); !reflect.DeepEqual(got, tc.wantWaits) {
				t.Errorf("waits = %v, want %v", got, tc.wantWaits)
			}
		})
	}
}
