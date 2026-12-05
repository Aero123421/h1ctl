package h1api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/filelock"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// rateLimit is one of HackerOne's documented limits: at most capacity
// requests in any window.
type rateLimit struct {
	name     string // key in the shared state file
	capacity int
	window   time.Duration
}

// rateLimits are HackerOne's documented limits. Shared through a state file
// (Options.RateStateDir) each is a sliding window of request times. Without
// one, each becomes a token bucket whose capacity equals the limit, so a
// burst up to the limit is allowed and tokens refill continuously over the
// window.
var rateLimits = map[tools.RateClass]rateLimit{
	tools.RateRead:   {"read", 600, time.Minute},
	tools.RateWrite:  {"write", 25, 20 * time.Second},
	tools.RateScopes: {"scopes", 50, time.Minute},
}

// bucket is an in-process token bucket driven by an injected clock.
type bucket struct {
	mu       sync.Mutex
	capacity float64
	perSec   float64
	tokens   float64
	last     time.Time
}

func newBucket(capacity int, window time.Duration) *bucket {
	return &bucket{
		capacity: float64(capacity),
		perSec:   float64(capacity) / window.Seconds(),
		tokens:   float64(capacity),
	}
}

// reserve takes a token and returns 0, or returns how long to wait before a
// token is available.
func (b *bucket) reserve(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.last = now
	}
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = math.Min(b.capacity, b.tokens+elapsed.Seconds()*b.perSec)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return 0
	}
	return time.Duration(math.Ceil((1 - b.tokens) / b.perSec * float64(time.Second)))
}

// rateClasses returns the buckets a request draws from. Every non-GET request
// is a write whatever the registry says; structured scopes also count against
// the general read limit.
func rateClasses(t tools.Tool) []tools.RateClass {
	switch {
	case !t.ReadOnly():
		return []tools.RateClass{tools.RateWrite}
	case t.RateClass == tools.RateScopes:
		return []tools.RateClass{tools.RateScopes, tools.RateRead}
	}
	return []tools.RateClass{tools.RateRead}
}

// acquire waits until every class of the request has room. With a shared
// state file the classes are checked and recorded together under the
// account's lock, and any wait happens after the lock is released.
func (c *Client) acquire(ctx context.Context, classes []tools.RateClass) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.rateState == "" {
		return c.acquireLocal(ctx, classes)
	}
	for {
		wait, err := c.reserveShared(classes)
		if err != nil {
			// The limits are a courtesy to HackerOne, not a security
			// boundary: if the shared files cannot be used, this process's
			// own buckets still apply.
			return c.acquireLocal(ctx, classes)
		}
		if wait == 0 {
			return nil
		}
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

// acquireLocal waits until every in-process bucket of the request has
// granted a token.
func (c *Client) acquireLocal(ctx context.Context, classes []tools.RateClass) error {
	for _, class := range classes {
		b := c.buckets[class]
		for {
			wait := b.reserve(c.now())
			if wait == 0 {
				break
			}
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
		}
	}
	return nil
}

// rateStatePath returns the account's path prefix in dir: the state is
// <prefix>.json and its lock <prefix>.lock. A hash names the account, so the
// token identifier never appears in a file name.
func rateStatePath(dir, username string) string {
	sum := sha256.Sum256([]byte(username))
	return filepath.Join(dir, "ratelimit-"+hex.EncodeToString(sum[:8]))
}

// reserveShared admits the request against the account's shared state. It
// locks a separate lock file, because every write replaces the state file
// and a lock on the replaced file would guard nothing. The lock is held only
// while the state is read and rewritten, never across a wait.
func (c *Client) reserveShared(classes []tools.RateClass) (time.Duration, error) {
	if err := config.EnsurePrivateDir(filepath.Dir(c.rateState)); err != nil {
		return 0, err
	}
	lock, err := os.OpenFile(c.rateState+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return 0, err
	}
	defer lock.Close()
	if err := filelock.Lock(lock); err != nil {
		return 0, err
	}
	defer filelock.Unlock(lock)

	state := c.rateState + ".json"
	h := readRateHistory(state)
	if wait := h.admit(c.now(), classes); wait > 0 {
		return wait, nil
	}
	data, err := json.Marshal(h)
	if err != nil {
		return 0, err
	}
	return 0, config.WriteFileAtomic(state, data)
}

// rateHistory holds, per class name, the Unix-nanosecond start times of the
// requests in that class's window.
type rateHistory map[string][]int64

// maxRateState bounds the state file h1ctl reads; a real one holds at most
// 675 timestamps, a few kilobytes.
const maxRateState = 1 << 20

// readRateHistory loads the shared state. A missing, unreadable or corrupt
// file counts as empty, and the next admitted request rewrites it. So does
// anything but a regular file of plausible size: a FIFO or device planted in
// its place must neither block nor exhaust h1ctl while it holds the
// account's rate lock.
func readRateHistory(path string) rateHistory {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxRateState {
		return rateHistory{}
	}
	data, err := os.ReadFile(path)
	var h rateHistory
	if err != nil || json.Unmarshal(data, &h) != nil || h == nil {
		return rateHistory{}
	}
	return h
}

// admit drops each class's entries that have left its window or lie in the
// future (the clock was set back). If every class of the request has room,
// it records now in each and returns 0; otherwise it returns how long until
// they all have room.
func (h rateHistory) admit(now time.Time, classes []tools.RateClass) time.Duration {
	t := now.UnixNano()
	for _, l := range rateLimits {
		h[l.name] = slices.DeleteFunc(h[l.name], func(at int64) bool {
			return at > t || at <= t-int64(l.window)
		})
		slices.Sort(h[l.name])
	}
	var wait time.Duration
	for _, class := range classes {
		l := rateLimits[class]
		if s := h[l.name]; len(s) >= l.capacity {
			// There is room once the entry that fills the window leaves it.
			wait = max(wait, time.Duration(s[len(s)-l.capacity]+int64(l.window)-t))
		}
	}
	if wait > 0 {
		return wait
	}
	for _, class := range classes {
		name := rateLimits[class].name
		h[name] = append(h[name], t)
	}
	return 0
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
