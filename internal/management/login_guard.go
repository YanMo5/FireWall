package management

import (
	"sync"
	"time"
)

// Per-account brake on credential guessing.
//
// The router's LoginLimit is keyed by source IP: it stops one host from hammering
// the login route, and nothing else. A spray spread over many sources is invisible
// to it, while the account being guessed is the one thing that stays constant. This
// guard is keyed by account name, applies to names that do not exist (so the brake
// cannot be used to confirm which accounts are real), and doubles the lockout
// window on every further failure past the threshold.
const (
	loginMaxFails     = 5
	loginBaseLock     = 15 * time.Second
	loginMaxLock      = 15 * time.Minute
	loginGuardMaxKeys = 10_000
)

type loginState struct {
	count int
	until time.Time
}

type loginGuard struct {
	mu    sync.Mutex
	now   func() time.Time
	fails map[string]*loginState
}

func newLoginGuard(now func() time.Time) *loginGuard {
	if now == nil {
		now = time.Now
	}
	return &loginGuard{now: now, fails: make(map[string]*loginState)}
}

// allow reports whether an attempt may proceed, and how long the caller must wait
// when it may not. The elapsed window is not cleared here: the count has to survive
// so a caller that keeps guessing keeps doubling.
func (g *loginGuard) allow(username string) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.fails[username]
	if !ok {
		return true, 0
	}
	now := g.now()
	if now.Before(st.until) {
		return false, st.until.Sub(now)
	}
	return true, 0
}

// fail records one failed attempt and extends the lockout once the count crosses
// the threshold.
func (g *loginGuard) fail(username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.fails) >= loginGuardMaxKeys {
		g.sweepLocked()
	}
	st, ok := g.fails[username]
	if !ok {
		st = &loginState{}
		g.fails[username] = st
	}
	st.count++
	if st.count < loginMaxFails {
		return
	}
	shift := uint(st.count - loginMaxFails)
	if shift > 16 {
		shift = 16
	}
	window := loginBaseLock << shift
	if window <= 0 || window > loginMaxLock {
		window = loginMaxLock
	}
	st.until = g.now().Add(window)
}

// reset clears the account after a successful sign-in.
func (g *loginGuard) reset(username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.fails, username)
}

// sweepLocked drops entries whose lockout long expired and whose count no longer
// matters, so a rotating username list cannot grow the map without bound.
func (g *loginGuard) sweepLocked() {
	now := g.now()
	for k, st := range g.fails {
		if st.until.IsZero() || now.Sub(st.until) > loginMaxLock {
			delete(g.fails, k)
		}
	}
}
