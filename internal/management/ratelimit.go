package management

import (
	"sync"
	"time"
)

// maxBuckets bounds the limiter's map. Without it, an attacker rotating source IPs
// would turn the limiter itself into a memory-exhaustion vector.
const maxBuckets = 20_000

// bucket is one token bucket.
type bucket struct {
	tokens float64
	last   time.Time
}

// limiter is a token-bucket rate limiter keyed by principal or source IP.
//
// It is in-process on purpose: the management plane runs as a small number of
// nodes behind a load balancer, and a shared counter would add a database round
// trip to every request. The documented consequence is that the effective limit
// multiplies by the node count; that is acceptable for a login/abuse guard.
type limiter struct {
	rate    float64
	burst   float64
	now     func() time.Time
	mu      sync.Mutex
	buckets map[string]*bucket
}

func newLimiter(cfg RateLimit, now func() time.Time) *limiter {
	if now == nil {
		now = time.Now
	}
	return &limiter{
		rate:    cfg.PerSecond,
		burst:   float64(cfg.Burst),
		now:     now,
		buckets: make(map[string]*bucket),
	}
}

// allow consumes one token. When the bucket is empty it returns false and how long
// the caller should wait before retrying (for the Retry-After header).
func (l *limiter) allow(key string) (bool, time.Duration) {
	if key == "" || l.rate <= 0 || l.burst <= 0 {
		return true, 0
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			l.sweepLocked(now)
			if len(l.buckets) >= maxBuckets {
				// Fail closed for unseen keys instead of growing without bound:
				// the alternative is a limiter that runs the node out of memory.
				return false, time.Second
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	// Refill for the elapsed interval, capped at burst.
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}

// sweepLocked drops buckets that have been idle long enough to have refilled
// completely: they carry no information any more.
func (l *limiter) sweepLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.last) > time.Minute {
			delete(l.buckets, k)
		}
	}
}
