package ratelimit

import "golang.org/x/time/rate"

// Allow reports whether a token is immediately available for targetURL
// without blocking. Returns true when rate limiting is disabled.
func (l *Limiter) Allow(targetURL string) bool {
	if l.rps <= 0 {
		return true
	}
	return l.limiterFor(domain(targetURL)).Allow()
}

// Reset discards all per-domain limiters, restoring each domain's bucket
// to its full burst capacity. Useful between scan sessions.
func (l *Limiter) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.limiters = make(map[string]*rate.Limiter)
}
