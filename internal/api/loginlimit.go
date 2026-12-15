package api

import (
	"sync"
	"time"
)

type loginAttempt struct {
	failures    int
	firstAt     time.Time
	lockedUntil time.Time
}

// loginLimiter throttles repeated failed password logins per client+username.
type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttempt
	limit    int
	window   time.Duration
	lockout  time.Duration
	now      func() time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		attempts: map[string]*loginAttempt{},
		limit:    8,
		window:   15 * time.Minute,
		lockout:  15 * time.Minute,
		now:      time.Now,
	}
}

// allow reports whether a login attempt may proceed and, if locked, how long
// remains before another attempt is accepted.
func (l *loginLimiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	state, ok := l.attempts[key]
	if !ok {
		return true, 0
	}
	if now.Before(state.lockedUntil) {
		return false, state.lockedUntil.Sub(now)
	}
	if now.Sub(state.firstAt) > l.window {
		delete(l.attempts, key)
	}
	return true, 0
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	state, ok := l.attempts[key]
	if !ok || now.Sub(state.firstAt) > l.window {
		state = &loginAttempt{firstAt: now}
		l.attempts[key] = state
	}
	state.failures++
	if state.failures >= l.limit {
		state.lockedUntil = now.Add(l.lockout)
	}
	// Bound memory for long-running processes under credential stuffing.
	if len(l.attempts) > 4096 {
		for key, attempt := range l.attempts {
			if now.After(attempt.lockedUntil) && now.Sub(attempt.firstAt) > l.window {
				delete(l.attempts, key)
			}
		}
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}
