package api

import (
	"testing"
	"time"
)

func TestLoginLimiterLocksAndResets(t *testing.T) {
	now := time.Unix(1000, 0)
	limiter := newLoginLimiter()
	limiter.now = func() time.Time { return now }

	for i := 0; i < limiter.limit-1; i++ {
		limiter.fail("203.0.113.1|alice")
		if ok, _ := limiter.allow("203.0.113.1|alice"); !ok {
			t.Fatalf("locked after %d failures", i+1)
		}
	}
	limiter.fail("203.0.113.1|alice")
	if ok, wait := limiter.allow("203.0.113.1|alice"); ok || wait <= 0 {
		t.Fatalf("expected lockout, ok=%v wait=%v", ok, wait)
	}
	// Other users/clients are unaffected.
	if ok, _ := limiter.allow("203.0.113.1|bob"); !ok {
		t.Fatal("limiter should be scoped by client+username")
	}
	now = now.Add(limiter.lockout + time.Second)
	if ok, _ := limiter.allow("203.0.113.1|alice"); !ok {
		t.Fatal("lockout should expire")
	}
	limiter.reset("203.0.113.1|alice")
	limiter.fail("203.0.113.1|alice")
	if ok, _ := limiter.allow("203.0.113.1|alice"); !ok {
		t.Fatal("reset should clear prior failures")
	}
}
