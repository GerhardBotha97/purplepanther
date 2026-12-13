package api

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/purplepanther/purplepanther/internal/auth"
)

type rateBucket struct {
	count int
	reset time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]rateBucket
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: map[string]rateBucket{}}
}

func (l *rateLimiter) allow(key string, limit int, window time.Duration) (int, time.Time, bool) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	bucket, ok := l.buckets[key]
	if !ok || now.After(bucket.reset) {
		bucket = rateBucket{count: 0, reset: now.Add(window)}
	}
	bucket.count++
	l.buckets[key] = bucket
	if len(l.buckets) > 10000 {
		for k, value := range l.buckets {
			if now.After(value.reset) {
				delete(l.buckets, k)
			}
		}
	}
	remaining := limit - bucket.count
	if remaining < 0 {
		remaining = 0
	}
	return remaining, bucket.reset, bucket.count <= limit
}

func (s *Server) withRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api/v1/webhooks/github" {
			next.ServeHTTP(w, r)
			return
		}
		key := "ip:" + clientIP(r)
		if principal, ok := auth.FromContext(r.Context()); ok {
			key = "principal:" + principal.ID
		}
		limit := 240
		if r.URL.Path == "/api/v1/auth/login" {
			limit = 10
			key = "login:" + clientIP(r)
		}
		remaining, reset, allowed := s.limiter.allow(key, limit, time.Minute)
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(reset).Seconds()))))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
