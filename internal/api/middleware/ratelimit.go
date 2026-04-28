package middleware

import (
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// RateLimiterMiddleware creates a middleware that limits requests per minute
type RateLimiterMiddleware struct {
	limiters *sync.Map // map[string]*rate.Limiter
	rate    rate.Limit
	burst   int
}

// NewRateLimiterMiddleware creates a new rate limiter middleware
func NewRateLimiterMiddleware(requestsPerMinute int) *RateLimiterMiddleware {
	return &RateLimiterMiddleware{
		limiters: &sync.Map{},
		rate:    rate.Limit(requestsPerMinute) / 60.0, // per second
		burst:   requestsPerMinute,
	}
}

// Middleware returns the middleware function
func (rl *RateLimiterMiddleware) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Get client IP (simplified)
			clientIP := r.RemoteAddr
			if forwardedFor := r.Header.Get("X-Forwarded-For"); forwardedFor != "" {
				clientIP = strings.Split(forwardedFor, ",")[0]
			}

			// Get or create limiter for this client
			limiterI, _ := rl.limiters.LoadOrStore(clientIP, rate.NewLimiter(rl.rate, rl.burst))

			// Check if request is allowed
			if !limiterI.(*rate.Limiter).Allow() {
				w.Header().Set("Retry-After", "60")
				writeError(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "Rate limit exceeded. Please try again later.")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
