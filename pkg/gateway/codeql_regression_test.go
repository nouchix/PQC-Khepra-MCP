package gateway

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestBackoffStaysCappedAfterManyViolations(t *testing.T) {
	c := &ControlLayer{rateLimitConfig: &RateLimitConfig{
		BackoffStrategy: "exponential", MaxBackoffDuration: 5 * time.Minute,
	}}
	l := &RateLimiter{IdentityID: "client-0001"}
	for i := 1; i <= 100; i++ {
		start := time.Now()
		c.applyBackoff(l)
		d := l.BackoffUntil.Sub(start)
		if d <= 0 || d > 5*time.Minute+time.Second {
			t.Fatalf("violation %d: backoff %v is outside (0, 5m]", i, d)
		}
	}
}

func TestShortEnrollmentTokenIsRejected(t *testing.T) {
	auth := &AuthLayer{config: &AuthConfig{EnrollmentTokenHeader: "X-Enroll"}}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("X-Enroll", "abc")
	if _, err := auth.authenticateEnrollment(r); err == nil {
		t.Fatal("expected a short token to be rejected")
	}
}
