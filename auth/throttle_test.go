package auth

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestLimiterBackoffAndResetAfterSuccess(t *testing.T) {
	config := Config{
		MaxAttemptsPerConnection: 5,
		MaxFailuresPerIP:         3,
		MaxFailuresPerAccount:    3,
		BackoffBase:              time.Second,
		BackoffMax:               4 * time.Second,
		FailureWindow:            time.Minute,
	}
	limiter := NewLimiter(config)
	now := time.Unix(100, 0)
	limiter.now = func() time.Time { return now }

	first := limiter.NewConnection("smtp", "192.0.2.10:2525")
	if err := first.Allow("Alice@example.test"); err != nil {
		t.Fatalf("first authentication attempt blocked: %v", err)
	}
	first.Failure("Alice@example.test")

	second := limiter.NewConnection("imap", "192.0.2.10:1143")
	if err := second.Allow("alice@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("second protocol attempt error = %v, want backoff", err)
	}

	now = now.Add(time.Second)
	if err := second.Allow("alice@example.test"); err != nil {
		t.Fatalf("attempt after backoff blocked: %v", err)
	}
	second.Failure("alice@example.test")
	now = now.Add(time.Second)
	if err := second.Allow("alice@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("exponential backoff error = %v, want backoff", err)
	}
	now = now.Add(time.Second)
	if err := second.Allow("alice@example.test"); err != nil {
		t.Fatalf("attempt after exponential backoff blocked: %v", err)
	}
	second.Success("alice@example.test")

	third := limiter.NewConnection("smtp", "192.0.2.10:2525")
	if err := third.Allow("alice@example.test"); err != nil {
		t.Fatalf("successful login did not reset shared limits: %v", err)
	}
}

func TestLimiterFailureReturnsBoundedResponseDelay(t *testing.T) {
	config := Config{
		MaxAttemptsPerConnection: 5,
		MaxFailuresPerIP:         10,
		MaxFailuresPerAccount:    10,
		BackoffBase:              10 * time.Millisecond,
		BackoffMax:               100 * time.Millisecond,
		ResponseDelayMax:         15 * time.Millisecond,
		FailureWindow:            time.Minute,
	}
	limiter := NewLimiter(config)
	now := time.Unix(150, 0)
	limiter.now = func() time.Time { return now }
	connection := limiter.NewConnection("smtp", "192.0.2.15:2525")

	if delay := connection.Failure("alice@example.test"); delay != 10*time.Millisecond {
		t.Fatalf("first response delay = %v, want 10ms", delay)
	}
	now = now.Add(10 * time.Millisecond)
	if err := connection.Allow("alice@example.test"); err != nil {
		t.Fatalf("attempt after first backoff blocked: %v", err)
	}
	if delay := connection.Failure("alice@example.test"); delay != 15*time.Millisecond {
		t.Fatalf("bounded response delay = %v, want 15ms", delay)
	}
}

func TestLimiterEnforcesConnectionIPAndAccountLimits(t *testing.T) {
	config := Config{
		MaxAttemptsPerConnection: 2,
		MaxFailuresPerIP:         2,
		MaxFailuresPerAccount:    2,
		BackoffBase:              time.Millisecond,
		BackoffMax:               time.Millisecond,
		FailureWindow:            time.Minute,
	}
	limiter := NewLimiter(config)
	now := time.Unix(200, 0)
	limiter.now = func() time.Time { return now }

	connection := limiter.NewConnection("smtp", "192.0.2.20:2525")
	if err := connection.Allow("alice@example.test"); err != nil {
		t.Fatal(err)
	}
	connection.Failure("alice@example.test")
	if err := connection.Allow("bob@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("IP limit error = %v, want backoff", err)
	}

	now = now.Add(time.Millisecond)
	otherIP := limiter.NewConnection("smtp", "192.0.2.21:2525")
	if err := otherIP.Allow("alice@example.test"); err != nil {
		t.Fatal(err)
	}
	otherIP.Failure("alice@example.test")
	if err := limiter.NewConnection("smtp", "192.0.2.22:2525").Allow("alice@example.test"); err != nil {
		t.Fatalf("failure from another source blocked account globally: %v", err)
	}

	if err := connection.Allow("new@example.test"); !errors.Is(err, ErrConnectionLimit) {
		t.Fatalf("connection limit error = %v, want connection limit", err)
	}
}

func TestLimiterSuccessDoesNotResetSourceIPFailures(t *testing.T) {
	config := Config{
		MaxAttemptsPerConnection: 5,
		MaxFailuresPerIP:         2,
		MaxFailuresPerAccount:    10,
		BackoffBase:              time.Second,
		BackoffMax:               time.Second,
		FailureWindow:            time.Minute,
	}
	limiter := NewLimiter(config)
	now := time.Unix(250, 0)
	limiter.now = func() time.Time { return now }

	connection := limiter.NewConnection("smtp", "192.0.2.25:2525")
	connection.Failure("bob@example.test")
	now = now.Add(time.Second)
	connection.Success("alice@example.test")
	connection.Failure("bob@example.test")
	if err := limiter.NewConnection("imap", "192.0.2.25:1143").Allow("carol@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("successful login reset failures against other accounts: %v", err)
	}
}

func TestLimiterAccountFailuresAreScopedToSourceIP(t *testing.T) {
	config := Config{
		MaxAttemptsPerConnection: 5,
		MaxFailuresPerIP:         10,
		MaxFailuresPerAccount:    2,
		BackoffBase:              time.Millisecond,
		BackoffMax:               time.Millisecond,
		FailureWindow:            time.Minute,
	}
	limiter := NewLimiter(config)
	now := time.Unix(275, 0)
	limiter.now = func() time.Time { return now }

	first := limiter.NewConnection("smtp", "192.0.2.26:2525")
	first.Failure("alice@example.test")
	if err := limiter.NewConnection("smtp", "192.0.2.27:2525").Allow("alice@example.test"); err != nil {
		t.Fatalf("one source blocked the account from another IP: %v", err)
	}
	now = now.Add(time.Millisecond)
	first.Failure("alice@example.test")
	if err := limiter.NewConnection("imap", "192.0.2.26:1143").Allow("alice@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("account/IP threshold error = %v, want backoff", err)
	}
}

func TestLimiterGroupsIPv6SourceAddressesBy64(t *testing.T) {
	config := Config{
		MaxAttemptsPerConnection: 5,
		MaxFailuresPerIP:         1,
		MaxFailuresPerAccount:    10,
		BackoffBase:              time.Second,
		BackoffMax:               time.Second,
		FailureWindow:            time.Minute,
	}
	limiter := NewLimiter(config)
	limiter.NewConnection("smtp", "[2001:db8:1:2::1]:2525").Failure("bob@example.test")
	if err := limiter.NewConnection("imap", "[2001:db8:1:2::abcd]:1143").Allow("alice@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("IPv6 address in same /64 was not grouped: %v", err)
	}
	if err := limiter.NewConnection("imap", "[2001:db8:1:3::1]:1143").Allow("alice@example.test"); err != nil {
		t.Fatalf("IPv6 address in another /64 was blocked: %v", err)
	}
}

func TestLimiterLogsMitigationDecisions(t *testing.T) {
	var logs bytes.Buffer
	config := DefaultConfig()
	config.BackoffBase = time.Second
	config.BackoffMax = time.Second
	config.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	limiter := NewLimiter(config)
	now := time.Unix(300, 0)
	limiter.now = func() time.Time { return now }

	connection := limiter.NewConnection("smtp", "192.0.2.30:2525")
	if err := connection.Allow("alice@example.test"); err != nil {
		t.Fatal(err)
	}
	connection.Failure("alice@example.test")
	if err := limiter.NewConnection("imap", "192.0.2.30:1143").Allow("alice@example.test"); !errors.Is(err, ErrBackoff) {
		t.Fatalf("backoff error = %v", err)
	}
	now = now.Add(time.Second)
	connection.Success("alice@example.test")

	output := logs.String()
	for _, decision := range []string{"decision=allow", "decision=backoff", "authentication throttle failure", "authentication throttle reset", "retry_after=1s", "protocol=smtp", "remote_addr=192.0.2.30:2525", "source_network=192.0.2.30"} {
		if !strings.Contains(output, decision) {
			t.Fatalf("logs omit %q: %s", decision, output)
		}
	}
	if strings.Contains(output, "password") || strings.Contains(output, "changeit") {
		t.Fatalf("logs contain credential material: %s", output)
	}
}

func TestLimiterLogsIPv6SourceNetworkAndRemoteAddress(t *testing.T) {
	var logs bytes.Buffer
	config := DefaultConfig()
	config.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	limiter := NewLimiter(config)
	connection := limiter.NewConnection("imap", "[2001:db8:1:2::abcd]:1143")
	connection.Failure("alice@example.test")

	output := logs.String()
	for _, field := range []string{"protocol=imap", "remote_addr=[2001:db8:1:2::abcd]:1143", "source_network=2001:db8:1:2::/64"} {
		if !strings.Contains(output, field) {
			t.Fatalf("logs omit %q: %s", field, output)
		}
	}
}
