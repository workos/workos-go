// @oagen-ignore-file

package workos

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetry_500ThenSuccess(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"code":"server_error","message":"Internal Server Error"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":"org_123","name":"Test"}`))
	}))
	defer server.Close()

	client := NewClient("sk_test", WithBaseURL(server.URL), WithMaxRetries(2))
	result, err := client.Organizations().Get(context.Background(), "org_123")
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	if result.ID != "org_123" {
		t.Fatalf("expected org_123, got: %s", result.ID)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts, got: %d", attempts.Load())
	}
}

func TestRetry_RetryAfterHeaderRespected(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"code":"rate_limit","message":"Rate limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":"org_123","name":"Test"}`))
	}))
	defer server.Close()

	client := NewClient("sk_test", WithBaseURL(server.URL), WithMaxRetries(1))
	start := time.Now()
	_, err := client.Organizations().Get(context.Background(), "org_123")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}
	// Retry-After: 1 should cause at least ~1s delay
	if elapsed < 900*time.Millisecond {
		t.Fatalf("expected retry delay of ~1s, got: %s", elapsed)
	}
}

func TestParseAPIError_RetryAfterHTTPDate(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name    string
		status  int
		header  string
		wantMin int
		wantMax int
	}{
		{
			name:    "delay-seconds",
			status:  http.StatusTooManyRequests,
			header:  "30",
			wantMin: 30,
			wantMax: 30,
		},
		{
			name:    "http-date",
			status:  http.StatusTooManyRequests,
			header:  now.Add(30 * time.Second).Format(http.TimeFormat),
			wantMin: 29,
			wantMax: 31,
		},
		{
			name:    "http-date-503",
			status:  http.StatusServiceUnavailable,
			header:  now.Add(30 * time.Second).Format(http.TimeFormat),
			wantMin: 29,
			wantMax: 31,
		},
		{
			name:    "past-http-date",
			status:  http.StatusTooManyRequests,
			header:  now.Add(-time.Hour).Format(http.TimeFormat),
			wantMin: 0,
			wantMax: 0,
		},
		{
			name:    "unparseable",
			status:  http.StatusTooManyRequests,
			header:  "soon",
			wantMin: 0,
			wantMax: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tc.status,
				Header:     http.Header{"Retry-After": []string{tc.header}},
				Body:       io.NopCloser(strings.NewReader(`{"message":"slow down"}`)),
			}
			err := parseAPIError(resp)
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("parseAPIError() type %T, want *APIError in the chain", err)
			}
			if apiErr.RetryAfter < tc.wantMin || apiErr.RetryAfter > tc.wantMax {
				t.Fatalf("RetryAfter = %d, want %d..%d (header %q)", apiErr.RetryAfter, tc.wantMin, tc.wantMax, tc.header)
			}
		})
	}
}

func TestBackoff_HTTPDateRetryAfter(t *testing.T) {
	when := time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)
	resp := &http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Header:     http.Header{"Retry-After": []string{when}},
		Body:       io.NopCloser(strings.NewReader(`{"message":"unavailable"}`)),
	}
	wait := backoff(1, parseAPIError(resp))
	if wait < 29*time.Second || wait > 31*time.Second {
		t.Fatalf("backoff = %s, want about 30s from the HTTP-date Retry-After", wait)
	}
}

func TestBackoff_FarFutureHTTPDateDoesNotWrap(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": []string{"Fri, 31 Dec 9999 23:59:59 GMT"}},
		Body:       io.NopCloser(strings.NewReader(`{"message":"later"}`)),
	}
	wait := backoff(1, parseAPIError(resp))
	// Exponential backoff tops out at 30s. A wrapped Duration is negative or tiny.
	if wait <= 30*time.Second {
		t.Fatalf("backoff = %s, want a wait past the exponential cap for a far-future HTTP-date", wait)
	}
}

func TestRetry_ContextCanceledDuringBackoff(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"code":"server_error","message":"fail"}`))
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	client := NewClient("sk_test", WithBaseURL(server.URL), WithMaxRetries(5))
	_, err := client.Organizations().Get(ctx, "org_123")
	if err != context.DeadlineExceeded {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
}

func TestRetry_MaxRetriesZeroDisablesRetry(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"code":"server_error","message":"fail"}`))
	}))
	defer server.Close()

	client := NewClient("sk_test", WithBaseURL(server.URL), WithMaxRetries(0))
	_, err := client.Organizations().Get(context.Background(), "org_123")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected 1 attempt (no retries), got: %d", attempts.Load())
	}
}
