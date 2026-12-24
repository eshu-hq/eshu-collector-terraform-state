// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-sdk/collector/health"
)

// TestOperatorHealth proves operators can inspect liveness, freshness,
// retries, failures, and bounded resource use through the shared SDK monitor
// this collector reports its stderr health line with.
func TestOperatorHealth(t *testing.T) {
	t.Parallel()

	monitor := health.NewMonitor(DefaultResourceUse())
	snapshot, resource := monitor.Snapshot()
	if !snapshot.Alive {
		t.Fatal("Alive = false, want true")
	}
	if resource.MaxRecordsPerClaim <= 0 || resource.MaxPayloadBytes <= 0 || resource.ClaimTimeoutSeconds <= 0 {
		t.Fatalf("resource bounds unset: %+v", resource)
	}
	at := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
	monitor.ObserveSuccess("digest-1", at)
	monitor.ObserveFailure("transient source timeout")
	snapshot, _ = monitor.Snapshot()
	if !snapshot.LastSuccessAt.Equal(at) {
		t.Fatalf("LastSuccessAt = %v, want %v", snapshot.LastSuccessAt, at)
	}
	if snapshot.LastDigest != "digest-1" {
		t.Fatalf("LastDigest = %q, want digest-1", snapshot.LastDigest)
	}
	if snapshot.ConsecutiveFailures != 1 {
		t.Fatalf("ConsecutiveFailures = %d, want 1", snapshot.ConsecutiveFailures)
	}
	if snapshot.LastError == "" {
		t.Fatal("LastError empty after failure")
	}
	for i := range 8 {
		if err := monitor.ObserveRetryAttempt(); err != nil {
			t.Fatalf("ObserveRetryAttempt() error = %v on iteration %d", err, i)
		}
	}
	if err := monitor.ObserveRetryAttempt(); err == nil {
		t.Fatal("retry past the bound of 8 must fail terminal")
	}
}

// TestSDKMonitorHealthLineBytes pins the stderr "collector health:" payload:
// last_success_at is omitted while zero (omitzero) and present, in UTC, after
// a success, beside this collector's own resource bounds.
func TestSDKMonitorHealthLineBytes(t *testing.T) {
	t.Parallel()

	monitor := health.NewMonitor(ResourceUse{MaxRecordsPerClaim: 1, MaxPayloadBytes: 2, ClaimTimeoutSeconds: 3})
	encode := func() string {
		snapshot, resource := monitor.Snapshot()
		line, err := json.Marshal(map[string]any{"health": snapshot, "resource": resource})
		if err != nil {
			t.Fatalf("json.Marshal() error = %v", err)
		}
		return string(line)
	}
	const resource = `"resource":{"max_records_per_claim":1,"max_payload_bytes":2,"claim_timeout_seconds":3}`
	const initial = `{"health":{"alive":true,"consecutive_failures":0,"retry_queue_depth":0,"max_retry_queue_depth":0},` + resource + `}`
	if got := encode(); got != initial {
		t.Fatalf("initial health line =\n%s\nwant\n%s", got, initial)
	}
	monitor.ObserveSuccess("hint-1", time.Date(2026, 10, 20, 12, 0, 0, 0, time.FixedZone("x", 3600)))
	const afterSuccess = `{"health":{"alive":true,"last_success_at":"2026-10-20T11:00:00Z","last_digest":"hint-1","consecutive_failures":0,"retry_queue_depth":0,"max_retry_queue_depth":0},` + resource + `}`
	if got := encode(); got != afterSuccess {
		t.Fatalf("health line after success =\n%s\nwant\n%s", got, afterSuccess)
	}
}

// TestDefaultResourceUseBounds pins the claim bounds the monitor reports.
func TestDefaultResourceUseBounds(t *testing.T) {
	t.Parallel()

	got := DefaultResourceUse()
	want := ResourceUse{MaxRecordsPerClaim: 5000, MaxPayloadBytes: 65536, ClaimTimeoutSeconds: 300}
	if got != want {
		t.Fatalf("DefaultResourceUse() = %+v, want %+v", got, want)
	}
}
