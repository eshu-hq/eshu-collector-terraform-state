// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"errors"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// failingReader simulates a broken CSPRNG: every read fails.
type failingReader struct{}

func (failingReader) Read(_ []byte) (int, error) {
	return 0, errors.New("simulated CSPRNG failure")
}

// TestGenerateEphemeralRedactionKeyReportsReadError proves a CSPRNG read
// failure surfaces as an error instead of panicking in library code.
func TestGenerateEphemeralRedactionKeyReportsReadError(t *testing.T) {
	t.Parallel()

	if _, err := generateEphemeralRedactionKey(failingReader{}); err == nil {
		t.Fatal("generateEphemeralRedactionKey(failingReader) = nil error, want non-nil")
	}
}

// TestDefaultRedactionKeyFailsClosedOnCSPRNGFailure proves an unset
// ESHU_TFSTATE_REDACTION_KEY with a broken CSPRNG returns a zero key instead
// of panicking, so downstream validation rejects it with a plain error.
func TestDefaultRedactionKeyFailsClosedOnCSPRNGFailure(t *testing.T) {
	// Not parallel: it mutates the process-wide ephemeral key globals.
	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "")

	ephemeralKeyMu.Lock()
	origReader := ephemeralKeyRandReader
	origMaterial := ephemeralKeyMaterial
	ephemeralKeyRandReader = failingReader{}
	ephemeralKeyMaterial = nil
	ephemeralKeyMu.Unlock()

	defer func() {
		ephemeralKeyMu.Lock()
		ephemeralKeyRandReader = origReader
		ephemeralKeyMaterial = origMaterial
		ephemeralKeyMu.Unlock()
	}()

	key := DefaultRedactionKey()
	if !key.IsZero() {
		t.Fatal("DefaultRedactionKey() with failing CSPRNG = non-zero key, want zero (fail closed)")
	}

	claim := sdk.Claim{
		ComponentID:   ComponentID,
		InstanceID:    "terraform-state-primary",
		CollectorKind: CollectorKind,
		SourceSystem:  SourceSystem,
		Scope:         sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"},
		GenerationID:  "generation-csprng-fail",
	}
	if _, err := Collect(claim, strings.NewReader(`{"version":4}`), CollectOptions{
		SourceURI:  "s3://bucket/csprng-fail.tfstate",
		ObservedAt: time.Date(2026, 4, 20, 0, 0, 0, 0, time.UTC),
	}); err == nil {
		t.Fatal("Collect() with failing CSPRNG = nil error, want fail-closed error")
	}

	// Restoring a healthy CSPRNG must recover because the failed attempt was not cached.
	ephemeralKeyMu.Lock()
	ephemeralKeyRandReader = origReader
	ephemeralKeyMu.Unlock()

	recovered := DefaultRedactionKey()
	if recovered.IsZero() {
		t.Fatal("DefaultRedactionKey() after restoring CSPRNG = zero key, want non-zero recovered key")
	}
}
