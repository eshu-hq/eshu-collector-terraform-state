// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"time"

	collector "github.com/eshu-hq/eshu-collector-terraform-state"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

// Closed reason tokens for backstop_forced diagnostics.
const (
	reasonGuardMismatch     = "guard_mismatch"
	reasonBackstopAge       = "backstop_age"
	reasonCursorIncomplete  = "cursor_incomplete"
	reasonCursorUnconfirmed = "cursor_unconfirmed"
)

// cursorClaim is the per-claim host cursor state: what the host injected,
// whether it applies, and the observation the collector fills while running.
type cursorClaim struct {
	// stored is the validated host cursor; nil on a miss or an invalid cursor.
	stored *scopecursor.State
	// invalidReason is the closed token set when the injected cursor was
	// malformed or oversized and therefore ignored (never terminal).
	invalidReason string
	// configFP is the fingerprint written into advanced cursors.
	configFP string
	// now stamps full_at on an advanced cursor and drives the backstop.
	now time.Time
	// prior is non-nil only when the guards matched and no backstop is due.
	prior *collector.PriorCursor
	// forcedReason names why a stored cursor was not applied.
	forcedReason string
	// obs receives the collector's cursor observation.
	obs *collector.CursorObservation
}

// newCursorClaim evaluates the host cursor against this claim's guards. A
// valid stored cursor owns the unchanged decision for the claim: when it does
// not apply (config changed, algorithm changed, 24h backstop due), the claim
// reads and emits in full and the static freshness.previousDigest is
// ignored so the full emit can re-establish the cursor.
func newCursorClaim(state scopecursor.State, found bool, invalidReason string, config map[string]any, scopeID string, now time.Time) cursorClaim {
	claim := cursorClaim{
		invalidReason: invalidReason,
		configFP:      configFingerprint(config, scopeID),
		now:           now,
		obs:           &collector.CursorObservation{},
	}
	if !found {
		return claim
	}
	claim.stored = &state
	switch {
	case state.CursorValue == collector.CursorUnconfirmedValue:
		claim.forcedReason = reasonCursorUnconfirmed
	case !scopecursor.GuardMatch(state, claim.configFP, collector.CursorDigestVersion):
		claim.forcedReason = reasonGuardMismatch
	case scopecursor.BackstopDue(state, now, collector.CursorFullReconcileMaxAge):
		claim.forcedReason = reasonBackstopAge
	default:
		claim.prior = collector.PriorFromState(state)
		if claim.prior == nil {
			claim.forcedReason = reasonCursorIncomplete
		}
	}
	return claim
}

// logStart emits the pre-collection cursor decision through logger.
func (c cursorClaim) logStart(ctx context.Context, logger *slog.Logger) {
	switch {
	case c.invalidReason != "":
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionIgnoredInvalid, c.invalidReason)
	case c.stored == nil:
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionMiss, "")
	case c.forcedReason != "":
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionBackstopForced, c.forcedReason)
	}
}

// finish resolves the cursor update for the claim result and logs the
// outcome decision. A nil update means the result carries no cursor object.
func (c cursorClaim) finish(ctx context.Context, logger *slog.Logger, result sdk.Result) *scopecursor.Update {
	update, decision, reason := collector.ResolveCursorUpdate(result, c.obs, collector.CursorGuard{
		ConfigFingerprint: c.configFP,
		DigestVersion:     collector.CursorDigestVersion,
		Now:               c.now,
		Stored:            c.stored,
	})
	if decision != "" {
		scopecursor.LogDecisionContext(ctx, logger, decision, reason)
	}
	return update
}

// configFingerprint hashes the effective non-secret claim config plus the
// scope ID. The freshness block (the static digest) and external_id are
// excluded, and the injected host cursor has already been stripped, so the
// fingerprint stays stable across runs of the same configuration.
func configFingerprint(config map[string]any, scopeID string) string {
	normalized := map[string]any{}
	for key, value := range config {
		if key == "freshness" {
			continue
		}
		normalized[key] = dropSecretKeys(value)
	}
	payload, err := json.Marshal(map[string]any{"config": normalized, "scope_id": scopeID})
	if err != nil {
		// A config that cannot be encoded never matches a stored guard.
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// dropSecretKeys returns value without external_id entries at any depth.
func dropSecretKeys(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			if key == "external_id" {
				continue
			}
			out[key] = dropSecretKeys(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = dropSecretKeys(child)
		}
		return out
	default:
		return value
	}
}
