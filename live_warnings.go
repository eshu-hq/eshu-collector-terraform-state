// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
)

func emptyDiscoverySnapshotResult(claim sdk.Claim, observedAt time.Time, limits ResourceUse) (sdk.Result, error) {
	source := StateKey{BackendKind: BackendS3, Locator: liveEmptySourceURI}
	locatorHash := ScopeLocatorHash(source.BackendKind, source.Locator)
	payload := map[string]any{
		"lineage":           "",
		"serial":            int64(0),
		"backend_kind":      normalizedBackendKind(source.BackendKind),
		"locator_hash":      locatorHash,
		"format_version":    "",
		"terraform_version": "",
		"source_size_bytes": int64(0),
	}
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeTerraformStateSnapshot(tfstatev1.Snapshot{
			Lineage:          stringPtr(""),
			Serial:           int64Ptr(0),
			BackendKind:      stringPtr(normalizedBackendKind(source.BackendKind)),
			LocatorHash:      stringPtr(locatorHash),
			FormatVersion:    stringPtr(""),
			TerraformVersion: stringPtr(""),
			SourceSizeBytes:  int64Ptr(0),
		})
	})
	if encoded, err := json.Marshal(payload); err != nil || len(encoded) > limits.MaxPayloadBytes {
		return terminalResult(claim, observedAt, "payload-budget-exceeded"), nil
	}
	if 1 > limits.MaxRecordsPerClaim {
		return terminalResult(claim, observedAt, "record-budget-exceeded"), nil
	}

	stableKey := FactKindStateSnapshot + ":snapshot"
	fact := sdk.Fact{
		Kind:             FactKindStateSnapshot,
		SchemaVersion:    factSchemaV1,
		StableKey:        stableKey,
		SourceConfidence: sdk.SourceConfidenceObserved,
		ObservedAt:       observedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: SourceSystem,
			ScopeID:      claim.Scope.ID,
			GenerationID: claim.GenerationID,
			FactKey:      stableKey,
			URI:          sourceURI(source),
			RecordID:     locatorHash,
		},
		Payload: payload,
	}
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt, FreshnessHint: "states=0"},
		Facts:           []sdk.Fact{fact},
		Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: 1}},
	}, nil
}

// MissingIdentityPartialResult builds a ResultPartial carrying a classified
// blocking terraform_state_warning for a state document that lacks a non-blank
// lineage, without emitting an empty-identity snapshot fact.
func MissingIdentityPartialResult(claim sdk.Claim, opts CollectOptions) (sdk.Result, error) {
	observedAt := opts.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	limits := resolveLimits(opts.Limits)
	if !claim.Deadline.IsZero() && observedAt.After(claim.Deadline) {
		return terminalResult(claim, observedAt, "claim-deadline-exceeded"), nil
	}
	return liveWarningPartialResult(
		claim,
		resolveCollectStateKey(opts),
		observedAt,
		limits,
		WarningKindMissingIdentity,
		ReasonMissingLineage,
		nil,
	)
}

func sourceURIFromSnapshotScopeID(scopeID string) string {
	trimmed := strings.TrimSpace(scopeID)
	if rest, ok := strings.CutPrefix(trimmed, "state_snapshot:"); ok {
		if backend, hash, ok := strings.Cut(rest, ":"); ok {
			backend = string(normalizeBackendKind(backend))
			hash = strings.ToLower(strings.TrimSpace(hash))
			switch BackendKind(backend) {
			case BackendS3, BackendLocal, BackendGCS, BackendAzureRM, BackendRemote:
				if isLowerHexToken(hash) {
					return fmt.Sprintf("terraform-state:%s:%s", backend, hash)
				}
			}
		}
	}
	return sourceURI(StateKey{BackendKind: BackendS3, Locator: trimmed})
}

func isLowerHexToken(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func candidateWarningStableKey(warningKind, locator string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(locator)))
	return FactKindStateWarning + ":warning:" + warningKind + ":" + hex.EncodeToString(sum[:])[:16]
}

func liveWarningPartialResult(
	claim sdk.Claim,
	source StateKey,
	observedAt time.Time,
	limits ResourceUse,
	warningKind string,
	reason string,
	details map[string]any,
) (sdk.Result, error) {
	return liveWarningPartialResultForSource(claim, sourceURI(source), source.Locator, observedAt, limits, warningKind, reason, details)
}

func liveWarningPartialResultForSource(
	claim sdk.Claim,
	safeSource string,
	locatorForKey string,
	observedAt time.Time,
	limits ResourceUse,
	warningKind string,
	reason string,
	details map[string]any,
) (sdk.Result, error) {
	payload := buildWarningPayloadMap(warningPayload{
		WarningKind: warningKind,
		Reason:      reason,
		Source:      safeSource,
		Details:     details,
	})
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeTerraformStateWarning(tfstatev1.Warning{
			WarningKind:   warningKind,
			Reason:        reason,
			Source:        safeSource,
			Severity:      optionalStringPtr(payloadString(payload, "severity")),
			Actionability: optionalStringPtr(payloadString(payload, "actionability")),
		})
	})
	if encoded, err := json.Marshal(payload); err != nil || len(encoded) > limits.MaxPayloadBytes {
		return terminalResult(claim, observedAt, "payload-budget-exceeded"), nil
	}
	if 1 > limits.MaxRecordsPerClaim {
		return terminalResult(claim, observedAt, "record-budget-exceeded"), nil
	}
	if strings.TrimSpace(locatorForKey) == "" {
		locatorForKey = safeSource
	}
	warningKey := candidateWarningStableKey(warningKind, locatorForKey)
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultPartial,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt, FreshnessHint: "states=0"},
		Facts: []sdk.Fact{{
			Kind:             FactKindStateWarning,
			SchemaVersion:    factSchemaV1,
			StableKey:        warningKey,
			SourceConfidence: sdk.SourceConfidenceObserved,
			ObservedAt:       observedAt,
			SourceRef: sdk.SourceRef{
				SourceSystem: SourceSystem,
				ScopeID:      claim.Scope.ID,
				GenerationID: claim.GenerationID,
				FactKey:      warningKey,
				URI:          safeSource,
				RecordID:     safeSource,
			},
			Payload: payload,
		}},
		Statuses: []sdk.Status{{Class: sdk.StatusWarning, Partial: true, WarningCount: 1, FactCount: 1}},
	}, nil
}
