// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
)

const (
	// liveRetryAfterSeconds bounds the host retry for a transient source failure.
	liveRetryAfterSeconds = 30
	// maxLiveCandidates caps discovery resolution to avoid unbounded bucket scans.
	maxLiveCandidates = 128
	// liveEmptySourceURI names the credential-free locator for an empty discovery listing.
	liveEmptySourceURI = "live:discovery"
)

// errSnapshotScopeNotDiscovered signals that a state_snapshot:* scope matched
// no live candidate after discovery succeeded cleanly.
var errSnapshotScopeNotDiscovered = errors.New("state snapshot scope matched no discovered candidate")

// CollectLive resolves discovery against target scopes for a single Terraform
// state snapshot claim, fetches that state object, and streams it through the
// full redaction-safe tfstatev1 parser.
func CollectLive(ctx context.Context, claim sdk.Claim, live LiveConfig, reader SourceReader, opts CollectOptions) (sdk.Result, error) {
	observedAt := opts.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	limits := resolveLimits(opts.Limits)
	if !claim.Deadline.IsZero() && observedAt.After(claim.Deadline) {
		return terminalResult(claim, observedAt, "claim-deadline-exceeded"), nil
	}
	if reader == nil {
		return sdk.Result{}, fmt.Errorf("live state reader must not be nil")
	}
	if opts.SchemaResolver == nil {
		resolver, err := defaultSchemaResolver()
		if err != nil {
			return sdk.Result{}, err
		}
		opts.SchemaResolver = resolver
	}

	exact, listings, err := ResolveLiveCandidates(live)
	if err != nil {
		return sdk.Result{}, err
	}
	candidates, err := listLiveCandidates(ctx, claim.Scope.ID, reader, live, exact, listings)
	if err != nil {
		if isStateTransient(err) {
			return CollectRetryable(claim, observedAt, liveRetryAfterSeconds), nil
		}
		return sdk.Result{}, err
	}
	sort.Slice(candidates, func(i, j int) bool {
		return liveCandidateKey(candidates[i]) < liveCandidateKey(candidates[j])
	})

	if len(candidates) == 0 {
		if strings.HasPrefix(claim.Scope.ID, "state_snapshot:") {
			return liveWarningPartialResultForSource(
				claim,
				sourceURIFromSnapshotScopeID(claim.Scope.ID),
				observedAt,
				limits,
				WarningKindStateMissing,
				ReasonSourceMissing,
			)
		}
		return emptyDiscoverySnapshotResult(claim, observedAt, limits)
	}

	selected, err := selectSingleLiveCandidate(claim, candidates)
	if err != nil {
		if errors.Is(err, errSnapshotScopeNotDiscovered) {
			return liveWarningPartialResultForSource(
				claim,
				sourceURIFromSnapshotScopeID(claim.Scope.ID),
				observedAt,
				limits,
				WarningKindStateMissing,
				ReasonSourceMissing,
			)
		}
		return sdk.Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return sdk.Result{}, err
	}
	return collectLiveCandidate(ctx, claim, selected, live.TargetScopes, reader, opts, observedAt, limits)
}

func stateSnapshotScopeID(candidate DiscoveryCandidate) string {
	return "state_snapshot:" + normalizedBackendKind(candidate.State.BackendKind) + ":" + ScopeLocatorHash(candidate.State.BackendKind, candidate.State.Locator)
}

func selectSingleLiveCandidate(claim sdk.Claim, candidates []DiscoveryCandidate) (DiscoveryCandidate, error) {
	if strings.HasPrefix(claim.Scope.ID, "state_snapshot:") {
		var matched []DiscoveryCandidate
		for _, candidate := range candidates {
			if stateSnapshotScopeID(candidate) == claim.Scope.ID {
				matched = append(matched, candidate)
			}
		}
		if len(matched) == 0 {
			return DiscoveryCandidate{}, fmt.Errorf("state snapshot scope %q: %w", claim.Scope.ID, errSnapshotScopeNotDiscovered)
		}
		if len(matched) > 1 {
			return DiscoveryCandidate{}, fmt.Errorf("state snapshot scope %q matched %d candidates; single-state execution cannot merge multiple versions", claim.Scope.ID, len(matched))
		}
		return matched[0], nil
	}
	if len(candidates) > 1 {
		return DiscoveryCandidate{}, fmt.Errorf("single-state claim resolved %d candidates; multi-state fan-in merge is not supported", len(candidates))
	}
	return candidates[0], nil
}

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

func readerForTargetScope(reader SourceReader, scopes []TargetScope, targetScopeID string) (SourceReader, error) {
	scopeAware, ok := reader.(ScopeAwareSourceReader)
	if !ok {
		return reader, nil
	}
	targetScopeID = strings.TrimSpace(targetScopeID)
	if targetScopeID == "" {
		return reader, nil
	}
	for _, scope := range scopes {
		if scope.TargetScopeID == targetScopeID {
			return scopeAware.ForScope(scope), nil
		}
	}
	return nil, fmt.Errorf("terraform state target_scope_id %q is unknown", targetScopeID)
}

func resolveListingScopeID(scopes []TargetScope, filter DiscoveryBackendFilter) (string, error) {
	probe := DiscoveryCandidate{
		State:         StateKey{BackendKind: BackendS3, Locator: "s3://" + filter.Bucket + "/probe"},
		TargetScopeID: filter.TargetScopeID,
		Region:        filter.Region,
	}
	return resolveTargetScopeID(scopes, probe)
}

func listLiveCandidates(
	ctx context.Context,
	claimScopeID string,
	reader SourceReader,
	live LiveConfig,
	exact []DiscoveryCandidate,
	listings []DiscoveryBackendFilter,
) ([]DiscoveryCandidate, error) {
	scopedSnapshot := strings.HasPrefix(claimScopeID, "state_snapshot:")
	candidates := make([]DiscoveryCandidate, 0, len(exact))
	seen := map[string]struct{}{}
	for _, candidate := range exact {
		if scopedSnapshot && stateSnapshotScopeID(candidate) != claimScopeID {
			continue
		}
		seen[liveCandidateKey(candidate)] = struct{}{}
		candidates = append(candidates, candidate)
	}
	for _, filter := range listings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		listScopeID, err := resolveListingScopeID(live.TargetScopes, filter)
		if err != nil {
			return nil, err
		}
		scopedReader, err := readerForTargetScope(reader, live.TargetScopes, listScopeID)
		if err != nil {
			return nil, err
		}
		// Note: ListKeys paginates up to 10 pages (10,000 keys) per bucket/prefix;
		// for state_snapshot: claims we post-filter returned keys by scope hash so
		// buckets between maxLiveCandidates (128) and the 10k-key listing ceiling
		// resolve cleanly without exceeding maxLiveCandidates.
		keys, err := scopedReader.ListKeys(ctx, filter.Bucket, filter.Region, filter.Key)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			candidate := DiscoveryCandidate{
				State: StateKey{
					BackendKind: BackendS3,
					Locator:     "s3://" + filter.Bucket + "/" + key,
				},
				TargetScopeID: listScopeID,
				Region:        filter.Region,
			}
			if err := candidate.Validate(); err != nil {
				continue
			}
			if scopedSnapshot && stateSnapshotScopeID(candidate) != claimScopeID {
				continue
			}
			scopeID, err := resolveTargetScopeID(live.TargetScopes, candidate)
			if err != nil {
				return nil, err
			}
			candidate.TargetScopeID = scopeID
			identity := liveCandidateKey(candidate)
			if _, ok := seen[identity]; ok {
				continue
			}
			seen[identity] = struct{}{}
			candidates = append(candidates, candidate)
		}
	}
	if !scopedSnapshot && len(candidates) > maxLiveCandidates {
		return nil, fmt.Errorf("terraform state discovery resolved %d candidates past the cap of %d", len(candidates), maxLiveCandidates)
	}
	return candidates, nil
}

func liveCandidateKey(candidate DiscoveryCandidate) string {
	return string(candidate.State.BackendKind) + "\x00" + candidate.State.Locator + "\x00" + candidate.State.VersionID
}

func collectLiveCandidate(
	ctx context.Context,
	claim sdk.Claim,
	candidate DiscoveryCandidate,
	scopes []TargetScope,
	reader SourceReader,
	opts CollectOptions,
	observedAt time.Time,
	limits ResourceUse,
) (sdk.Result, error) {
	if candidate.State.BackendKind != BackendS3 {
		return sdk.Result{}, fmt.Errorf("terraform state backend kind %q has no live reader in this satellite", candidate.State.BackendKind)
	}
	bucket, key := splitS3Locator(candidate.State.Locator)
	scopedReader, err := readerForTargetScope(reader, scopes, candidate.TargetScopeID)
	if err != nil {
		return sdk.Result{}, err
	}
	object, err := scopedReader.GetObject(ctx, bucket, key, candidate.Region)
	if err != nil {
		switch {
		case isStateMissing(err):
			return liveWarningPartialResult(claim, candidate.State, observedAt, limits, WarningKindStateMissing, "s3_not_found")
		case isStateTooLarge(err):
			return liveWarningPartialResult(claim, candidate.State, observedAt, limits, "state_too_large", "size_limit")
		case isStateTransient(err):
			return CollectRetryable(claim, observedAt, liveRetryAfterSeconds), nil
		default:
			return sdk.Result{}, err
		}
	}
	if int64(len(object.Body)) > maxLiveStateBytes {
		return liveWarningPartialResult(claim, candidate.State, observedAt, limits, "state_too_large", "size_limit")
	}

	candidateOpts := CollectOptions{
		ObservedAt:     observedAt,
		SourceURI:      candidate.State.Locator,
		PreviousDigest: opts.PreviousDigest,
		BackendKind:    candidate.State.BackendKind,
		Locator:        candidate.State.Locator,
		ETag:           object.ETag,
		SizeBytes:      int64(len(object.Body)),
		RedactionKey:   opts.RedactionKey,
		RedactionRules: opts.RedactionRules,
		SchemaResolver: opts.SchemaResolver,
		SourceWarnings: opts.SourceWarnings,
		Limits:         limits,
	}
	result, err := Collect(claim, bytes.NewReader(object.Body), candidateOpts)
	if err != nil {
		if errors.Is(err, ErrStateMissingIdentity) {
			return liveWarningPartialResult(claim, candidate.State, observedAt, limits, WarningKindMissingIdentity, ReasonMissingLineage)
		}
		return sdk.Result{}, err
	}
	return result, nil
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
	)
}

func sourceURIFromSnapshotScopeID(scopeID string) string {
	trimmed := strings.TrimSpace(scopeID)
	if rest, ok := strings.CutPrefix(trimmed, "state_snapshot:"); ok {
		if backend, hash, ok := strings.Cut(rest, ":"); ok {
			backend = strings.ToLower(strings.TrimSpace(backend))
			hash = strings.ToLower(strings.TrimSpace(hash))
			if (backend == string(BackendS3) || backend == string(BackendLocal)) && isLowerHexToken(hash) {
				return fmt.Sprintf("terraform-state:%s:%s", backend, hash)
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
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func liveWarningPartialResult(
	claim sdk.Claim,
	source StateKey,
	observedAt time.Time,
	limits ResourceUse,
	warningKind string,
	reason string,
) (sdk.Result, error) {
	return liveWarningPartialResultForSource(claim, sourceURI(source), observedAt, limits, warningKind, reason)
}

func liveWarningPartialResultForSource(
	claim sdk.Claim,
	safeSource string,
	observedAt time.Time,
	limits ResourceUse,
	warningKind string,
	reason string,
) (sdk.Result, error) {
	payload := buildWarningPayloadMap(warningPayload{
		WarningKind: warningKind,
		Reason:      reason,
		Source:      safeSource,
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
	warningKey := FactKindStateWarning + ":warning:" + warningKind + ":" + safeSource + ":" + reason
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

func splitS3Locator(locator string) (string, string) {
	rest, _ := strings.CutPrefix(locator, "s3://")
	bucket, key, _ := strings.Cut(rest, "/")
	return bucket, key
}

func isStateMissing(err error) bool {
	return errors.Is(err, ErrStateMissing)
}

func isStateTooLarge(err error) bool {
	return errors.Is(err, ErrStateTooLarge)
}

func isStateTransient(err error) bool {
	return errors.Is(err, ErrStateTransient)
}
