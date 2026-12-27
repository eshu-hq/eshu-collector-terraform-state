// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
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
// state snapshot claim using a SourceReader (or a multi-backend reader that
// also implements StateReader).
func CollectLive(ctx context.Context, claim sdk.Claim, live LiveConfig, reader SourceReader, opts CollectOptions) (sdk.Result, error) {
	if reader == nil {
		return sdk.Result{}, fmt.Errorf("live state reader must not be nil")
	}
	if stateReader, ok := reader.(StateReader); ok {
		return CollectLiveState(ctx, claim, live, stateReader, opts)
	}
	return CollectLiveState(ctx, claim, live, sourceReaderAsStateReader{reader: reader}, opts)
}

// CollectLiveState resolves discovery against target scopes for a single
// Terraform state snapshot claim across S3, GCS, AzureRM, and HCP Terraform /
// TFE backends using a backend-neutral StateReader.
func CollectLiveState(ctx context.Context, claim sdk.Claim, live LiveConfig, reader StateReader, opts CollectOptions) (sdk.Result, error) {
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
				claim.Scope.ID,
				observedAt,
				limits,
				WarningKindStateMissing,
				ReasonSourceMissing,
				nil,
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
				claim.Scope.ID,
				observedAt,
				limits,
				WarningKindStateMissing,
				ReasonSourceMissing,
				nil,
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

func stateReaderForTargetScope(reader StateReader, scopes []TargetScope, targetScopeID string) (StateReader, error) {
	scopeAware, ok := reader.(ScopeAwareStateReader)
	if !ok {
		return reader, nil
	}
	targetScopeID = strings.TrimSpace(targetScopeID)
	if targetScopeID == "" {
		return reader, nil
	}
	for _, scope := range scopes {
		if scope.TargetScopeID == targetScopeID {
			return scopeAware.ForTargetScope(scope), nil
		}
	}
	return nil, fmt.Errorf("terraform state target_scope_id %q is unknown", targetScopeID)
}

func resolveListingScopeID(scopes []TargetScope, filter DiscoveryBackendFilter) (string, error) {
	kind := normalizeBackendKind(string(filter.BackendKind))
	if kind == "" {
		kind = BackendS3
	}
	var probe DiscoveryCandidate
	switch kind {
	case BackendS3:
		probe = DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendS3, Locator: "s3://" + filter.Bucket + "/probe"},
			TargetScopeID: filter.TargetScopeID,
			Region:        filter.Region,
		}
	case BackendGCS:
		probe = DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendGCS, Locator: "gs://" + filter.Bucket + "/probe"},
			TargetScopeID: filter.TargetScopeID,
		}
	case BackendAzureRM:
		probe = DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendAzureRM, Locator: "azurerm://" + filter.StorageAccountName + "/" + filter.ContainerName + "/probe"},
			TargetScopeID: filter.TargetScopeID,
		}
	case BackendRemote:
		hostname := filter.Hostname
		if hostname == "" {
			hostname = DefaultTFEHostname
		}
		probe = DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendRemote, Locator: "tfe://" + hostname + "/" + filter.Organization + "/probe"},
			TargetScopeID: filter.TargetScopeID,
			Hostname:      hostname,
		}
	default:
		return "", fmt.Errorf("unsupported terraform state backend kind %q", filter.BackendKind)
	}
	return resolveTargetScopeID(scopes, probe)
}

func listLiveCandidates(
	ctx context.Context,
	claimScopeID string,
	reader StateReader,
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
		scopedReader, err := stateReaderForTargetScope(reader, live.TargetScopes, listScopeID)
		if err != nil {
			return nil, err
		}
		listed, err := scopedReader.ListCandidates(ctx, filter)
		if err != nil {
			return nil, err
		}
		for _, candidate := range listed {
			if candidate.TargetScopeID == "" {
				candidate.TargetScopeID = listScopeID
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
	return string(normalizeBackendKind(string(candidate.State.BackendKind))) + "\x00" + candidate.State.Locator + "\x00" + candidate.State.VersionID
}

func missingReasonForBackend(kind BackendKind) string {
	switch normalizeBackendKind(string(kind)) {
	case BackendS3:
		return "s3_not_found"
	case BackendGCS:
		return "gcs_not_found"
	case BackendAzureRM:
		return "azurerm_not_found"
	case BackendRemote:
		return "tfe_not_found"
	default:
		return ReasonSourceMissing
	}
}

func collectLiveCandidate(
	ctx context.Context,
	claim sdk.Claim,
	candidate DiscoveryCandidate,
	scopes []TargetScope,
	reader StateReader,
	opts CollectOptions,
	observedAt time.Time,
	limits ResourceUse,
) (sdk.Result, error) {
	kind := normalizeBackendKind(string(candidate.State.BackendKind))
	switch kind {
	case BackendS3, BackendGCS, BackendAzureRM, BackendRemote:
	default:
		return sdk.Result{}, fmt.Errorf("terraform state backend kind %q has no live reader in this satellite", candidate.State.BackendKind)
	}
	scopedReader, err := stateReaderForTargetScope(reader, scopes, candidate.TargetScopeID)
	if err != nil {
		return sdk.Result{}, err
	}
	stateRef := StateRefHash(candidate.State)
	ifNoneMatch := ""
	if len(opts.SourceWarnings) == 0 {
		ifNoneMatch = opts.Prior.conditionalETag(stateRef)
	}
	object, conditionFailed, err := readLiveState(ctx, scopedReader, candidate, ifNoneMatch)
	if conditionFailed {
		// 412/410: the stored validator is untrustworthy, so the retried
		// body must emit in full rather than match the stored cursor.
		opts.Prior = nil
	}
	if err != nil {
		switch {
		case isStateMissing(err):
			return liveWarningPartialResult(claim, candidate.State, observedAt, limits, WarningKindStateMissing, missingReasonForBackend(kind), nil)
		case isStateTooLarge(err):
			return liveWarningPartialResult(claim, candidate.State, observedAt, limits, "state_too_large", "size_limit", nil)
		case isStateTransient(err):
			return CollectRetryable(claim, observedAt, liveRetryAfterSeconds), nil
		default:
			return sdk.Result{}, err
		}
	}
	if object.NotModified {
		// HTTP 304: the stored ETag still names this exact object, so the
		// stored cursor already describes it. Nothing was downloaded or parsed.
		if opts.CursorObs != nil {
			opts.CursorObs.MatchedPrior = true
		}
		return unchangedFromCursor(claim, observedAt, unchangedHintFromPrior(opts.Prior)), nil
	}
	if int64(len(object.Body)) > maxLiveStateBytes {
		return liveWarningPartialResult(claim, candidate.State, observedAt, limits, "state_too_large", "size_limit", nil)
	}

	candidateOpts := CollectOptions{
		ObservedAt:     observedAt,
		SourceURI:      candidate.State.Locator,
		PreviousDigest: opts.PreviousDigest,
		BackendKind:    kind,
		Locator:        candidate.State.Locator,
		ETag:           object.ETag,
		SizeBytes:      int64(len(object.Body)),
		RedactionKey:   opts.RedactionKey,
		RedactionRules: opts.RedactionRules,
		SchemaResolver: opts.SchemaResolver,
		SourceWarnings: opts.SourceWarnings,
		Limits:         limits,
		StateRef:       stateRef,
		Prior:          opts.Prior,
		CursorObs:      opts.CursorObs,
	}
	result, err := Collect(claim, bytes.NewReader(object.Body), candidateOpts)
	if err != nil {
		if errors.Is(err, ErrStateMissingIdentity) {
			return liveWarningPartialResult(claim, candidate.State, observedAt, limits, WarningKindMissingIdentity, ReasonMissingLineage, nil)
		}
		return sdk.Result{}, err
	}
	return result, nil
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
