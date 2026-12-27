// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
)

const (
	// ComponentID is the producer identity for the terraform-state collector.
	ComponentID = "dev.eshu.collector.terraform-state"
	// CollectorKind is the collector family matching scope.CollectorTerraformState.
	CollectorKind = "terraform_state"
	// SourceSystem names the observed source.
	SourceSystem = "terraform_state"
	// MetricsPrefix is the component-owned metric prefix from manifest.yaml.
	MetricsPrefix = "eshu_dp_tfstate_"
)

const (
	// The seven terraform_state_* kinds owned by this producer (excluding
	// git-owned terraform_state_candidate). All are schema 1.0.0.
	FactKindStateSnapshot        = "terraform_state_snapshot"
	FactKindStateResource        = "terraform_state_resource"
	FactKindStateOutput          = "terraform_state_output"
	FactKindStateModule          = "terraform_state_module"
	FactKindStateProviderBinding = "terraform_state_provider_binding"
	FactKindStateTagObservation  = "terraform_state_tag_observation"
	FactKindStateWarning         = "terraform_state_warning"

	// The two incident_routing kinds co-emitted from applied Terraform state.
	// incident_routing.coverage_warning is intentionally omitted (owned by
	// dev.eshu.collector.pagerduty).
	FactKindIncidentAppliedPagerDutyResource = "incident_routing.applied_pagerduty_resource"
	FactKindIncidentAppliedAlertRoute        = "incident_routing.applied_alert_route"
)

// CollectOptions controls emission for one claimed Terraform state source.
type CollectOptions struct {
	ObservedAt     time.Time
	SourceURI      string
	PreviousDigest string
	BackendKind    BackendKind
	Locator        string
	ETag           string
	SizeBytes      int64
	RedactionKey   RedactionKey
	RedactionRules RedactionRuleSet
	SchemaResolver ProviderSchemaResolver
	SourceWarnings []SourceWarning
	// Limits bounds one claim's emission. Each non-positive field selects
	// its DefaultResourceUse value.
	Limits ResourceUse
	// StateRef is the locator hash bound into cursor comparisons. Empty
	// selects StateRefHash of the resolved source key.
	StateRef string
	// Prior is the host cursor that already passed its guards. When the
	// observed (lineage, serial, ETag, state ref) all equal it, the claim
	// returns ResultUnchanged. Nil forces a full read and emit.
	Prior *PriorCursor
	// CursorObs, when non-nil, receives the tokens needed to build the
	// cursor update for this claim.
	CursorObs *CursorObservation
}

// Contract returns the SDK fact families this collector may emit: the seven
// terraform_state_* kinds plus the two co-emitted incident_routing kinds.
func Contract() sdk.Contract {
	observed := []sdk.SourceConfidence{sdk.SourceConfidenceObserved}
	return sdk.Contract{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Facts: []sdk.FactDeclaration{
			{Kind: FactKindStateSnapshot, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindStateResource, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindStateOutput, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindStateModule, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindStateProviderBinding, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindStateTagObservation, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindStateWarning, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindIncidentAppliedPagerDutyResource, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
			{Kind: FactKindIncidentAppliedAlertRoute, SchemaVersions: []string{"1.0.0"}, SourceConfidence: observed},
		},
	}
}

func resolveLimits(raw ResourceUse) ResourceUse {
	limits := raw
	defaults := DefaultResourceUse()
	if limits.MaxRecordsPerClaim <= 0 {
		limits.MaxRecordsPerClaim = defaults.MaxRecordsPerClaim
	}
	if limits.MaxPayloadBytes <= 0 {
		limits.MaxPayloadBytes = defaults.MaxPayloadBytes
	}
	if limits.ClaimTimeoutSeconds <= 0 {
		limits.ClaimTimeoutSeconds = defaults.ClaimTimeoutSeconds
	}
	return limits
}

func resolveCollectStateKey(opts CollectOptions) StateKey {
	backend := normalizeBackendKind(string(opts.BackendKind))
	if strings.TrimSpace(string(backend)) == "" {
		lowerURI := strings.ToLower(strings.TrimSpace(opts.SourceURI))
		switch {
		case strings.HasPrefix(lowerURI, "s3://"):
			backend = BackendS3
		case strings.HasPrefix(lowerURI, "gs://"):
			backend = BackendGCS
		case strings.HasPrefix(lowerURI, "azurerm://"):
			backend = BackendAzureRM
		case strings.HasPrefix(lowerURI, "tfe://"):
			backend = BackendRemote
		default:
			backend = BackendLocal
		}
	}
	locator := strings.TrimSpace(opts.Locator)
	if locator == "" {
		locator = strings.TrimSpace(opts.SourceURI)
	}
	return StateKey{
		BackendKind: BackendKind(normalizedBackendKind(backend)),
		Locator:     locator,
	}
}

func isUnchangedSerialDigest(previousDigest string, lineage string, serial int64) bool {
	previousDigest = strings.TrimSpace(previousDigest)
	if previousDigest == "" || strings.TrimSpace(lineage) == "" {
		return false
	}
	hint := stateFreshnessHintForIdentity(lineage, serial)
	return previousDigest == hint || previousDigest == "snapshot:"+hint
}

// Collect streams a Terraform state reader and builds one SDK Result for the
// claimed scope and generation.
func Collect(claim sdk.Claim, state io.Reader, opts CollectOptions) (sdk.Result, error) {
	observedAt := opts.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	limits := resolveLimits(opts.Limits)
	if !claim.Deadline.IsZero() && observedAt.After(claim.Deadline) {
		return terminalResult(claim, observedAt, "claim-deadline-exceeded"), nil
	}
	if strings.TrimSpace(opts.SourceURI) == "" {
		return sdk.Result{}, fmt.Errorf("source URI must not be blank")
	}
	if err := checkSourceURI(opts.SourceURI); err != nil {
		return sdk.Result{}, err
	}

	source := resolveCollectStateKey(opts)
	redactionKey := opts.RedactionKey
	if redactionKey.IsZero() {
		redactionKey = DefaultRedactionKey()
	}
	redactionRules := opts.RedactionRules
	if strings.TrimSpace(redactionRules.version) == "" {
		redactionRules = DefaultRedactionRuleSet()
	}
	resolver := opts.SchemaResolver
	if resolver == nil {
		var err error
		resolver, err = defaultSchemaResolver()
		if err != nil {
			return sdk.Result{}, err
		}
	}

	parsed, err := Parse(context.Background(), state, ParseOptions{
		Claim:            claim,
		Source:           source,
		SizeBytes:        opts.SizeBytes,
		ETag:             opts.ETag,
		ObservedAt:       observedAt,
		RedactionKey:     redactionKey,
		RedactionRules:   redactionRules,
		SchemaResolver:   resolver,
		SourceWarnings:   opts.SourceWarnings,
		MaxFactsPerClaim: limits.MaxRecordsPerClaim,
	})
	if err != nil {
		if errors.Is(err, ErrStateEncrypted) {
			return liveWarningPartialResult(claim, source, observedAt, limits, WarningKindUnsupportedEncryptedState, ReasonEncryptedState, nil)
		}
		var versionErr *UnsupportedStateVersionError
		if errors.As(err, &versionErr) {
			return liveWarningPartialResult(
				claim,
				source,
				observedAt,
				limits,
				WarningKindUnsupportedStateVersion,
				ReasonUnsupportedStateVersion,
				map[string]any{"state_version": versionErr.Version},
			)
		}
		return sdk.Result{}, err
	}
	if parsed.ExceedsRecordCap || len(parsed.Facts) > limits.MaxRecordsPerClaim {
		return terminalResult(claim, observedAt, "record-budget-exceeded"), nil
	}
	for _, fact := range parsed.Facts {
		encoded, err := json.Marshal(fact.Payload)
		if err != nil {
			return sdk.Result{}, fmt.Errorf("encode fact payload %s: %w", fact.Kind, err)
		}
		if len(encoded) > limits.MaxPayloadBytes {
			return terminalResult(claim, observedAt, "payload-budget-exceeded"), nil
		}
	}

	hint := stateFreshnessHintForIdentity(parsed.Lineage, parsed.Serial)
	stateRef := strings.TrimSpace(opts.StateRef)
	if stateRef == "" {
		stateRef = StateRefHash(source)
	}
	opts.CursorObs.observe(parsed.Lineage, parsed.Serial, opts.ETag, stateRef)
	// Source warnings must reach the host as facts, so they bypass the
	// cursor's unchanged shortcut and force a full emit.
	if len(opts.SourceWarnings) == 0 && opts.Prior.matches(
		LineageToken(parsed.Lineage),
		strconv.FormatInt(parsed.Serial, 10),
		CursorETag(opts.ETag),
		stateRef,
	) {
		if opts.CursorObs != nil {
			opts.CursorObs.MatchedPrior = true
		}
		return unchangedFromCursor(claim, observedAt, hint), nil
	}
	if isUnchangedSerialDigest(opts.PreviousDigest, parsed.Lineage, parsed.Serial) {
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultUnchanged,
			Claim:           claim,
			Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt, FreshnessHint: hint},
			Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: 0}},
		}, nil
	}

	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt, FreshnessHint: hint},
		Facts:           parsed.Facts,
		Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: len(parsed.Facts)}},
	}, nil
}

// CollectPartial degrades a completed state collection to ResultPartial while
// withholding any credential-like cause text.
func CollectPartial(claim sdk.Claim, state io.Reader, opts CollectOptions, failure string) (sdk.Result, error) {
	result, err := Collect(claim, state, opts)
	if err != nil || result.State != sdk.ResultComplete {
		return result, err
	}

	reason := strings.TrimSpace(failure)
	if reason == "" {
		reason = "source-degraded"
	}
	var warningRedactions []sdk.Redaction
	if err := sdk.ValidateShareSafeKeys(map[string]any{"reason": reason}); err != nil || containsCredentialText(reason) {
		reason = "withheld-unshareable-cause"
		warningRedactions = append(warningRedactions, sdk.Redaction{Field: "reason", Reason: "unshareable-cause-redacted"})
	}

	limits := resolveLimits(opts.Limits)
	if len(result.Facts)+1 > limits.MaxRecordsPerClaim {
		return terminalResult(claim, result.Generation.ObservedAt, "record-budget-exceeded"), nil
	}

	source := resolveCollectStateKey(opts)
	warningSource := "claim:" + sourceURI(source)
	warningPayload := map[string]any{
		"warning_kind": "partial_collection",
		"reason":       reason,
		"source":       warningSource,
	}
	mergeContractPayloadNoError(warningPayload, func() (map[string]any, error) {
		return factschema.EncodeTerraformStateWarning(tfstatev1.Warning{
			WarningKind: "partial_collection",
			Reason:      reason,
			Source:      warningSource,
		})
	})
	if encoded, err := json.Marshal(warningPayload); err != nil || len(encoded) > limits.MaxPayloadBytes {
		return terminalResult(claim, result.Generation.ObservedAt, "payload-budget-exceeded"), nil
	}

	observedAt := result.Generation.ObservedAt
	warningKey := FactKindStateWarning + ":warning:partial:" + claim.GenerationID
	result.Facts = append(result.Facts, sdk.Fact{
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
			URI:          sourceURI(source),
			RecordID:     "partial",
		},
		Payload:    warningPayload,
		Redactions: warningRedactions,
	})
	result.State = sdk.ResultPartial
	result.Statuses = append(result.Statuses, sdk.Status{Class: sdk.StatusWarning, Partial: true, WarningCount: 1, FactCount: len(result.Facts)})
	return result, nil
}

func terminalResult(claim sdk.Claim, observedAt time.Time, failureClass string) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultTerminal,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt},
		Statuses: []sdk.Status{{
			Class: sdk.StatusFailure, FailureClass: failureClass,
		}},
	}
}

// CollectRetryable is the bounded-retry shape for transient source errors.
func CollectRetryable(claim sdk.Claim, observedAt time.Time, retryAfterSeconds int) sdk.Result {
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultRetryable,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt.UTC()},
		Statuses: []sdk.Status{{
			Class: sdk.StatusFailure, FailureClass: "transient", RetryAfterSeconds: retryAfterSeconds,
		}},
	}
}

func checkSourceURI(raw string) error {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if strings.Contains(trimmed, "@") {
		if u, err := url.Parse(trimmed); err != nil || u.User != nil {
			return fmt.Errorf("source URI must not embed credentials")
		}
		if !strings.Contains(lower, "://") {
			return fmt.Errorf("source URI must not embed credentials")
		}
	}
	for _, key := range []string{"password", "secret", "token"} {
		if strings.Contains(lower, key+"=") {
			return fmt.Errorf("source URI must not embed credentials")
		}
	}
	return nil
}

var credentialValueMarkers = []string{
	"password", "passwd", "secret", "token", "bearer",
	"api_key", "apikey", "private_key", "client_secret", "credentials",
}

func containsCredentialText(text string) bool {
	lower := strings.ToLower(text)
	for _, marker := range credentialValueMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
