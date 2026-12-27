// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/eshu-hq/eshu-collector-terraform-state/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

const (
	// CursorDigestVersion names the cursor comparison algorithm. Bump it
	// whenever the facts emitted for an unchanged (lineage, serial, etag)
	// could differ, so stored cursors from the old algorithm force a full
	// emit instead of suppressing facts the new algorithm would add.
	CursorDigestVersion = "tfstate-cursor-v1"
	// CursorFullReconcileMaxAge is the enforced backstop: a stored cursor
	// older than this never suppresses a full read and emit.
	CursorFullReconcileMaxAge = 24 * time.Hour

	// CursorMetaLineage and CursorMetaStateRef are the satellite-owned
	// cursor.metadata keys stored beside the shared guard keys. Neither
	// carries a URL, hostname, or secret: lineage is the Terraform state
	// UUID (or its hash when oversized) and state_ref is a locator hash.
	CursorMetaLineage  = "lineage"
	CursorMetaStateRef = "state_ref"

	// CursorUnconfirmedValue is the sentinel cursor_value emitted on any
	// committed partial or degraded result (and on cursor-build fallback).
	// Advancing to this sentinel with empty etag, serial, watermark_at, and
	// metadata clears any prior validators in core Eshu so the next claim
	// performs an unconditional full read instead of short-circuiting against
	// a stale clean cursor while the active generation is degraded.
	CursorUnconfirmedValue = "terraform-state-unconfirmed"

	// cursorHashedPrefix marks a token that replaced an oversized value.
	cursorHashedPrefix = "sha256:"
	// maxLineageTokenBytes keeps the lineage metadata value inside the wire bound.
	maxLineageTokenBytes = scopecursor.MaxMetadataValBytes
)

// ErrStateConditionFailed reports that a conditional state read (If-None-Match)
// was rejected with 412 or 410. The caller retries once without the
// condition and does a full read instead of trusting the stored cursor.
var ErrStateConditionFailed = errors.New("terraform state conditional read was rejected")

// PriorCursor is the host-stored cursor state that already passed the
// config-fingerprint, digest-version, and 24h backstop guards. A nil
// PriorCursor means "no applicable cursor": read and emit in full.
type PriorCursor struct {
	// Lineage is the stored lineage token (see LineageToken).
	Lineage string
	// Serial is the stored Terraform state serial in decimal.
	Serial string
	// ETag is the stored object ETag with quotes stripped; empty when the
	// backend gave none.
	ETag string
	// StateRef is the stored locator hash (see StateRefHash).
	StateRef string
}

// CursorObservation is filled by Collect and CollectLive so the caller can
// build the cursor update. It never leaves the process.
type CursorObservation struct {
	// Observed is true once a state document was parsed for the claim.
	Observed bool
	// Lineage, Serial, ETag, and StateRef are the observed cursor tokens.
	Lineage  string
	Serial   string
	ETag     string
	StateRef string
	// MatchedPrior is true when the claim returned ResultUnchanged because
	// the observation matched the PriorCursor (including an HTTP 304).
	MatchedPrior bool
}

// LineageToken returns lineage when it fits the cursor metadata value bound
// and holds no NUL byte; otherwise a stable SHA-256 token. Equal lineages
// always produce equal tokens.
func LineageToken(lineage string) string {
	trimmed := strings.TrimSpace(lineage)
	if len(trimmed) <= maxLineageTokenBytes && !strings.ContainsRune(trimmed, 0) {
		return trimmed
	}
	sum := sha256.Sum256([]byte(trimmed))
	return cursorHashedPrefix + hex.EncodeToString(sum[:])
}

// StateRefHash returns a locator hash safe to store in cursor metadata. It
// binds a cursor to one exact backend, locator, and version so a different
// object with an identical ETag never reads as unchanged.
func StateRefHash(key StateKey) string {
	return LocatorHash(StateKey{
		BackendKind: normalizeBackendKind(string(key.BackendKind)),
		Locator:     key.Locator,
		VersionID:   key.VersionID,
	})[:32]
}

// CursorETag returns etag when it fits the cursor wire bound and holds no
// CR, LF, or NUL byte; otherwise empty so the cursor stays valid.
func CursorETag(etag string) string {
	if len(etag) > scopecursor.MaxETagBytes || strings.ContainsAny(etag, "\x00\r\n") {
		return ""
	}
	return etag
}

// ConditionalETagHeader returns the If-None-Match value for a stored ETag,
// or "" when the ETag cannot be sent safely. Readers strip the quotes from
// the ETag response header, so the value is re-quoted here.
func ConditionalETagHeader(etag string) string {
	if etag == "" || strings.ContainsAny(etag, "\"\x00\r\n") {
		return ""
	}
	return `"` + etag + `"`
}

// matches reports whether the observed tokens equal the stored cursor.
func (prior *PriorCursor) matches(lineage, serial, etag, stateRef string) bool {
	if prior == nil {
		return false
	}
	return prior.Lineage != "" && prior.Serial != "" && prior.StateRef != "" &&
		prior.Lineage == lineage && prior.Serial == serial &&
		prior.ETag == etag && prior.StateRef == stateRef
}

// conditionalETag returns the stored ETag to send as If-None-Match for the
// candidate identified by stateRef, or "" when a conditional read is unsafe.
func (prior *PriorCursor) conditionalETag(stateRef string) string {
	if prior == nil || prior.StateRef == "" || prior.StateRef != stateRef {
		return ""
	}
	if ConditionalETagHeader(prior.ETag) == "" {
		return ""
	}
	return prior.ETag
}

// observe records the tokens of a freshly parsed state.
func (obs *CursorObservation) observe(lineage string, serial int64, etag, stateRef string) {
	if obs == nil {
		return
	}
	obs.Observed = true
	obs.Lineage = LineageToken(lineage)
	obs.Serial = strconv.FormatInt(serial, 10)
	obs.ETag = CursorETag(etag)
	obs.StateRef = stateRef
}

// unchangedFromCursor builds the zero-fact ResultUnchanged for a claim whose
// observation matched the stored cursor.
func unchangedFromCursor(claim sdk.Claim, observedAt time.Time, hint string) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultUnchanged,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt, FreshnessHint: hint},
		Statuses:        []sdk.Status{{Class: sdk.StatusProgress, FactCount: 0}},
	}
}

// unchangedHintFromPrior rebuilds the freshness hint from the stored cursor
// for an HTTP 304 claim that parsed no body.
func unchangedHintFromPrior(prior *PriorCursor) string {
	if prior == nil || strings.HasPrefix(prior.Lineage, cursorHashedPrefix) {
		return ""
	}
	serial, err := strconv.ParseInt(prior.Serial, 10, 64)
	if err != nil {
		return ""
	}
	return stateFreshnessHintForIdentity(prior.Lineage, serial)
}

// IsDegradedResult reports whether a result must not advance the cursor:
// any partial result, or a complete result carrying a warning fact or a
// warning status.
func IsDegradedResult(result sdk.Result) bool {
	if result.State == sdk.ResultPartial {
		return true
	}
	for _, fact := range result.Facts {
		if fact.Kind == FactKindStateWarning {
			return true
		}
	}
	for _, status := range result.Statuses {
		if status.Partial || status.WarningCount > 0 || status.Class == sdk.StatusWarning {
			return true
		}
	}
	return false
}

// CursorGuard carries the per-claim inputs of the cursor decision.
type CursorGuard struct {
	// ConfigFingerprint and DigestVersion are written into advanced cursors.
	ConfigFingerprint string
	DigestVersion     string
	// Now stamps full_at on an advanced cursor.
	Now time.Time
	// Stored is the validated host cursor the claim started from, if any.
	Stored *scopecursor.State
}

// ResolveCursorUpdate maps a claim outcome to the cursor update to emit and
// the closed decision to log. A nil update means emit no cursor object.
// Retryable and terminal results never carry a cursor. Committed partial or
// degraded results (and updates that fail wire validation) emit the
// unconfirmed sentinel advance so core Eshu clears any prior ETag/serial
// validators instead of stranding the next claim on a stale clean cursor.
func ResolveCursorUpdate(result sdk.Result, obs *CursorObservation, guard CursorGuard) (*scopecursor.Update, scopecursor.Decision, string) {
	switch result.State {
	case sdk.ResultRetryable, sdk.ResultTerminal:
		return nil, "", ""
	case sdk.ResultPartial:
		return unconfirmedUpdate(), scopecursor.DecisionHeld, "partial"
	case sdk.ResultUnchanged:
		if obs == nil || !obs.MatchedPrior || guard.Stored == nil {
			return nil, "", ""
		}
		if guard.Stored.CursorValue == CursorUnconfirmedValue {
			return unconfirmedUpdate(), scopecursor.DecisionHeld, "cursor_unconfirmed"
		}
		return validatedOrUnconfirmed(preservedUpdate(*guard.Stored), scopecursor.DecisionUnchanged, "")
	case sdk.ResultComplete:
		if IsDegradedResult(result) {
			return unconfirmedUpdate(), scopecursor.DecisionHeld, "degraded"
		}
		if obs == nil || !obs.Observed {
			return unconfirmedUpdate(), scopecursor.DecisionHeld, "no_state_observed"
		}
		return validatedOrUnconfirmed(advancedUpdate(*obs, guard), scopecursor.DecisionAdvanced, "")
	default:
		return nil, "", ""
	}
}

// unconfirmedUpdate returns an explicit unconfirmed sentinel advance
// (hold=false, empty etag/serial/watermark_at/metadata) so core Eshu clears
// prior validators on committed partial or degraded generations.
func unconfirmedUpdate() *scopecursor.Update {
	return &scopecursor.Update{CursorValue: CursorUnconfirmedValue}
}

func validatedOrUnconfirmed(update *scopecursor.Update, decision scopecursor.Decision, reason string) (*scopecursor.Update, scopecursor.Decision, string) {
	if err := scopecursor.ValidateUpdate(update); err != nil {
		return unconfirmedUpdate(), scopecursor.DecisionHeld, "cursor_invalid"
	}
	return update, decision, reason
}

// preservedUpdate re-emits the stored cursor unchanged, including full_at,
// so an unchanged claim never refreshes the 24h backstop clock.
func preservedUpdate(stored scopecursor.State) *scopecursor.Update {
	update := &scopecursor.Update{
		CursorValue: stored.CursorValue,
		ETag:        stored.ETag,
		Serial:      stored.Serial,
	}
	if stored.WatermarkAt != nil {
		update.WatermarkAt = stored.WatermarkAt.UTC().Format(time.RFC3339)
	}
	if len(stored.Metadata) > 0 {
		update.Metadata = make(map[string]string, len(stored.Metadata))
		for key, value := range stored.Metadata {
			update.Metadata[key] = value
		}
	}
	return update
}

// advancedUpdate builds the cursor for a full, warning-free emit.
func advancedUpdate(obs CursorObservation, guard CursorGuard) *scopecursor.Update {
	sum := sha256.Sum256([]byte(strings.Join([]string{obs.Lineage, obs.Serial, obs.ETag, obs.StateRef}, "\x00")))
	return &scopecursor.Update{
		CursorValue: hex.EncodeToString(sum[:]),
		ETag:        obs.ETag,
		Serial:      obs.Serial,
		Metadata: scopecursor.NewMetadata(guard.ConfigFingerprint, guard.DigestVersion, guard.Now, map[string]string{
			CursorMetaLineage:  obs.Lineage,
			CursorMetaStateRef: obs.StateRef,
		}),
	}
}

// PriorFromState returns the PriorCursor for a stored cursor whose guards
// already matched, or nil when the stored cursor is an unconfirmed sentinel or
// lacks the lineage, serial, or state_ref needed to prove "unchanged".
func PriorFromState(state scopecursor.State) *PriorCursor {
	if state.CursorValue == CursorUnconfirmedValue {
		return nil
	}
	prior := &PriorCursor{
		Lineage:  state.Metadata[CursorMetaLineage],
		Serial:   state.Serial,
		ETag:     state.ETag,
		StateRef: state.Metadata[CursorMetaStateRef],
	}
	if prior.Lineage == "" || prior.Serial == "" || prior.StateRef == "" {
		return nil
	}
	return prior
}

// conditionalOutcome classifies the response status of a conditional read.
// 304 is a clean "unchanged" (no body is read); 412 and 410 mean the stored
// validator can no longer be trusted, so the caller retries in full. Every
// other status is left to the reader's normal handling (handled=false).
func conditionalOutcome(statusCode int, etag string) (StateObject, bool, error) {
	switch statusCode {
	case http.StatusNotModified:
		return StateObject{ETag: etag, NotModified: true}, true, nil
	case http.StatusPreconditionFailed, http.StatusGone:
		return StateObject{}, true, ErrStateConditionFailed
	default:
		return StateObject{}, false, nil
	}
}

// readLiveState reads one candidate, sending ifNoneMatch (the stored ETag)
// when the cursor allows a conditional read. A rejected condition (412 or
// 410) retries once without it and reports conditionFailed=true: the stored
// cursor can no longer be trusted, so the caller must emit in full instead of
// matching the retried body against it. A reader that returns NotModified
// without a condition is a reader bug and fails closed.
func readLiveState(ctx context.Context, reader StateReader, candidate DiscoveryCandidate, ifNoneMatch string) (object StateObject, conditionFailed bool, err error) {
	candidate.IfNoneMatch = ifNoneMatch
	object, err = reader.ReadState(ctx, candidate)
	if err != nil && ifNoneMatch != "" && errors.Is(err, ErrStateConditionFailed) {
		candidate.IfNoneMatch = ""
		object, err = reader.ReadState(ctx, candidate)
		return object, true, err
	}
	if err == nil && object.NotModified && ifNoneMatch == "" {
		return StateObject{}, false, errors.New("terraform state reader returned not-modified for an unconditional read")
	}
	return object, false, err
}
