// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package scopecursor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// HostConfigKey is the per-claim Request.Config key carrying durable cursor
// state from extensionhost into an opted-in satellite.
const HostConfigKey = "host_scope_cursor"

// Wire bounds mirroring go/internal/collector/extensionhost/scope_cursor.go.
const (
	MaxCursorValueBytes  = 4096
	MaxETagBytes         = 512
	MaxSerialBytes       = 256
	MaxMetadataEntries   = 16
	MaxMetadataKeyBytes  = 64
	MaxMetadataValBytes  = 256
	MaxMetadataJSONBytes = 4096
)

// Standard guard metadata keys persisted inside cursor.metadata.
const (
	MetaConfigFingerprint = "config_fingerprint"
	MetaDigestVersion     = "digest_version"
	MetaFullAt            = "full_at"
)

// Decision is the closed vocabulary for structured stderr cursor diagnostics.
type Decision string

// Closed cursor_decision values emitted on stderr diagnostic lines.
const (
	DecisionMiss           Decision = "miss"
	DecisionUnchanged      Decision = "unchanged"
	DecisionAdvanced       Decision = "advanced"
	DecisionHeld           Decision = "held"
	DecisionIgnoredInvalid Decision = "ignored_invalid"
	DecisionBackstopForced Decision = "backstop_forced"
)

// Closed invalid-reason tokens when an injected host cursor is ignored.
const (
	InvalidReasonNotObject       = "not_object"
	InvalidReasonDecodeFailed    = "decode_failed"
	InvalidReasonBoundsExceeded  = "bounds_exceeded"
	InvalidReasonInvalidTime     = "invalid_timestamp"
	InvalidReasonInvalidMetadata = "invalid_metadata"
)

// State is the host-injected durable cursor state extracted from
// Request.Config["host_scope_cursor"].
type State struct {
	CursorValue string
	ETag        string
	Serial      string
	WatermarkAt *time.Time
	Metadata    map[string]string
	CASVersion  int64
	UpdatedAt   time.Time
}

// Update is the optional additive top-level "cursor" JSON object emitted
// alongside collector.Result on complete, partial, or unchanged outcomes.
type Update struct {
	CursorValue string            `json:"cursor_value,omitempty"`
	ETag        string            `json:"etag,omitempty"`
	Serial      string            `json:"serial,omitempty"`
	WatermarkAt string            `json:"watermark_at,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Hold        bool              `json:"hold,omitempty"`
}

// WireResult embeds collector.Result with an optional top-level cursor object.
type WireResult struct {
	sdk.Result
	Cursor *Update `json:"cursor,omitempty"`
}

// PagedWireResult embeds collector.Result with optional page and cursor objects
// for collector-sdk/v1alpha3 paged satellites.
type PagedWireResult struct {
	sdk.Result
	Page   any     `json:"page,omitempty"`
	Cursor *Update `json:"cursor,omitempty"`
}

// Hold returns an explicit cursor hold update for partial or degraded scans.
func Hold() *Update {
	return &Update{Hold: true}
}

type rawHostCursor struct {
	CursorValue string            `json:"cursor_value"`
	ETag        string            `json:"etag"`
	Serial      string            `json:"serial"`
	WatermarkAt string            `json:"watermark_at"`
	Metadata    map[string]string `json:"metadata"`
	CASVersion  int64             `json:"cas_version"`
	UpdatedAt   string            `json:"updated_at"`
}

// ExtractFromConfig extracts and strips Request.Config["host_scope_cursor"]
// without mutating the caller's map. When the key is absent or nil, it returns
// found=false with an empty invalidReason. When the value is malformed or
// violates wire bounds, it fails open (found=false) and returns a closed
// invalidReason so the satellite falls back to a full scan instead of failing
// terminal.
func ExtractFromConfig(config map[string]any) (State, bool, map[string]any, string) {
	if config == nil {
		return State{}, false, nil, ""
	}
	rawVal, exists := config[HostConfigKey]
	if !exists {
		return State{}, false, config, ""
	}
	stripped := make(map[string]any, len(config)-1)
	for k, v := range config {
		if k == HostConfigKey {
			continue
		}
		stripped[k] = v
	}
	if rawVal == nil {
		return State{}, false, stripped, ""
	}
	if _, ok := rawVal.(map[string]any); !ok {
		return State{}, false, stripped, InvalidReasonNotObject
	}
	encoded, err := json.Marshal(rawVal)
	if err != nil {
		return State{}, false, stripped, InvalidReasonDecodeFailed
	}
	var raw rawHostCursor
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return State{}, false, stripped, InvalidReasonDecodeFailed
	}
	if err := validateStrings(raw.CursorValue, raw.ETag, raw.Serial); err != nil {
		return State{}, false, stripped, InvalidReasonBoundsExceeded
	}
	if err := validateMetadata(raw.Metadata); err != nil {
		return State{}, false, stripped, InvalidReasonInvalidMetadata
	}
	watermark, err := parseRFC3339(raw.WatermarkAt)
	if err != nil {
		return State{}, false, stripped, InvalidReasonInvalidTime
	}
	updatedAt, err := parseRFC3339(raw.UpdatedAt)
	if err != nil {
		return State{}, false, stripped, InvalidReasonInvalidTime
	}
	var updated time.Time
	if updatedAt != nil {
		updated = *updatedAt
	}
	var meta map[string]string
	if len(raw.Metadata) > 0 {
		meta = maps.Clone(raw.Metadata)
	}
	return State{
		CursorValue: raw.CursorValue,
		ETag:        raw.ETag,
		Serial:      raw.Serial,
		WatermarkAt: watermark,
		Metadata:    meta,
		CASVersion:  raw.CASVersion,
		UpdatedAt:   updated,
	}, true, stripped, ""
}

// ValidateUpdate enforces every bound checked by extensionhost without echoing
// raw satellite cursor values in error messages.
func ValidateUpdate(update *Update) error {
	if update == nil {
		return nil
	}
	if update.Hold {
		if update.CursorValue != "" || update.ETag != "" || update.Serial != "" ||
			update.WatermarkAt != "" || len(update.Metadata) > 0 {
			return errors.New("cursor update with hold=true must not carry cursor advance fields")
		}
		return nil
	}
	if err := validateStrings(update.CursorValue, update.ETag, update.Serial); err != nil {
		return err
	}
	watermark, err := parseRFC3339(update.WatermarkAt)
	if err != nil {
		return err
	}
	if err := validateMetadata(update.Metadata); err != nil {
		return err
	}
	if strings.TrimSpace(update.CursorValue) == "" &&
		strings.TrimSpace(update.ETag) == "" &&
		strings.TrimSpace(update.Serial) == "" &&
		watermark == nil {
		return errors.New("cursor update with hold=false requires at least one of cursor_value, etag, serial, or watermark_at")
	}
	return nil
}

// GuardMatch reports whether state carries matching non-empty config_fingerprint
// and digest_version metadata guards.
func GuardMatch(state State, configFingerprint, digestVersion string) bool {
	if strings.TrimSpace(configFingerprint) == "" || strings.TrimSpace(digestVersion) == "" {
		return false
	}
	if len(state.Metadata) == 0 {
		return false
	}
	return state.Metadata[MetaConfigFingerprint] == configFingerprint &&
		state.Metadata[MetaDigestVersion] == digestVersion
}

// BackstopDue reports whether a full reconcile is required because full_at is
// missing, unparseable, or at least maxAge old relative to now.
func BackstopDue(state State, now time.Time, maxAge time.Duration) bool {
	if maxAge <= 0 || now.IsZero() || len(state.Metadata) == 0 {
		return true
	}
	raw := strings.TrimSpace(state.Metadata[MetaFullAt])
	if raw == "" {
		return true
	}
	fullAt, err := parseRFC3339(raw)
	if err != nil || fullAt == nil {
		return true
	}
	return now.UTC().Sub(*fullAt) >= maxAge
}

// NewMetadata builds a fresh bounded cursor metadata map containing the three
// mandatory guard fields plus any optional extra entries.
func NewMetadata(configFingerprint, digestVersion string, fullAt time.Time, extra map[string]string) map[string]string {
	meta := make(map[string]string, len(extra)+3)
	for k, v := range extra {
		meta[k] = v
	}
	if configFingerprint != "" {
		meta[MetaConfigFingerprint] = configFingerprint
	}
	if digestVersion != "" {
		meta[MetaDigestVersion] = digestVersion
	}
	if !fullAt.IsZero() {
		meta[MetaFullAt] = fullAt.UTC().Format(time.RFC3339)
	}
	return meta
}

// MarshalResult serializes result with an optional top-level cursor object.
// It refuses non-nil cursors on retryable or terminal results and validates
// all cursor wire bounds before encoding. When update is nil, the output is
// byte-identical to json.Marshal(result).
func MarshalResult(result sdk.Result, update *Update) ([]byte, error) {
	if err := validateResultCursor(result.State, update); err != nil {
		return nil, err
	}
	if update == nil {
		return json.Marshal(result)
	}
	return json.Marshal(WireResult{Result: result, Cursor: update})
}

// MarshalPagedResult serializes a collector-sdk/v1alpha3 paged result with an
// optional top-level cursor object. Intermediate pages (more=true) must never
// carry a cursor.
func MarshalPagedResult(result sdk.Result, page any, more bool, update *Update) ([]byte, error) {
	if more && update != nil {
		return nil, errors.New("intermediate page must not carry a cursor")
	}
	if err := validateResultCursor(result.State, update); err != nil {
		return nil, err
	}
	if page == nil && update == nil {
		return json.Marshal(result)
	}
	return json.Marshal(PagedWireResult{Result: result, Page: page, Cursor: update})
}

// Encode writes MarshalResult(result, update) followed by a newline to w.
func Encode(w io.Writer, result sdk.Result, update *Update) error {
	payload, err := MarshalResult(result, update)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	n, err := w.Write(payload)
	if err != nil {
		return err
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	return nil
}

// LogDecision emits one bounded structured JSON diagnostic line on stderr with
// a closed cursor_decision label and optional closed reason token.
func LogDecision(stderr io.Writer, decision Decision, reason string) {
	if stderr == nil {
		return
	}
	record := struct {
		Event          string   `json:"event"`
		CursorDecision Decision `json:"cursor_decision"`
		Reason         string   `json:"reason,omitempty"`
	}{
		Event:          "scope_cursor",
		CursorDecision: decision,
		Reason:         reason,
	}
	if err := json.NewEncoder(stderr).Encode(record); err != nil {
		return
	}
}

func validateResultCursor(state sdk.ResultState, update *Update) error {
	if update == nil {
		return nil
	}
	switch state {
	case sdk.ResultComplete, sdk.ResultPartial, sdk.ResultUnchanged:
	case sdk.ResultRetryable, sdk.ResultTerminal:
		return errors.New("cursor must not be emitted on a retryable or terminal result")
	default:
		return errors.New("cursor must not be emitted on an unsupported result state")
	}
	return ValidateUpdate(update)
}

func validateStrings(cursorValue, etag, serial string) error {
	if len(cursorValue) > MaxCursorValueBytes {
		return fmt.Errorf("cursor.cursor_value exceeds %d bytes", MaxCursorValueBytes)
	}
	if strings.IndexByte(cursorValue, 0) >= 0 {
		return errors.New("cursor.cursor_value must not contain NUL bytes")
	}
	if len(etag) > MaxETagBytes {
		return fmt.Errorf("cursor.etag exceeds %d bytes", MaxETagBytes)
	}
	if strings.ContainsAny(etag, "\x00\r\n") {
		return errors.New("cursor.etag must not contain CR, LF, or NUL bytes")
	}
	if len(serial) > MaxSerialBytes {
		return fmt.Errorf("cursor.serial exceeds %d bytes", MaxSerialBytes)
	}
	if strings.ContainsAny(serial, "\x00\r\n") {
		return errors.New("cursor.serial must not contain CR, LF, or NUL bytes")
	}
	return nil
}

func parseRFC3339(raw string) (*time.Time, error) {
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return nil, errors.New("cursor.watermark_at must be a valid RFC3339 timestamp")
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, errors.New("cursor.watermark_at must be a valid RFC3339 timestamp")
	}
	utc := parsed.UTC()
	return &utc, nil
}

func validateMetadata(metadata map[string]string) error {
	if len(metadata) == 0 {
		return nil
	}
	if len(metadata) > MaxMetadataEntries {
		return fmt.Errorf("cursor.metadata exceeds %d entries", MaxMetadataEntries)
	}
	for k, v := range metadata {
		if len(k) == 0 || len(k) > MaxMetadataKeyBytes {
			return fmt.Errorf("cursor.metadata key must be 1..%d bytes", MaxMetadataKeyBytes)
		}
		if strings.IndexByte(k, 0) >= 0 {
			return errors.New("cursor.metadata key must not contain NUL bytes")
		}
		if len(v) > MaxMetadataValBytes {
			return fmt.Errorf("cursor.metadata value exceeds %d bytes", MaxMetadataValBytes)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return errors.New("cursor.metadata value must not contain NUL bytes")
		}
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return errors.New("cursor.metadata cannot be JSON-encoded")
	}
	if len(encoded) > MaxMetadataJSONBytes {
		return fmt.Errorf("cursor.metadata compact JSON exceeds %d bytes", MaxMetadataJSONBytes)
	}
	return nil
}
