// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"unicode"

	sdkredact "github.com/eshu-hq/eshu-sdk/collector/redact"
)

const (
	// redactMarkerPrefix is the persisted keyed marker format, shared with the SDK.
	redactMarkerPrefix = sdkredact.Prefix
	// redactUnknownLabel normalizes blank reason/source labels. The SDK does
	// not export its copy, so the literal stays here.
	redactUnknownLabel = "unknown"

	// ReasonKnownSensitiveKey marks a caller-provided or SDK-flagged sensitive field match.
	ReasonKnownSensitiveKey = "known_sensitive_key"
	// ReasonKnownProviderSchema marks a field preserved under known schema coverage.
	ReasonKnownProviderSchema = "known_provider_schema"
	// ReasonUnknownProviderSchema marks conservative handling for unavailable schema coverage.
	ReasonUnknownProviderSchema = "unknown_provider_schema"
	// ReasonUnknownRuleSet marks fail-closed handling for an uninitialized policy.
	ReasonUnknownRuleSet = "unknown_redaction_ruleset"
	// ReasonUnknownFieldKind marks fail-closed handling for an unsafe field shape.
	ReasonUnknownFieldKind = "unknown_field_kind"
)

// DefaultRedactionSensitiveKeys is the baseline list of sensitive field names
// folded into the collector's default redaction rule set.
var DefaultRedactionSensitiveKeys = []string{
	"password",
	"secret",
	"token",
	"access_key",
	"private_key",
	"certificate",
	"key_pair",
}

// RedactionKey is deployment-scoped secret material used to produce redaction markers.
type RedactionKey struct {
	material []byte
}

// NewRedactionKey constructs a redaction key from deployment-scoped secret material.
// Blank key material is rejected because unkeyed redaction markers are vulnerable
// to offline guessing for low-entropy values.
func NewRedactionKey(material []byte) (RedactionKey, error) {
	if _, err := sdkredact.NewKey(material); err != nil {
		return RedactionKey{}, err
	}
	copied := make([]byte, len(material))
	copy(copied, material)
	return RedactionKey{material: copied}, nil
}

// IsZero reports whether the key has no material.
func (k RedactionKey) IsZero() bool {
	return len(k.material) == 0
}

var (
	ephemeralKeyMu         sync.Mutex
	ephemeralKeyMaterial   []byte
	ephemeralKeyRandReader io.Reader = rand.Reader
)

// generateEphemeralRedactionKey draws 32 bytes from r. A read failure is
// returned as an error: library code must not panic.
func generateEphemeralRedactionKey(r io.Reader) ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("generate ephemeral terraform state redaction key: %w", err)
	}
	return buf, nil
}

// ephemeralRedactionKeyMaterial returns the process-scoped fallback key,
// generating it once from ephemeralKeyRandReader. A CSPRNG failure returns nil
// without caching so a later call can retry; DefaultRedactionKey then yields a
// zero key that option validation rejects with a plain error.
func ephemeralRedactionKeyMaterial() []byte {
	ephemeralKeyMu.Lock()
	defer ephemeralKeyMu.Unlock()
	if len(ephemeralKeyMaterial) == 0 {
		buf, err := generateEphemeralRedactionKey(ephemeralKeyRandReader)
		if err != nil {
			return nil
		}
		ephemeralKeyMaterial = buf
	}
	copied := make([]byte, len(ephemeralKeyMaterial))
	copy(copied, ephemeralKeyMaterial)
	return copied
}

// IsDefaultRedactionKeyEphemeral reports whether ESHU_TFSTATE_REDACTION_KEY is
// unset so DefaultRedactionKey falls back to a process-scoped CSPRNG key.
func IsDefaultRedactionKeyEphemeral() bool {
	return strings.TrimSpace(os.Getenv("ESHU_TFSTATE_REDACTION_KEY")) == ""
}

// DefaultRedactionKey returns a non-zero redaction key from
// ESHU_TFSTATE_REDACTION_KEY when set, or a process-unique CSPRNG key when
// unset (never a hard-coded public constant). When the CSPRNG is unreadable it
// returns a zero key so callers fail closed at option validation.
func DefaultRedactionKey() RedactionKey {
	if raw := strings.TrimSpace(os.Getenv("ESHU_TFSTATE_REDACTION_KEY")); raw != "" {
		return RedactionKey{material: []byte(raw)}
	}
	return RedactionKey{material: ephemeralRedactionKeyMaterial()}
}

// RedactionValue is a redaction result that can replace a sensitive scalar in
// facts, maps, logs, or spans without retaining raw secret material. It aliases
// the SDK marker value so markers stay wire-compatible across collectors.
type RedactionValue = sdkredact.Value

// toSDKKey converts local key material to the shared SDK key type. A zero key
// maps to the SDK zero key, which preserves the legacy unkeyed marker shape;
// callers reject zero keys before source acquisition.
func toSDKKey(key RedactionKey) sdkredact.Key {
	sdkKey, err := sdkredact.NewKey(key.material)
	if err != nil {
		return sdkredact.Key{}
	}
	return sdkKey
}

// RedactString redacts a sensitive string into a deterministic non-secret marker.
func RedactString(raw string, reason string, source string, key RedactionKey) RedactionValue {
	return sdkredact.String(raw, reason, source, toSDKKey(key))
}

// RedactBytes redacts sensitive bytes into a deterministic non-secret marker.
func RedactBytes(raw []byte, reason string, source string, key RedactionKey) RedactionValue {
	return sdkredact.Bytes(raw, reason, source, toSDKKey(key))
}

// RedactScalar redacts a sensitive scalar into a deterministic non-secret marker.
func RedactScalar(raw any, reason string, source string, key RedactionKey) RedactionValue {
	return sdkredact.Scalar(raw, reason, source, toSDKKey(key))
}

// IsRedactedValue reports whether v is the JSON round-trip shape of a RedactionValue.
func IsRedactedValue(v any) bool {
	return sdkredact.IsRedactedValue(v)
}

func redactionMap(value RedactionValue) map[string]any {
	return map[string]any{
		"marker": value.Marker,
		"reason": value.Reason,
		"source": value.Source,
	}
}

func normalizeRedactContext(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return redactUnknownLabel
	}
	return value
}

// SchemaTrust describes whether the caller has reliable schema coverage for a field.
type SchemaTrust string

const (
	// SchemaKnown means schema coverage authorizes the field.
	SchemaKnown SchemaTrust = "known"
	// SchemaUnknown means schema coverage is absent and classification fails closed.
	SchemaUnknown SchemaTrust = "unknown"
)

// FieldKind describes the shape of a field before a redaction decision.
type FieldKind string

const (
	// FieldScalar is a scalar value that can be represented by RedactionValue.
	FieldScalar FieldKind = "scalar"
	// FieldComposite is a nested object or array.
	FieldComposite FieldKind = "composite"
)

// RedactionAction is the collector action selected by a redaction rule set.
type RedactionAction string

const (
	// ActionPreserve retains non-sensitive values.
	ActionPreserve RedactionAction = "preserve"
	// ActionRedact replaces a scalar value with a redaction marker.
	ActionRedact RedactionAction = "redact"
	// ActionDrop omits an unsafe value.
	ActionDrop RedactionAction = "drop"
)

// RedactionDecision is the classification result for one field.
type RedactionDecision struct {
	Action         RedactionAction
	Reason         string
	Source         string
	RuleSetVersion string
}

// RedactionRuleSet is a versioned sensitive-key policy.
type RedactionRuleSet struct {
	version       string
	sensitiveKeys map[string]struct{}
}

// NewRedactionRuleSet constructs a versioned sensitive-key classifier.
func NewRedactionRuleSet(version string, sensitiveKeys []string) (RedactionRuleSet, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return RedactionRuleSet{}, fmt.Errorf("redaction rule set version must not be blank")
	}
	rules := RedactionRuleSet{
		version:       version,
		sensitiveKeys: make(map[string]struct{}, len(sensitiveKeys)),
	}
	for _, key := range sensitiveKeys {
		normalized := normalizeSensitiveKey(key)
		if normalized == "" {
			continue
		}
		rules.sensitiveKeys[normalized] = struct{}{}
	}
	return rules, nil
}

// DefaultRedactionRuleSet constructs the default rule set using
// ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS if set, otherwise DefaultRedactionSensitiveKeys.
func DefaultRedactionRuleSet() RedactionRuleSet {
	keys := DefaultRedactionSensitiveKeys
	if raw := strings.TrimSpace(os.Getenv("ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS")); raw != "" {
		parts := strings.Split(raw, ",")
		custom := make([]string, 0, len(parts))
		for _, part := range parts {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				custom = append(custom, trimmed)
			}
		}
		if len(custom) > 0 {
			keys = custom
		}
	}
	version := strings.TrimSpace(os.Getenv("ESHU_TFSTATE_REDACTION_RULE_SET_VERSION"))
	if version == "" {
		version = "default-v1"
	}
	rules, _ := NewRedactionRuleSet(version, keys)
	return rules
}

// Version returns the rule set policy version.
func (r RedactionRuleSet) Version() string {
	return normalizeRedactContext(r.version)
}

// Classify chooses the redaction action for a field path.
func (r RedactionRuleSet) Classify(source string, schemaTrust SchemaTrust, fieldKind FieldKind) RedactionDecision {
	normalizedSource := normalizeRedactContext(source)
	if fieldKind != FieldScalar && fieldKind != FieldComposite {
		return r.decision(ActionDrop, ReasonUnknownFieldKind, normalizedSource)
	}
	if r.version == "" {
		return r.unknownRuleSetDecision(normalizedSource, fieldKind)
	}
	if r.isSensitiveSource(normalizedSource) {
		if fieldKind != FieldScalar {
			return r.decision(ActionDrop, ReasonKnownSensitiveKey, normalizedSource)
		}
		return r.decision(ActionRedact, ReasonKnownSensitiveKey, normalizedSource)
	}
	if schemaTrust != SchemaKnown {
		return r.unknownSchemaDecision(normalizedSource, fieldKind)
	}
	return r.decision(ActionPreserve, ReasonKnownProviderSchema, normalizedSource)
}

func (r RedactionRuleSet) unknownRuleSetDecision(source string, fieldKind FieldKind) RedactionDecision {
	if fieldKind == FieldScalar {
		return r.decision(ActionRedact, ReasonUnknownRuleSet, source)
	}
	return r.decision(ActionDrop, ReasonUnknownRuleSet, source)
}

func (r RedactionRuleSet) unknownSchemaDecision(source string, fieldKind FieldKind) RedactionDecision {
	if fieldKind == FieldScalar {
		return r.decision(ActionRedact, ReasonUnknownProviderSchema, source)
	}
	return r.decision(ActionDrop, ReasonUnknownProviderSchema, source)
}

func (r RedactionRuleSet) decision(action RedactionAction, reason string, source string) RedactionDecision {
	return RedactionDecision{
		Action:         action,
		Reason:         reason,
		Source:         source,
		RuleSetVersion: r.Version(),
	}
}

func (r RedactionRuleSet) isSensitiveSource(source string) bool {
	normalizedSource := normalizeSensitiveKey(source)
	if _, ok := r.sensitiveKeys[normalizedSource]; ok {
		return true
	}
	for _, segment := range redactSourceSegments(source) {
		if _, ok := r.sensitiveKeys[normalizeSensitiveKey(segment)]; ok {
			return true
		}
	}
	return false
}

func redactSourceSegments(source string) []string {
	parts := strings.FieldsFunc(source, func(value rune) bool {
		return value == '.' || value == '/' || value == '[' || value == ']'
	})
	segments := make([]string, 0, len(parts))
	for _, part := range parts {
		if segment := strings.TrimSpace(part); segment != "" {
			segments = append(segments, segment)
		}
	}
	return segments
}

func normalizeSensitiveKey(value string) string {
	var builder strings.Builder
	value = strings.TrimSpace(value)
	runes := []rune(value)
	lastUnderscore := false
	var previous rune

	for index, current := range runes {
		if isIdentifierSeparator(current) {
			writeUnderscore(&builder, &lastUnderscore)
			previous = current
			continue
		}
		if unicode.IsUpper(current) && shouldSplitCamel(previous, nextRune(runes, index)) {
			writeUnderscore(&builder, &lastUnderscore)
		}
		builder.WriteRune(unicode.ToLower(current))
		lastUnderscore = false
		previous = current
	}
	return strings.Trim(builder.String(), "_")
}

func isIdentifierSeparator(value rune) bool {
	return value == '-' || value == '.' || value == '/' || value == '[' ||
		value == ']' || unicode.IsSpace(value)
}

func shouldSplitCamel(previous rune, next rune) bool {
	if !unicode.IsLetter(previous) && !unicode.IsDigit(previous) {
		return false
	}
	return unicode.IsLower(previous) || unicode.IsDigit(previous) ||
		(unicode.IsUpper(previous) && unicode.IsLower(next))
}

func nextRune(runes []rune, index int) rune {
	if index+1 >= len(runes) {
		return 0
	}
	return runes[index+1]
}

func writeUnderscore(builder *strings.Builder, lastUnderscore *bool) {
	if builder.Len() == 0 || *lastUnderscore {
		return
	}
	builder.WriteRune('_')
	*lastUnderscore = true
}
