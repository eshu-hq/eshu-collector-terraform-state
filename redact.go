// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

const (
	redactMarkerPrefix = "redacted:hmac-sha256:"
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
	if len(strings.TrimSpace(string(material))) == 0 {
		return RedactionKey{}, fmt.Errorf("redaction key material must not be blank")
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

func generateEphemeralRedactionKey(r io.Reader) []byte {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(r, buf); err != nil {
		panic(fmt.Sprintf("generate ephemeral terraform state redaction key: %v", err))
	}
	return buf
}

func ephemeralRedactionKeyMaterial() []byte {
	ephemeralKeyMu.Lock()
	defer ephemeralKeyMu.Unlock()
	if len(ephemeralKeyMaterial) == 0 {
		ephemeralKeyMaterial = generateEphemeralRedactionKey(ephemeralKeyRandReader)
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
// unset (never a hard-coded public constant).
func DefaultRedactionKey() RedactionKey {
	if raw := strings.TrimSpace(os.Getenv("ESHU_TFSTATE_REDACTION_KEY")); raw != "" {
		return RedactionKey{material: []byte(raw)}
	}
	return RedactionKey{material: ephemeralRedactionKeyMaterial()}
}

// RedactionValue is a redaction result that can replace a sensitive scalar in
// facts, maps, logs, or spans without retaining raw secret material.
type RedactionValue struct {
	Marker string `json:"marker"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

// RedactString redacts a sensitive string into a deterministic non-secret marker.
func RedactString(raw string, reason string, source string, key RedactionKey) RedactionValue {
	return RedactBytes([]byte(raw), reason, source, key)
}

// RedactBytes redacts sensitive bytes into a deterministic non-secret marker.
func RedactBytes(raw []byte, reason string, source string, key RedactionKey) RedactionValue {
	normalizedReason := normalizeRedactContext(reason)
	normalizedSource := normalizeRedactContext(source)
	return RedactionValue{
		Marker: redactMarker(raw, normalizedReason, normalizedSource, key),
		Reason: normalizedReason,
		Source: normalizedSource,
	}
}

// RedactScalar redacts a sensitive scalar into a deterministic non-secret marker.
func RedactScalar(raw any, reason string, source string, key RedactionKey) RedactionValue {
	rawBytes, ok := scalarBytes(raw)
	if !ok {
		rawBytes = []byte("unsupported")
	}
	return RedactBytes(rawBytes, reason, source, key)
}

// IsRedactedValue reports whether v is the JSON round-trip shape of a RedactionValue.
func IsRedactedValue(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	marker, ok := m["marker"].(string)
	if !ok || !strings.HasPrefix(marker, redactMarkerPrefix) {
		return false
	}
	if _, ok := m["reason"].(string); !ok {
		return false
	}
	if _, ok := m["source"].(string); !ok {
		return false
	}
	return true
}

func redactionMap(value RedactionValue) map[string]any {
	return map[string]any{
		"marker": value.Marker,
		"reason": value.Reason,
		"source": value.Source,
	}
}

func redactMarker(raw []byte, reason string, source string, key RedactionKey) string {
	sum := hmac.New(sha256.New, key.material)
	writeRedactField(sum, []byte("redact.v1"))
	writeRedactField(sum, []byte(reason))
	writeRedactField(sum, []byte(source))
	writeRedactField(sum, raw)
	return redactMarkerPrefix + hex.EncodeToString(sum.Sum(nil))
}

func normalizeRedactContext(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return redactUnknownLabel
	}
	return value
}

type textMarshaler interface {
	MarshalText() ([]byte, error)
}

func scalarBytes(raw any) ([]byte, bool) {
	switch typed := raw.(type) {
	case nil:
		return []byte(""), true
	case string:
		return []byte(typed), true
	case []byte:
		return typed, true
	case bool:
		return []byte(strconv.FormatBool(typed)), true
	case int:
		return []byte(strconv.FormatInt(int64(typed), 10)), true
	case int8:
		return []byte(strconv.FormatInt(int64(typed), 10)), true
	case int16:
		return []byte(strconv.FormatInt(int64(typed), 10)), true
	case int32:
		return []byte(strconv.FormatInt(int64(typed), 10)), true
	case int64:
		return []byte(strconv.FormatInt(typed, 10)), true
	case uint:
		return []byte(strconv.FormatUint(uint64(typed), 10)), true
	case uint8:
		return []byte(strconv.FormatUint(uint64(typed), 10)), true
	case uint16:
		return []byte(strconv.FormatUint(uint64(typed), 10)), true
	case uint32:
		return []byte(strconv.FormatUint(uint64(typed), 10)), true
	case uint64:
		return []byte(strconv.FormatUint(typed, 10)), true
	case float32:
		return []byte(strconv.FormatFloat(float64(typed), 'g', -1, 32)), true
	case float64:
		if math.IsNaN(typed) {
			return []byte("NaN"), true
		}
		return []byte(strconv.FormatFloat(typed, 'g', -1, 64)), true
	case json.Number:
		return []byte(typed.String()), true
	case textMarshaler:
		encoded, err := typed.MarshalText()
		return encoded, err == nil
	default:
		return nil, false
	}
}

type fieldWriter interface {
	Write([]byte) (int, error)
}

func writeRedactField(writer fieldWriter, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = writer.Write(value)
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
