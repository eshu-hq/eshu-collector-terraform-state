// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

type stubTextMarshaler string

func (s stubTextMarshaler) MarshalText() ([]byte, error) {
	return []byte(s), nil
}

// TestRedactionPrimitivesAndClassification covers key validation, scalar
// encoding, marker detection, camel-case key normalization, and empty rulesets.
func TestRedactionPrimitivesAndClassification(t *testing.T) {
	t.Parallel()

	if _, err := NewRedactionKey([]byte("   ")); err == nil {
		t.Fatal("NewRedactionKey(blank) = nil, want error")
	}
	key, err := NewRedactionKey([]byte("secret-key-material"))
	if err != nil || key.IsZero() {
		t.Fatalf("NewRedactionKey() = (%v, %v), want valid non-zero key", key.IsZero(), err)
	}

	if val := RedactString("raw-val", " ", "", key); val.Reason != redactUnknownLabel || val.Source != redactUnknownLabel || !strings.HasPrefix(val.Marker, redactMarkerPrefix) {
		t.Fatalf("RedactString normalization = %+v", val)
	}
	if _, err := NewRedactionRuleSet("   ", nil); err == nil {
		t.Fatal("NewRedactionRuleSet(blank version) = nil, want error")
	}

	// Zero rule set must fail closed.
	var zeroRules RedactionRuleSet
	if d := zeroRules.Classify("a.b", SchemaKnown, FieldScalar); d.Action != ActionRedact || d.Reason != ReasonUnknownRuleSet {
		t.Fatalf("zero rule scalar decision = %+v", d)
	}
	if d := zeroRules.Classify("a.b", SchemaKnown, FieldComposite); d.Action != ActionDrop || d.Reason != ReasonUnknownRuleSet {
		t.Fatalf("zero rule composite decision = %+v", d)
	}
	if d := zeroRules.Classify("a.b", SchemaKnown, FieldKind("weird")); d.Action != ActionDrop || d.Reason != ReasonUnknownFieldKind {
		t.Fatalf("unknown field kind decision = %+v", d)
	}

	rules, err := NewRedactionRuleSet("v1", []string{"", "apiToken", "secret_key"})
	if err != nil {
		t.Fatalf("NewRedactionRuleSet error = %v", err)
	}
	if d := rules.Classify("resources.x.attributes.api_token", SchemaKnown, FieldComposite); d.Action != ActionDrop {
		t.Fatalf("camelCase sensitive key normalization failed: %+v", d)
	}

	for _, scalar := range []any{
		nil, "txt", []byte("raw"), true,
		int(1), int8(2), int16(3), int32(4), int64(5),
		uint(6), uint8(7), uint16(8), uint32(9), uint64(10),
		float32(1.5), float64(2.5), math.NaN(),
		json.Number("42"), stubTextMarshaler("text"),
		struct{}{},
	} {
		v := RedactScalar(scalar, "reason", "src", key)
		m := redactionMap(v)
		if !IsRedactedValue(m) {
			t.Fatalf("IsRedactedValue(%T) = false", scalar)
		}
	}
	for _, nonMarker := range []any{
		"plain",
		map[string]any{"marker": "not-prefixed", "reason": "r", "source": "s"},
		map[string]any{"marker": redactMarkerPrefix + "abc", "source": "s"},
		map[string]any{"marker": redactMarkerPrefix + "abc", "reason": "r"},
	} {
		if IsRedactedValue(nonMarker) {
			t.Fatalf("IsRedactedValue(%#v) = true, want false", nonMarker)
		}
	}
}

// TestCompositeLeafTagsOutputsAndAliases exercises composite walking, leaf-key
// redaction, composite skip warnings, tag drop/malformed warnings, output shapes,
// source warnings, aliased provider bindings, and correlation anchor emission.
func TestCompositeLeafTagsOutputsAndAliases(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version":"1.0",
		"terraform_version":"1.9.8",
		"serial":9,
		"lineage":"lin-edge",
		"outputs":{
			"sensitive_map":{"sensitive":true,"value":{"a":"b"}},
			"non_sensitive_map":{"sensitive":false,"value":{"a":"b"}},
			"api_key":{"sensitive":false,"value":"not-marked-sensitive"}
		},
		"resources":[
			{
				"mode":"managed",
				"type":"aws_s3_bucket",
				"name":"with_composites",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"].west",
				"instances":[
					{
						"attributes":{
							"arn":"arn:aws:s3:::edge-bucket",
							"acl":"private",
							"server_side_encryption_configuration":[{
								"rule":[{
									"apply_server_side_encryption_by_default":[{
										"sse_algorithm":"aws:kms",
										"password":"nested-secret-password",
										"custom_pin":"pin-value"
									}]
								}]
							}],
							"unknown_block":{"nested":"drop-me"},
							"tags":null
						}
					},
					{
						"attributes":{
							"acl":"private",
							"tags":"scalar-malformed"
						}
					},
					{
						"attributes":{
							"acl":"private",
							"tags":["unexpected-array"]
						}
					},
					{
						"attributes":{
							"acl":"private",
							"tags":{"nested":{"bad":"tag"},"good":"val"}
						}
					}
				]
			}
		]
	}`

	customRules, err := NewRedactionRuleSet("edge-v1", []string{"password", "custom_pin"})
	if err != nil {
		t.Fatalf("NewRedactionRuleSet error = %v", err)
	}
	opts := testParseOptions(t, StateKey{BackendKind: BackendS3, Locator: "s3://b/edge.tfstate"}, nil, &customTestResolver{})
	opts.RedactionRules = customRules
	opts.SourceWarnings = []SourceWarning{{
		WarningKind: "state_in_vcs",
		Reason:      "approved_local",
		Source:      "git_local_file",
	}, {
		WarningKind: "",
		Reason:      "ignored-blank-kind",
		Source:      "src",
	}}
	opts.ExpectIdentity = true
	opts.ExpectedLineage = "lin-edge"
	opts.ExpectedSerial = 9

	res, err := Parse(context.Background(), strings.NewReader(state), opts)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	sdkRes := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           opts.Claim,
		Generation:      sdk.Generation{ID: opts.Claim.GenerationID, ObservedAt: opts.ObservedAt, FreshnessHint: "lineage=lin-edge serial=9"},
		Facts:           res.Facts,
		Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: len(res.Facts)}},
	}
	assertHostAccepts(t, sdkRes)

	raw, _ := json.Marshal(res.Facts)
	for _, secret := range []string{"nested-secret-password", "not-marked-sensitive", "pin-value", "drop-me"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("emitted facts leak %q: %s", secret, raw)
		}
	}

	warningReasons := map[string]bool{}
	var sawAlias, sawAnchor, sawCompositeOutput, sawFourthIndexless bool
	for _, fact := range res.Facts {
		switch fact.Kind {
		case FactKindStateWarning:
			warningReasons[fact.Payload["warning_kind"].(string)+":"+fact.Payload["reason"].(string)] = true
		case FactKindStateProviderBinding:
			if fact.Payload["provider_alias"] == "west" {
				sawAlias = true
			}
		case FactKindStateResource:
			if anchors, ok := fact.Payload["correlation_anchors"].([]any); ok && len(anchors) > 0 {
				sawAnchor = true
			}
			if addr, ok := fact.Payload["address"].(string); ok && strings.Contains(addr, "[index:3]") {
				sawFourthIndexless = true
			}
		case FactKindStateOutput:
			if fact.Payload["name"] == "sensitive_map" && fact.Payload["value_shape"] == "composite" {
				sawCompositeOutput = true
			}
		}
	}
	if !sawFourthIndexless {
		t.Fatal("expected fourth indexless instance address containing [index:3]")
	}
	for _, wantWarn := range []string{
		"output_value_dropped:sensitive_composite_output",
		"unsupported_composite_attribute:schema_unknown",
		"tag_map_dropped:null_tag_map",
		"tag_map_dropped:malformed_tag_map",
		"tag_map_dropped:unsupported_tag_map_shape",
		"tag_value_dropped:non_scalar_tag_value",
		"state_in_vcs:approved_local",
	} {
		if !warningReasons[wantWarn] {
			t.Fatalf("missing expected warning %q (got %v)", wantWarn, warningReasons)
		}
	}
	if !sawAlias || !sawAnchor || !sawCompositeOutput {
		t.Fatalf("missing expected flags alias=%v anchor=%v compositeOut=%v", sawAlias, sawAnchor, sawCompositeOutput)
	}

	// Mismatched expected serial/lineage must fail closed.
	opts.ExpectedSerial = 10
	if _, err := Parse(context.Background(), strings.NewReader(state), opts); err == nil {
		t.Fatal("Parse(mismatched serial) = nil, want error")
	}
	opts.ExpectedSerial = 9
	opts.ExpectedLineage = "lin-other"
	if _, err := Parse(context.Background(), strings.NewReader(state), opts); err == nil {
		t.Fatal("Parse(mismatched lineage) = nil, want error")
	}
}

type customTestResolver struct{}

func (customTestResolver) HasAttribute(rt, attr string) bool {
	if rt != "aws_s3_bucket" {
		return false
	}
	return attr == "arn" || attr == "acl" || attr == "server_side_encryption_configuration"
}

// TestSchemaDirBundleAndEnvDefaults verifies loading plain and gzipped schema
// bundles from ESHU_TERRAFORM_SCHEMA_DIR plus env-driven redaction defaults.
func TestSchemaDirBundleAndEnvDefaults(t *testing.T) {
	dir := t.TempDir()
	bundle := map[string]any{
		"provider_schemas": map[string]any{
			"registry.terraform.io/hashicorp/aws": map[string]any{
				"resource_schemas": map[string]any{
					"aws_custom_service": map[string]any{
						"block": map[string]any{
							"attributes":  map[string]any{"custom_field": map[string]any{}},
							"block_types": map[string]any{"custom_block": map[string]any{}},
						},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(bundle)
	if err := os.WriteFile(filepath.Join(dir, "aws-5.0.0.json"), raw, 0o600); err != nil {
		t.Fatalf("WriteFile(aws-5.0.0.json) error = %v", err)
	}
	gzFile, err := os.Create(filepath.Join(dir, "aws-6.0.0.json.gz"))
	if err != nil {
		t.Fatalf("Create(aws-6.0.0.json.gz) error = %v", err)
	}
	gz := gzip.NewWriter(gzFile)
	if _, err := gz.Write(raw); err != nil {
		t.Fatalf("gzip write error = %v", err)
	}
	_ = gz.Close()
	_ = gzFile.Close()

	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", dir)
	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "env-secret-key")
	t.Setenv("ESHU_TFSTATE_REDACTION_SENSITIVE_KEYS", "password,custom_sensitive")
	t.Setenv("ESHU_TFSTATE_REDACTION_RULE_SET_VERSION", "env-v2")

	resolver, err := defaultSchemaResolver()
	if err != nil {
		t.Fatalf("defaultSchemaResolver() error = %v", err)
	}
	if !resolver.HasAttribute("aws_custom_service", "custom_field") || !resolver.HasAttribute("aws_custom_service", "custom_block") {
		t.Fatal("defaultSchemaResolver did not load custom resource attributes from schema dir")
	}
	if !resolver.HasAttribute("aws_s3_bucket", "acl") {
		t.Fatal("defaultSchemaResolver lost built-in drift allowlist attributes")
	}
	if DefaultRedactionKey().IsZero() || DefaultRedactionRuleSet().Version() != "env-v2" {
		t.Fatal("env-configured redaction key/ruleset defaults not applied")
	}
}

// TestSchemaDirFailureSurfacesErrorInsteadOfSilentFallback proves an explicitly
// set but missing, empty, or corrupt ESHU_TERRAFORM_SCHEMA_DIR fails closed
// instead of silently falling back to the base drift allowlist.
func TestSchemaDirFailureSurfacesErrorInsteadOfSilentFallback(t *testing.T) {
	state := `{"serial":1,"lineage":"lin-schema-err","resources":[{"mode":"managed","type":"aws_s3_bucket","name":"b","instances":[{"attributes":{"acl":"private"}}]}]}`

	t.Run("missing directory", func(t *testing.T) {
		t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", filepath.Join(t.TempDir(), "does-not-exist"))
		if _, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
			ObservedAt: testObservedAt(),
			SourceURI:  "s3://b/schema.tfstate",
		}); err == nil {
			t.Fatal("Collect(missing ESHU_TERRAFORM_SCHEMA_DIR) error = nil, want failure")
		}
	})

	t.Run("corrupt json file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "corrupt.json"), []byte("{not-json"), 0o600); err != nil {
			t.Fatalf("WriteFile(corrupt.json) error = %v", err)
		}
		t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", dir)
		if _, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
			ObservedAt: testObservedAt(),
			SourceURI:  "s3://b/schema.tfstate",
		}); err == nil {
			t.Fatal("Collect(corrupt json ESHU_TERRAFORM_SCHEMA_DIR) error = nil, want failure")
		}
	})

	t.Run("empty directory", func(t *testing.T) {
		t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", t.TempDir())
		if _, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
			ObservedAt: testObservedAt(),
			SourceURI:  "s3://b/schema.tfstate",
		}); err == nil {
			t.Fatal("Collect(empty ESHU_TERRAFORM_SCHEMA_DIR) error = nil, want failure")
		}
	})

	t.Run("corrupt gzip file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "bad.json.gz"), []byte("not-gzip"), 0o600); err != nil {
			t.Fatalf("WriteFile(bad.json.gz) error = %v", err)
		}
		t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", dir)
		if _, err := defaultSchemaResolver(); err == nil {
			t.Fatal("defaultSchemaResolver(corrupt gzip) error = nil, want failure")
		}
	})

	t.Run("json missing provider_schemas", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "wrong.json"), []byte(`{"wrong":true}`), 0o600); err != nil {
			t.Fatalf("WriteFile(wrong.json) error = %v", err)
		}
		t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", dir)
		if _, err := defaultSchemaResolver(); err == nil {
			t.Fatal("defaultSchemaResolver(missing provider_schemas) error = nil, want failure")
		}
	})

	t.Run("CollectLive fails closed on invalid schema dir", func(t *testing.T) {
		t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", filepath.Join(t.TempDir(), "missing"))
		live := LiveConfig{
			Seeds:        []DiscoverySeed{{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "k.tfstate", Region: "us-east-1"}},
			TargetScopes: []TargetScope{{TargetScopeID: "s"}},
		}
		if _, err := CollectLive(context.Background(), liveTestClaim(), live, &fakeLiveReader{}, CollectOptions{ObservedAt: testObservedAt()}); err == nil {
			t.Fatal("CollectLive(invalid ESHU_TERRAFORM_SCHEMA_DIR) error = nil, want failure")
		}
	})
}

// TestWarningClassificationAndLiveFailureShapes covers remaining warning
// classification pairs plus live oversize/deadline edge paths.
func TestWarningClassificationAndLiveFailureShapes(t *testing.T) {
	t.Parallel()

	for _, pair := range [][2]string{
		{warningKindCompositeAttributeSkipped, "known_sensitive_key"},
		{warningKindCompositeAttributeSkipped, CompositeCaptureSkipReasonWalkerError},
		{"state_too_large", "size_limit"},
		{"unresolved_backend_expression", "missing_variable_default"},
		{WarningKindProviderSchemaNotCovered, ReasonProviderNotInSchemaBundle},
	} {
		if _, ok := ClassifyWarning(pair[0], pair[1]); !ok {
			t.Fatalf("ClassifyWarning(%q, %q) = false, want true", pair[0], pair[1])
		}
	}
	if _, ok := ClassifyWarning("unknown_kind", "unknown"); ok {
		t.Fatal("ClassifyWarning(unknown) = true, want false")
	}

	live := LiveConfig{
		Seeds:        []DiscoverySeed{{Kind: BackendS3, TargetScopeID: "s", Bucket: "b", Key: "big.tfstate", Region: "us-east-1"}},
		TargetScopes: []TargetScope{{TargetScopeID: "s"}},
	}
	reader := &fakeLiveReader{tooLarge: map[string]bool{"b/big.tfstate": true}}
	res, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive(tooLarge) error = %v", err)
	}
	if res.State != sdk.ResultPartial || res.Facts[0].Payload["warning_kind"] != "state_too_large" {
		t.Fatalf("CollectLive(tooLarge) = (%q, %+v)", res.State, res.Facts)
	}
	assertHostAccepts(t, res)

	expired := liveTestClaim()
	expired.Deadline = time.Now().UTC().Add(-time.Minute)
	term, err := CollectLive(context.Background(), expired, live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil || term.State != sdk.ResultTerminal {
		t.Fatalf("CollectLive(expired) = (%+v, %v), want terminal", term, err)
	}
}
