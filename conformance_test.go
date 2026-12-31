// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
)

func corePayloadSchemas(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	schemas := make(map[string]json.RawMessage, len(Contract().Facts))
	for _, decl := range Contract().Facts {
		raw, ok := factschema.SchemaBytes(decl.Kind)
		if !ok {
			t.Fatalf("factschema.SchemaBytes(%q) = false, want embedded schema", decl.Kind)
		}
		schemas[decl.Kind] = json.RawMessage(raw)
	}
	return schemas
}

// TestConformancePositive proves the streaming parser passes the public fixture
// conformance harness AND validates every emitted fact against checked-in
// factschema JSON Schemas and the SDK host validator.
func TestConformancePositive(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	result := mustCollect(t, "complete.json", testClaim(), testObservedAt(), "")
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("sdk.NewValidator().ValidateResult() error = %v", err)
	}
	coreFacts, reserved := coreTestAuthorization(t)
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{result},
		Mode:              conformance.ModeFixture,
		PayloadSchemas:    corePayloadSchemas(t),
		CoreFacts:         coreFacts,
		ReservedFactKinds: reserved,
	})
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}
	if !report.Summary.IdempotentReemissionChecked {
		t.Fatal("IdempotentReemissionChecked = false, want true")
	}

	seenKinds := map[string]int{}
	for _, fact := range result.Facts {
		seenKinds[fact.Kind]++
	}
	for _, decl := range Contract().Facts {
		if seenKinds[decl.Kind] == 0 {
			t.Fatalf("complete fixture omitted declared fact kind %q (emitted=%v)", decl.Kind, seenKinds)
		}
	}
	for _, forbidden := range []string{"terraform_state_candidate", "incident_routing.coverage_warning"} {
		if seenKinds[forbidden] > 0 {
			t.Fatalf("complete fixture emitted forbidden fact kind %q", forbidden)
		}
	}

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal(report) error = %v", err)
	}
	for _, want := range []string{`"schema_version":"eshu.extension.conformance.v1"`, `"status":"passed"`, `"component_id":"` + ComponentID + `"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("conformance report JSON missing %q: %s", want, raw)
		}
	}
}

// TestConformanceLiveHTTP proves real CollectLive over a deterministic local
// HTTP S3 endpoint satisfies the host validator and conformance.Run(ModeFixture)
// across every declared fact kind.
func TestConformanceLiveHTTP(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	result := collectLiveFromHTTPServer(t, "complete.json")
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("sdk.NewValidator().ValidateResult() error = %v", err)
	}
	coreFacts, reserved := coreTestAuthorization(t)
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{result},
		Mode:              conformance.ModeFixture,
		PayloadSchemas:    fixturePackPayloadSchemas(t, manifest),
		CoreFacts:         coreFacts,
		ReservedFactKinds: reserved,
	})
	if !report.OK() {
		t.Fatalf("live HTTP conformance findings = %#v, want passed", report.Findings)
	}
	seenKinds := map[string]int{}
	for _, fact := range result.Facts {
		seenKinds[fact.Kind]++
	}
	for _, decl := range Contract().Facts {
		if seenKinds[decl.Kind] == 0 {
			t.Fatalf("live HTTP fixture omitted declared fact kind %q (emitted=%v)", decl.Kind, seenKinds)
		}
	}
}

// TestConformanceEmpty proves an empty Terraform state emits an authoritative
// complete snapshot with zero resources, retiring stale evidence.
func TestConformanceEmpty(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	result := mustCollect(t, "empty.json", testClaim(), testObservedAt(), "")
	coreFacts, reserved := coreTestAuthorization(t)
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	if len(result.Facts) != 1 || result.Facts[0].Kind != FactKindStateSnapshot {
		t.Fatalf("Facts = %#v, want one snapshot fact", result.Facts)
	}
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{result},
		Mode:              conformance.ModeFixture,
		PayloadSchemas:    corePayloadSchemas(t),
		CoreFacts:         coreFacts,
		ReservedFactKinds: reserved,
	})
	if !report.OK() {
		t.Fatalf("empty snapshot findings = %#v, want passed", report.Findings)
	}
}

// TestSourceURIRefusal proves credential-bearing source URIs fail before any
// fact is built, including hierarchical userinfo the naive "@" check misses.
func TestSourceURIRefusal(t *testing.T) {
	t.Parallel()

	for _, uri := range []string{
		"https://user:secret@example.invalid/source",
		"https://user:password@example.invalid/source",
		"svc:SECRET@example.invalid/x",
		"https://example.invalid/source?token=abc",
		"https://example.invalid/source?password=hunter2",
		"",
	} {
		_, err := Collect(testClaim(), bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
			ObservedAt: testObservedAt(),
			SourceURI:  uri,
		})
		if err == nil {
			t.Fatalf("Collect(SourceURI=%q) error = nil, want refusal", uri)
		}
	}
	if _, err := Collect(testClaim(), bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
	}); err != nil {
		t.Fatalf("Collect(good URI) error = %v, want nil", err)
	}
}

// TestClaimBounds proves record, payload, and deadline bounds fail terminal
// instead of allocating without bound.
func TestClaimBounds(t *testing.T) {
	t.Parallel()

	overRecords, err := Collect(testClaim(), bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
		Limits:     ResourceUse{MaxRecordsPerClaim: 1, MaxPayloadBytes: 65536, ClaimTimeoutSeconds: 300},
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if overRecords.State != sdk.ResultTerminal {
		t.Fatalf("State = %q, want terminal for record-budget breach", overRecords.State)
	}

	overPayload, err := Collect(testClaim(), bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
		Limits:     ResourceUse{MaxRecordsPerClaim: 5000, MaxPayloadBytes: 10, ClaimTimeoutSeconds: 300},
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if overPayload.State != sdk.ResultTerminal {
		t.Fatalf("State = %q, want terminal for payload-budget breach", overPayload.State)
	}

	expired := testClaim()
	expired.Deadline = testObservedAt().Add(-time.Minute)
	pastDeadline, err := Collect(expired, bytes.NewReader(mustReadFixture(t, "complete.json")), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if pastDeadline.State != sdk.ResultTerminal {
		t.Fatalf("State = %q, want terminal past the claim deadline", pastDeadline.State)
	}
}

// TestConformanceStale proves unchanged lineage+serial completes unchanged while
// a bumped serial or rotated lineage re-emits.
func TestConformanceStale(t *testing.T) {
	t.Parallel()

	first := mustCollect(t, "complete.json", testClaim(), testObservedAt(), "")
	stale := mustCollect(t, "complete.json", testClaim(), testObservedAt(), first.Generation.FreshnessHint)
	if stale.State != sdk.ResultUnchanged {
		t.Fatalf("State = %q, want unchanged for matching serial+lineage", stale.State)
	}
	if len(stale.Facts) != 0 {
		t.Fatalf("Facts = %d, want 0 for ResultUnchanged", len(stale.Facts))
	}

	bumped := mustCollect(t, "complete.json", testClaim(), testObservedAt(), "lineage=lineage-complete-17 serial=16")
	if bumped.State != sdk.ResultComplete || len(bumped.Facts) == 0 {
		t.Fatalf("bumped serial result = (%q, %d facts), want complete with facts", bumped.State, len(bumped.Facts))
	}
}

// TestConformanceDuplicate proves duplicate resource entries within one state
// collapse idempotently to one fact per stable key.
func TestConformanceDuplicate(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	complete := mustCollect(t, "complete.json", testClaim(), testObservedAt(), "")
	duplicate := mustCollect(t, "duplicate.json", testClaim(), testObservedAt(), "")
	if len(duplicate.Facts) != len(complete.Facts) {
		t.Fatalf("duplicate Facts = %d, want %d", len(duplicate.Facts), len(complete.Facts))
	}
	coreFacts, reserved := coreTestAuthorization(t)
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{duplicate},
		Mode:              conformance.ModeFixture,
		PayloadSchemas:    corePayloadSchemas(t),
		CoreFacts:         coreFacts,
		ReservedFactKinds: reserved,
	})
	if !report.OK() {
		t.Fatalf("duplicate findings = %#v, want passed", report.Findings)
	}
}

// TestIdentitiesAndScope proves stable keys, scope binding, and generation.
func TestIdentitiesAndScope(t *testing.T) {
	t.Parallel()

	claim := testClaim()
	claim.Scope = sdk.Scope{ID: "component:scoped-1", Kind: "component"}
	claim.GenerationID = "generation-9"
	result := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	seen := map[string]bool{}
	for _, fact := range result.Facts {
		if strings.TrimSpace(fact.StableKey) == "" {
			t.Fatal("fact StableKey empty")
		}
		if seen[fact.StableKey] {
			t.Fatalf("duplicate StableKey %q", fact.StableKey)
		}
		seen[fact.StableKey] = true
		if fact.SourceRef.ScopeID != claim.Scope.ID {
			t.Fatalf("ScopeID = %q, want %q", fact.SourceRef.ScopeID, claim.Scope.ID)
		}
		if fact.SourceRef.GenerationID != claim.GenerationID {
			t.Fatalf("GenerationID = %q, want %q", fact.SourceRef.GenerationID, claim.GenerationID)
		}
		if strings.Contains(fact.SourceRef.URI, "@") && !strings.Contains(fact.SourceRef.URI, "://") {
			t.Fatalf("SourceRef URI embeds credentials: %q", fact.SourceRef.URI)
		}
	}
}

// TestRedaction proves secrets never enter payloads, redactions are recorded,
// and exempt identity join keys (arn, id, name, ECS cluster) survive.
func TestRedaction(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version":"1.0",
		"terraform_version":"1.9.8",
		"serial":17,
		"lineage":"lin-redact",
		"outputs":{
			"db_password":{"sensitive":true,"value":"super-secret-output"}
		},
		"resources":[{
			"mode":"managed",
			"type":"aws_ecs_service",
			"name":"svc",
			"instances":[{
				"attributes":{
					"arn":"arn:aws:ecs:us-east-1:123456789012:service/prod/svc",
					"id":"svc-id-1",
					"name":"svc",
					"cluster":"arn:aws:ecs:us-east-1:123456789012:cluster/prod",
					"password":"super-secret-password",
					"secret_token":"tok-12345",
					"secret_region":"us-east-1"
				}
			}]
		}]
	}`
	result, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "https://example.invalid/source/terraform-state",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("ValidateResult() error = %v", err)
	}
	for _, fact := range result.Facts {
		raw, _ := json.Marshal(fact.Payload)
		for _, secret := range []string{"super-secret-output", "super-secret-password", "tok-12345"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("payload leaks secret %q: %s", secret, raw)
			}
		}
	}

	var resource *sdk.Fact
	redactedFields := map[string]bool{}
	for i := range result.Facts {
		fact := &result.Facts[i]
		for _, r := range fact.Redactions {
			redactedFields[r.Field] = true
		}
		if fact.Kind == FactKindStateResource {
			resource = fact
		}
	}
	if resource == nil {
		t.Fatal("missing resource fact")
	}
	for _, field := range []string{"attributes.password", "attributes.secret_token", "value"} {
		if !redactedFields[field] {
			t.Fatalf("missing redaction entry for %q (got %v)", field, redactedFields)
		}
	}
	attrs, ok := resource.Payload["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("resource attributes = %#v, want map", resource.Payload["attributes"])
	}
	for key, want := range map[string]string{
		"arn":     "arn:aws:ecs:us-east-1:123456789012:service/prod/svc",
		"id":      "svc-id-1",
		"name":    "svc",
		"cluster": "arn:aws:ecs:us-east-1:123456789012:cluster/prod",
	} {
		if got := attrs[key]; got != want {
			t.Fatalf("attributes[%q] = %#v, want %q", key, got, want)
		}
	}
}

func testObservedAt() time.Time {
	return time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
}

func testClaim() sdk.Claim {
	observedAt := testObservedAt()
	return sdk.Claim{
		ComponentID:   ComponentID,
		InstanceID:    "terraform-state-primary",
		CollectorKind: CollectorKind,
		SourceSystem:  SourceSystem,
		Scope:         sdk.Scope{ID: "component:terraform-state-primary", Kind: "component"},
		SourceRunID:   "run-1",
		GenerationID:  "generation-1",
		WorkItemID:    "work-1",
		FencingToken:  "fence-1",
		Attempt:       1,
		Deadline:      observedAt.Add(time.Hour),
		ConfigHandle:  "component-config:terraform-state",
	}
}

func mustReadFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("os.ReadFile(%s) error = %v", name, err)
	}
	return raw
}

func mustCollect(t *testing.T, fixture string, claim sdk.Claim, observedAt time.Time, previousDigest string) sdk.Result {
	t.Helper()
	result, err := Collect(claim, bytes.NewReader(mustReadFixture(t, fixture)), CollectOptions{
		ObservedAt:     observedAt,
		SourceURI:      "https://example.invalid/source/terraform-state",
		PreviousDigest: previousDigest,
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	return result
}

func loadManifest(t *testing.T) conformance.Manifest {
	t.Helper()
	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(manifest.yaml) error = %v", err)
	}
	var manifest conformance.Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(manifest.yaml) error = %v", err)
	}
	return manifest
}

func hasFinding(report conformance.Report, code conformance.FindingCode) bool {
	for _, finding := range report.Findings {
		if finding.Code == code {
			return true
		}
	}
	return false
}
