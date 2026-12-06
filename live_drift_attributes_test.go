// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestCollectLiveSnapshotPayloadCarriesSerialAndLineage proves the snapshot
// fact payload preserves lineage, serial, backend_kind, and version-agnostic
// ScopeLocatorHash alignment.
func TestCollectLiveSnapshotPayloadCarriesSerialAndLineage(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	state := `{"serial": 11, "lineage": "lin-payload", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{}]}]}`
	reader := &fakeLiveReader{
		objects: map[string][]byte{"bg-ops-qa-terraform-state/env/terraform.tfstate": []byte(state)},
		lists:   map[string][]string{"bg-ops-qa-terraform-state/": {"env/terraform.tfstate"}},
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	var snapshot *sdk.Fact
	for i, fact := range result.Facts {
		if fact.Kind == FactKindStateSnapshot {
			snapshot = &result.Facts[i]
		}
	}
	if snapshot == nil {
		t.Fatalf("no %q fact in %+v", FactKindStateSnapshot, result.Facts)
	}
	if got := snapshot.Payload["lineage"]; got != "lin-payload" {
		t.Fatalf("snapshot payload lineage = %#v, want %q", got, "lin-payload")
	}
	serial, ok := snapshot.Payload["serial"]
	if !ok {
		t.Fatalf("snapshot payload has no serial key: %#v", snapshot.Payload)
	}
	if got, ok := serial.(int64); !ok || got != 11 {
		t.Fatalf("snapshot payload serial = %#v, want int64(11)", serial)
	}
	if got := snapshot.Payload["backend_kind"]; got != "s3" {
		t.Fatalf("snapshot backend_kind = %#v, want %q", got, "s3")
	}
	wantLocatorHash := ScopeLocatorHash(BackendS3, "s3://bg-ops-qa-terraform-state/env/terraform.tfstate")
	if got := snapshot.Payload["locator_hash"]; got != wantLocatorHash {
		t.Fatalf("snapshot locator_hash = %#v, want %q", got, wantLocatorHash)
	}
}

// TestCollectLiveResourcePayloadCarriesAddress proves each resource fact
// carries the normalized Terraform address key.
func TestCollectLiveResourcePayloadCarriesAddress(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	state := `{"serial": 11, "lineage": "lin-payload", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{}]}]}`
	reader := &fakeLiveReader{
		objects: map[string][]byte{"bg-ops-qa-terraform-state/env/terraform.tfstate": []byte(state)},
		lists:   map[string][]string{"bg-ops-qa-terraform-state/": {"env/terraform.tfstate"}},
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	found := false
	for _, fact := range result.Facts {
		if fact.Kind != FactKindStateResource {
			continue
		}
		found = true
		if got := fact.Payload["address"]; got != "aws_s3_bucket.one" {
			t.Fatalf("resource payload address = %#v, want %q", got, "aws_s3_bucket.one")
		}
	}
	if !found {
		t.Fatalf("no %q fact in %+v", FactKindStateResource, result.Facts)
	}
}

// TestCollectLivePreservesSchemaCoveredDriftAttributes proves allowlisted scalar
// and composite drift attributes flow through in the nested-singleton-array
// shape while non-allowlisted scalars fail closed via redaction markers.
func TestCollectLivePreservesSchemaCoveredDriftAttributes(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	state := `{"serial": 11, "lineage": "lin-attrs", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "logs", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]", "instances": [{"attributes": {"acl": "private", "bucket": "eshu-drift-e-logs", "server_side_encryption_configuration": [{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]}]}}]}]}`
	reader := &fakeLiveReader{
		objects: map[string][]byte{"bg-ops-qa-terraform-state/env/terraform.tfstate": []byte(state)},
		lists:   map[string][]string{"bg-ops-qa-terraform-state/": {"env/terraform.tfstate"}},
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	assertHostAccepts(t, result)

	var resource *sdk.Fact
	for i, fact := range result.Facts {
		if fact.Kind == FactKindStateResource {
			resource = &result.Facts[i]
		}
	}
	if resource == nil {
		t.Fatalf("no %q fact in %+v", FactKindStateResource, result.Facts)
	}
	attrs, ok := resource.Payload["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("resource payload attributes = %#v, want map", resource.Payload["attributes"])
	}
	if got := attrs["acl"]; got != "private" {
		t.Fatalf("attributes[acl] = %#v, want %q", got, "private")
	}
	if !IsRedactedValue(attrs["bucket"]) {
		t.Fatalf("attributes[bucket] = %#v, want redaction marker", attrs["bucket"])
	}
	raw, _ := json.Marshal(attrs)
	if strings.Contains(string(raw), "eshu-drift-e-logs") {
		t.Fatalf("attributes leak non-allowlisted raw bucket value: %s", raw)
	}
	sseSlice, ok := attrs["server_side_encryption_configuration"].([]any)
	if !ok || len(sseSlice) != 1 {
		t.Fatalf("SSE = %#v, want nested slice length 1", attrs["server_side_encryption_configuration"])
	}
	sseObj := sseSlice[0].(map[string]any)
	ruleSlice := sseObj["rule"].([]any)
	byDefaultSlice := ruleSlice[0].(map[string]any)["apply_server_side_encryption_by_default"].([]any)
	if got := byDefaultSlice[0].(map[string]any)["sse_algorithm"]; got != "aws:kms" {
		t.Fatalf("sse_algorithm = %#v, want %q", got, "aws:kms")
	}
}

// TestCollectLiveDropsHardSensitiveAndFlagsUncoveredTypes proves aws_iam_policy.policy
// is dropped with a warning, uncovered scalar attributes fail closed via redaction
// markers + provider_schema_not_covered warning, and raw secrets never enter payloads.
func TestCollectLiveDropsHardSensitiveAndFlagsUncoveredTypes(t *testing.T) {
	t.Parallel()

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	state := `{"serial": 12, "lineage": "lin-deny", "resources": [
		{"mode": "managed", "type": "aws_iam_policy", "name": "p", "instances": [{"attributes": {"policy": "{\"secret\":true}"}}]},
		{"mode": "managed", "type": "aws_made_up_thing", "name": "x", "instances": [{"attributes": {"anything": "secret-val"}}]}
	]}`
	reader := &fakeLiveReader{
		objects: map[string][]byte{"bg-ops-qa-terraform-state/env/terraform.tfstate": []byte(state)},
		lists:   map[string][]string{"bg-ops-qa-terraform-state/": {"env/terraform.tfstate"}},
	}
	result, err := CollectLive(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	assertHostAccepts(t, result)

	var droppedWarning, uncoveredWarning bool
	for _, fact := range result.Facts {
		if raw, _ := json.Marshal(fact.Payload); strings.Contains(string(raw), "secret-val") {
			t.Fatalf("payload leaks raw scalar value: %s", raw)
		}
		if fact.Kind == FactKindStateResource && fact.Payload["type"] == "aws_iam_policy" {
			if _, ok := fact.Payload["attributes"]; ok {
				t.Fatalf("aws_iam_policy carried attributes = %#v, want omitted", fact.Payload["attributes"])
			}
		}
		if fact.Kind == FactKindStateWarning {
			if fact.Payload["warning_kind"] == "attribute_dropped" {
				droppedWarning = true
			}
			if fact.Payload["warning_kind"] == WarningKindProviderSchemaNotCovered {
				uncoveredWarning = true
			}
		}
	}
	if !droppedWarning {
		t.Fatal("missing attribute_dropped warning for aws_iam_policy.policy")
	}
	if !uncoveredWarning {
		t.Fatal("missing provider_schema_not_covered warning for aws_made_up_thing")
	}
}

// TestUnchangedDetectionMovesOnSerialBump proves serial bumps and lineage
// rotations defeat PreviousDigest instead of returning ResultUnchanged.
func TestUnchangedDetectionMovesOnSerialBump(t *testing.T) {
	t.Parallel()

	s1 := `{"serial": 11, "lineage": "lin-drift", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "logs", "instances": [{"attributes": {"acl": "private"}}]}]}`
	s2 := `{"serial": 12, "lineage": "lin-drift", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "logs", "instances": [{"attributes": {"acl": "public-read"}}]}]}`

	r1, err := Collect(liveTestClaim(), strings.NewReader(s1), CollectOptions{ObservedAt: time.Now().UTC(), SourceURI: "s3://b/k"})
	if err != nil {
		t.Fatalf("Collect(s1) error = %v", err)
	}
	unchanged, err := Collect(liveTestClaim(), strings.NewReader(s1), CollectOptions{
		ObservedAt:     time.Now().UTC(),
		SourceURI:      "s3://b/k",
		PreviousDigest: r1.Generation.FreshnessHint,
	})
	if err != nil {
		t.Fatalf("Collect(s1 replay) error = %v", err)
	}
	if unchanged.State != sdk.ResultUnchanged {
		t.Fatalf("replay State = %q, want unchanged", unchanged.State)
	}

	r2, err := Collect(liveTestClaim(), strings.NewReader(s2), CollectOptions{
		ObservedAt:     time.Now().UTC(),
		SourceURI:      "s3://b/k",
		PreviousDigest: r1.Generation.FreshnessHint,
	})
	if err != nil {
		t.Fatalf("Collect(s2) error = %v", err)
	}
	if r2.State != sdk.ResultComplete || r2.Generation.FreshnessHint != "lineage=lin-drift serial=12" {
		t.Fatalf("bumped serial result = (%q, %q), want complete at serial 12", r2.State, r2.Generation.FreshnessHint)
	}
}

// TestCollectRedactsECSTaskDefinitionContainerDefinitionsSecrets proves
// aws_ecs_task_definition.container_definitions fails closed as a redaction
// marker and never leaks embedded environment secrets into committed facts.
func TestCollectRedactsECSTaskDefinitionContainerDefinitionsSecrets(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version": "1.0",
		"terraform_version": "1.9.8",
		"serial": 19,
		"lineage": "lin-ecs-secret",
		"resources": [{
			"mode": "managed",
			"type": "aws_ecs_task_definition",
			"name": "app",
			"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances": [{
				"attributes": {
					"arn": "arn:aws:ecs:us-east-1:123456789012:task-definition/app:4",
					"family": "app",
					"container_definitions": "[{\"name\":\"app\",\"image\":\"123456789012.dkr.ecr.us-east-1.amazonaws.com/app:v1\",\"environment\":[{\"name\":\"DB_PASSWORD\",\"value\":\"hunter2-super-secret\"}]}]"
				}
			}]
		}]
	}`

	result, err := Collect(liveTestClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:  time.Now().UTC(),
		SourceURI:   "s3://b/ecs.tfstate",
		BackendKind: BackendS3,
		Locator:     "s3://b/ecs.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, result)

	raw, err := json.Marshal(result.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(result.Facts) error = %v", err)
	}
	if strings.Contains(string(raw), "hunter2-super-secret") {
		t.Fatalf("emitted facts leak container_definitions secret: %s", raw)
	}

	var taskResource *sdk.Fact
	for i := range result.Facts {
		if result.Facts[i].Kind == FactKindStateResource && result.Facts[i].Payload["type"] == "aws_ecs_task_definition" {
			taskResource = &result.Facts[i]
			break
		}
	}
	if taskResource == nil {
		t.Fatalf("missing aws_ecs_task_definition resource fact in %+v", result.Facts)
	}
	attrs, ok := taskResource.Payload["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("resource attributes = %#v, want map", taskResource.Payload["attributes"])
	}
	if val, present := attrs["container_definitions"]; present && !IsRedactedValue(val) {
		t.Fatalf("attributes[container_definitions] = %#v, want omitted or redaction marker", val)
	}
	foundRedaction := false
	for _, r := range taskResource.Redactions {
		if r.Field == "attributes.container_definitions" && r.Reason == ReasonKnownSensitiveKey {
			foundRedaction = true
			break
		}
	}
	if !foundRedaction {
		t.Fatalf("expected container_definitions in fact.Redactions, got %+v", taskResource.Redactions)
	}
	if attrs["arn"] != "arn:aws:ecs:us-east-1:123456789012:task-definition/app:4" {
		t.Fatalf("attributes[arn] = %#v, want preserved join key", attrs["arn"])
	}
}

// TestCollectSchemaDirStillRedactsECSTaskDefinitionContainerDefinitions proves
// an operator-supplied ESHU_TERRAFORM_SCHEMA_DIR bundle declaring
// aws_ecs_task_definition.container_definitions cannot reopen the plaintext
// secret leak because hardSensitiveStateAttributes fails closed first.
func TestCollectSchemaDirStillRedactsECSTaskDefinitionContainerDefinitions(t *testing.T) {
	schemaDir := t.TempDir()
	bundle := `{"provider_schemas":{"registry.terraform.io/hashicorp/aws":{"resource_schemas":{"aws_ecs_task_definition":{"block":{"attributes":{"arn":{},"family":{},"container_definitions":{}}}}}}}}`
	if err := os.WriteFile(filepath.Join(schemaDir, "aws.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile(aws.json) error = %v", err)
	}
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", schemaDir)

	state := `{
		"format_version": "1.0",
		"terraform_version": "1.8.0",
		"serial": 4,
		"lineage": "lin-ecs-schema-dir-secret",
		"resources": [{
			"mode": "managed",
			"type": "aws_ecs_task_definition",
			"name": "app",
			"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances": [{
				"attributes": {
					"arn": "arn:aws:ecs:us-east-1:123456789012:task-definition/app:5",
					"family": "app",
					"container_definitions": "[{\"name\":\"app\",\"environment\":[{\"name\":\"DB_PASSWORD\",\"value\":\"hunter2-super-secret\"}]}]"
				}
			}]
		}]
	}`

	result, err := Collect(liveTestClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:  time.Now().UTC(),
		SourceURI:   "s3://b/ecs.tfstate",
		BackendKind: BackendS3,
		Locator:     "s3://b/ecs.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, result)

	raw, err := json.Marshal(result.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(result.Facts) error = %v", err)
	}
	if strings.Contains(string(raw), "hunter2-super-secret") {
		t.Fatalf("schema-dir path leaked container_definitions secret: %s", raw)
	}
	if !strings.Contains(string(raw), "arn:aws:ecs:us-east-1:123456789012:task-definition/app:5") {
		t.Fatalf("expected ARN join key to remain preserved: %s", raw)
	}
}

// TestDefaultRedactionKeyUsesEphemeralCSPRNGWhenUnset proves an unset
// ESHU_TFSTATE_REDACTION_KEY never falls back to a public constant.
func TestDefaultRedactionKeyUsesEphemeralCSPRNGWhenUnset(t *testing.T) {
	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "")
	if !IsDefaultRedactionKeyEphemeral() {
		t.Fatal("IsDefaultRedactionKeyEphemeral() = false when env unset, want true")
	}
	keyA := DefaultRedactionKey()
	keyB := DefaultRedactionKey()
	if len(keyA.material) != 32 {
		t.Fatalf("len(ephemeral key) = %d, want 32", len(keyA.material))
	}
	if string(keyA.material) == "eshu-terraform-state-default-redaction-key" {
		t.Fatal("DefaultRedactionKey() must not return a hard-coded public constant")
	}
	if !bytes.Equal(keyA.material, keyB.material) {
		t.Fatal("DefaultRedactionKey() should stay stable within a single process")
	}

	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "operator-secret-key")
	if IsDefaultRedactionKeyEphemeral() {
		t.Fatal("IsDefaultRedactionKeyEphemeral() = true when env set, want false")
	}
	configured := DefaultRedactionKey()
	if string(configured.material) != "operator-secret-key" {
		t.Fatalf("configured key = %q, want operator-secret-key", string(configured.material))
	}
}
